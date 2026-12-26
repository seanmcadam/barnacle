// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package web

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"html"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/seanmcadam/barnacle/internal/collect/ssh"
	"github.com/seanmcadam/barnacle/internal/collect/ssh/fake"
	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/keystore"
	"github.com/seanmcadam/barnacle/internal/keystore/mem"
	"github.com/seanmcadam/barnacle/internal/timefmt"
	gossh "golang.org/x/crypto/ssh"
)

func TestInstallHTTP(t *testing.T) {
	const secret = "install-secret-value"

	t.Run("install: the password never appears in the log, the response, or the config", func(t *testing.T) {
		var logs bytes.Buffer
		h, path := installHandler(t, &logs, &fake.Password{Key: installHostKey(t)})
		res := installRequest(t, h, secret, "127.0.0.1:9")
		body := readBody(t, res)
		if strings.Contains(string(body), secret) || strings.Contains(logs.String(), secret) {
			t.Fatal("password leaked in the response or the log")
		}
		file, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(file, []byte(secret)) {
			t.Fatal("password was written to the config")
		}
		if res.StatusCode == http.StatusOK && bytes.Contains(body, []byte(`"password"`)) {
			t.Fatal("response echoed a password field")
		}
	})

	t.Run("install: plain HTTP from a non-loopback address is refused", func(t *testing.T) {
		var logs bytes.Buffer
		h, _ := installHandler(t, &logs, &fake.Password{Key: installHostKey(t)})
		res := installRequest(t, h, secret, "192.0.2.1:9")
		body := readBody(t, res)
		if res.StatusCode != http.StatusForbidden {
			t.Fatalf("status %d %s", res.StatusCode, body)
		}
		if strings.Contains(string(body), secret) || strings.Contains(logs.String(), secret) {
			t.Fatal("password leaked from a refused request")
		}
	})

	t.Run("install: a SMART sudoers failure still runs preflight and warns that the key was installed", func(t *testing.T) {
		var logs bytes.Buffer
		key := installHostKey(t)
		pin := gossh.FingerprintSHA256(key)
		h, _ := installHandler(t, &logs, &fake.Password{
			Key: key, FailSudo: true,
			SudoOutput: []byte("sudo: a password is required\n" + secret + "\n"),
		})
		res := installFormPost(t, h, url.Values{
			"name": {"pc"}, "address": {"192.0.2.20"}, "port": {"22"},
			"user": {"barnacle"}, "login": {"barnacle"}, "password": {secret},
			"keyId": {"pi"}, "profile": {"linux"}, "smart": {"1"}, "hostKey": {pin},
		})
		body := string(readBody(t, res))
		if res.StatusCode != http.StatusOK {
			t.Fatalf("status %d %s", res.StatusCode, body)
		}
		if !strings.Contains(body, "Report") || !strings.Contains(body, `class="checks"`) {
			t.Fatalf("preflight report missing: %s", body)
		}
		if !strings.Contains(body, `class="warnbox"`) {
			t.Fatalf("warning banner missing: %s", body)
		}
		if !strings.Contains(body, "The SSH key was installed") {
			t.Fatalf("partial success missing: %s", body)
		}
		if !strings.Contains(body, "SMART sudoers line could not be installed") {
			t.Fatalf("sudoers failure missing: %s", body)
		}
		if !strings.Contains(body, "sudo: a password is required") {
			t.Fatalf("scrubbed sudo reason missing: %s", body)
		}
		if !strings.Contains(body, "barnacle ALL=(root) NOPASSWD: /usr/sbin/smartctl") {
			t.Fatalf("sudoers hint missing: %s", body)
		}
		if strings.Contains(body, secret) || strings.Contains(logs.String(), secret) {
			t.Fatal("password leaked from a partial SMART install")
		}
		if strings.Contains(body, "ssh: sudo failed") && !strings.Contains(body, "Report") {
			t.Fatal("install aborted with a bare sudo error")
		}
	})

	t.Run("install: a SMART sudo denial warning does not include the base64 wrapper", func(t *testing.T) {
		var logs bytes.Buffer
		key := installHostKey(t)
		pin := gossh.FingerprintSHA256(key)
		payload := strings.Repeat("QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo", 8)
		denial := "Sorry, user barnacle is not allowed to execute '/usr/bin/sh -c printf '%s' '" + payload + "' | (base64 -d) | sh' as root on desktop1."
		h, _ := installHandler(t, &logs, &fake.Password{
			Key: key, FailSudo: true,
			SudoOutput: []byte(denial + "\n" + secret + "\n"),
		})
		res := installFormPost(t, h, url.Values{
			"name": {"pc"}, "address": {"192.0.2.20"}, "port": {"22"},
			"user": {"barnacle"}, "login": {"barnacle"}, "password": {secret},
			"keyId": {"pi"}, "profile": {"linux"}, "smart": {"1"}, "hostKey": {pin},
		})
		body := string(readBody(t, res))
		if res.StatusCode != http.StatusOK {
			t.Fatalf("status %d %s", res.StatusCode, body)
		}
		if !strings.Contains(body, "user is not allowed to run sudo for this command") {
			t.Fatalf("summarized sudo denial missing: %s", body)
		}
		if strings.Contains(body, payload) || strings.Contains(body, "sh -c") {
			t.Fatalf("warning echoed the sudo wrapper: %s", body)
		}
		if strings.Contains(body, secret) || strings.Contains(logs.String(), secret) {
			t.Fatal("password leaked from a summarized SMART sudo denial")
		}
	})

	t.Run("install: a sudo failure on the key step reports that the key was not installed", func(t *testing.T) {
		var logs bytes.Buffer
		key := installHostKey(t)
		pin := gossh.FingerprintSHA256(key)
		h, _ := installHandler(t, &logs, &fake.Password{
			Key: key, FailSudo: true,
			SudoOutput: []byte("Sorry, try again.\n" + secret + "\n"),
		})
		res := installFormPost(t, h, url.Values{
			"name": {"pc"}, "address": {"192.0.2.20"}, "port": {"22"},
			"user": {"barnacle"}, "login": {"admin"}, "password": {secret},
			"keyId": {"pi"}, "profile": {"linux"}, "smart": {"1"}, "hostKey": {pin},
		})
		body := string(readBody(t, res))
		if res.StatusCode != http.StatusBadRequest {
			t.Fatalf("status %d %s", res.StatusCode, body)
		}
		if !strings.Contains(body, "the key was not installed") {
			t.Fatalf("missing key failure: %s", body)
		}
		if !strings.Contains(body, "Sorry, try again.") {
			t.Fatalf("scrubbed sudo reason missing: %s", body)
		}
		if strings.Contains(body, "The SSH key was installed") || strings.Contains(body, "Report") {
			t.Fatalf("failed key install rendered as success: %s", body)
		}
		if strings.Contains(body, secret) || strings.Contains(logs.String(), secret) {
			t.Fatal("password leaked from a failed key install")
		}
	})

	t.Run("install: an unconfirmed host key asks to confirm before installing", func(t *testing.T) {
		var logs bytes.Buffer
		key := installHostKey(t)
		pin := gossh.FingerprintSHA256(key)
		h, _ := installHandler(t, &logs, &fake.Password{Key: key})
		res := installFormPost(t, h, url.Values{
			"name": {"pc"}, "address": {"192.0.2.20"}, "port": {"22"},
			"user": {"barnacle"}, "login": {"barnacle"}, "password": {secret},
			"keyId": {"pi"}, "profile": {"linux"}, "smart": {"1"},
		})
		body := string(readBody(t, res))
		if res.StatusCode != http.StatusOK {
			t.Fatalf("status %d %s", res.StatusCode, body)
		}
		if !strings.Contains(html.UnescapeString(body), pin) {
			t.Fatalf("fingerprint missing: %s", body)
		}
		if strings.Contains(body, "before saving") {
			t.Fatalf("install banner still says before saving: %s", body)
		}
		if !strings.Contains(body, "before installing") && !strings.Contains(body, "before the password is sent") {
			t.Fatalf("install confirm wording missing: %s", body)
		}
		if strings.Contains(body, secret) || strings.Contains(logs.String(), secret) {
			t.Fatal("password leaked from an unconfirmed install")
		}
	})
}

func installHandler(t *testing.T, logs *bytes.Buffer, password ssh.PasswordRunner) (http.Handler, string) {
	t.Helper()
	cfg := config.Default()
	cfg.Timezone = "UTC"
	mat, err := keystore.Generate("barnacle")
	if err != nil {
		t.Fatal(err)
	}
	keys := mem.New()
	if err := keys.Put("pi", mat.PrivatePEM); err != nil {
		t.Fatal(err)
	}
	cfg.KeyStore.Keys = []config.KeyRef{{ID: "pi"}}
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	if err := config.Save(path, cfg); err != nil {
		t.Fatal(err)
	}
	loaded, err := config.Unmarshal(readFile(t, path))
	if err != nil {
		t.Fatal(err)
	}
	loc, err := timefmt.LoadZone("UTC")
	if err != nil {
		t.Fatal(err)
	}
	f := newFixture(t, time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC))
	srv, err := New(Options{
		Store: f.store, Config: loaded, Clock: f.clk, Location: loc, Auth: f.authn,
		ConfigPath: path, Keys: keys, Log: log.New(logs, "", 0),
		Password: password, Runner: &fake.Runner{},
	})
	if err != nil {
		t.Fatal(err)
	}
	return srv.Handler(), path
}

func installRequest(t *testing.T, h http.Handler, secret, remote string) *http.Response {
	t.Helper()
	body := `{"name":"pc","address":"192.0.2.20","port":22,"user":"barnacle","login":"admin","password":"` + secret + `","keyId":"pi","profile":"linux","smart":true,"save":true}`
	req := httptest.NewRequest(http.MethodPost, "/api/preflight/install", strings.NewReader(body))
	req.RemoteAddr = remote
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Barnacle-Request", "1")
	return do(t, h, req)
}

func installFormPost(t *testing.T, h http.Handler, form url.Values) *http.Response {
	t.Helper()
	token := csrfFromGET(t, h, "/preflight")
	form = cloneValues(form)
	form.Set("csrf", token)
	req := httptest.NewRequest(http.MethodPost, "/preflight/install", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.RemoteAddr = "127.0.0.1:9"
	req.AddCookie(&http.Cookie{Name: csrfCookie, Value: token})
	return do(t, h, req)
}

func installHostKey(t *testing.T) gossh.PublicKey {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := gossh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return signer.PublicKey()
}

func TestInstallPage(t *testing.T) {
	t.Run("install: the form fields for the login and password are empty", func(t *testing.T) {
		f := newFixture(t, time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC))
		h := f.handler(t)
		res := do(t, h, httptest.NewRequest(http.MethodGet, "/preflight", nil))
		body, err := io.ReadAll(res.Body)
		_ = res.Body.Close()
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Contains(body, []byte("Install key")) {
			t.Fatal("install form missing")
		}
		if bytes.Contains(body, []byte(`name="password" value=`)) || bytes.Contains(body, []byte(`name="login" value=`)) {
			t.Fatal("login or password was pre-filled")
		}
	})
}
