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
	"io"
	"log"
	"net/http"
	"net/http/httptest"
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
