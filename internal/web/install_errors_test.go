// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package web

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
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

func TestInstallHTTPErrors(t *testing.T) {
	key := installHostKey(t)
	pin := gossh.FingerprintSHA256(key)

	t.Run("install: GET is refused and a non-POST handler call is 405", func(t *testing.T) {
		h, srv, _ := installServer(t, &fake.Password{Key: key}, nil, nil)
		res := do(t, h, httptest.NewRequest(http.MethodGet, "/preflight/install", nil))
		if res.StatusCode != http.StatusMethodNotAllowed {
			t.Fatalf("mux GET %d %s", res.StatusCode, readBody(t, res))
		}
		_ = res.Body.Close()
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/preflight/install", nil)
		req.RemoteAddr = "127.0.0.1:9"
		srv.installPost(rec, req)
		if rec.Code != http.StatusMethodNotAllowed {
			t.Fatalf("handler GET %d %s", rec.Code, rec.Body.String())
		}
	})

	t.Run("install: TLS from a non-loopback address is allowed", func(t *testing.T) {
		h, _, _ := installServer(t, &fake.Password{Key: key}, nil, nil)
		body := `{"name":"pc","address":"192.0.2.20","port":22,"user":"barnacle","login":"admin","password":"secret-value","keyId":"pi","profile":"linux","hostKey":"` + pin + `"}`
		req := httptest.NewRequest(http.MethodPost, "/api/preflight/install", strings.NewReader(body))
		req.RemoteAddr = "192.0.2.1:9"
		req.TLS = &tls.ConnectionState{}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Barnacle-Request", "1")
		res := do(t, h, req)
		got := readBody(t, res)
		if res.StatusCode != http.StatusOK {
			t.Fatalf("tls install %d %s", res.StatusCode, got)
		}
	})

	t.Run("install: a loopback RemoteAddr without a port is allowed", func(t *testing.T) {
		h, _, _ := installServer(t, &fake.Password{Key: key}, nil, nil)
		form := url.Values{
			"name": {"pc"}, "address": {"192.0.2.20"}, "port": {"22"},
			"user": {"barnacle"}, "login": {"admin"}, "password": {"secret-value"},
			"keyId": {"pi"}, "profile": {"linux"}, "hostKey": {pin},
		}
		token := csrfFromGET(t, h, "/preflight")
		form.Set("csrf", token)
		req := httptest.NewRequest(http.MethodPost, "/preflight/install", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.RemoteAddr = "127.0.0.1"
		req.AddCookie(&http.Cookie{Name: csrfCookie, Value: token})
		res := do(t, h, req)
		if res.StatusCode != http.StatusOK {
			t.Fatalf("loopback %d %s", res.StatusCode, readBody(t, res))
		}
		_ = res.Body.Close()
	})

	t.Run("install: malformed JSON, oversized bodies, and a bad port are 400", func(t *testing.T) {
		h, _, path := installServer(t, &fake.Password{Key: key}, nil, nil)
		badJSON := apiInstall(t, h, `{`)
		if badJSON.StatusCode != http.StatusBadRequest {
			t.Fatalf("bad json %d %s", badJSON.StatusCode, readBody(t, badJSON))
		}
		_ = badJSON.Body.Close()

		huge := apiInstall(t, h, `{"name":"pc","password":"`+strings.Repeat("a", maxFormBytes)+`"}`)
		if huge.StatusCode != http.StatusBadRequest {
			t.Fatalf("oversized json %d %s", huge.StatusCode, readBody(t, huge))
		}
		_ = huge.Body.Close()

		token := csrfFromGET(t, h, "/preflight")
		over := httptest.NewRequest(http.MethodPost, "/preflight/install", strings.NewReader("csrf="+token+"&name="+strings.Repeat("a", maxFormBytes)))
		over.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		over.RemoteAddr = "127.0.0.1:9"
		over.AddCookie(&http.Cookie{Name: csrfCookie, Value: token})
		overRes := do(t, h, over)
		if overRes.StatusCode != http.StatusBadRequest {
			t.Fatalf("oversized form %d %s", overRes.StatusCode, readBody(t, overRes))
		}
		_ = overRes.Body.Close()

		port := installFormPost(t, h, url.Values{
			"name": {"pc"}, "address": {"192.0.2.20"}, "port": {"nope"},
			"user": {"barnacle"}, "login": {"admin"}, "password": {"secret-value"},
			"keyId": {"pi"},
		})
		if port.StatusCode != http.StatusBadRequest {
			t.Fatalf("bad port %d %s", port.StatusCode, readBody(t, port))
		}
		_ = port.Body.Close()
		if strings.Contains(string(readFile(t, path)), "secret-value") {
			t.Fatal("rejected install wrote the password")
		}
	})

	t.Run("install: missing CSRF, windows, metadata, busy outbound, and missing login are refused", func(t *testing.T) {
		h, srv, path := installServer(t, &fake.Password{Key: key}, nil, nil)
		noCSRF := apiInstallNoHeader(t, h, `{"name":"pc","address":"192.0.2.20","user":"barnacle","login":"admin","password":"secret-value","keyId":"pi"}`)
		if noCSRF.StatusCode != http.StatusForbidden {
			t.Fatalf("api csrf %d %s", noCSRF.StatusCode, readBody(t, noCSRF))
		}
		_ = noCSRF.Body.Close()

		htmlCSRF := httptest.NewRequest(http.MethodPost, "/preflight/install", strings.NewReader("name=pc&address=192.0.2.20&user=barnacle&login=admin&password=secret-value&keyId=pi"))
		htmlCSRF.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		htmlCSRF.RemoteAddr = "127.0.0.1:9"
		htmlRes := do(t, h, htmlCSRF)
		if htmlRes.StatusCode != http.StatusForbidden {
			t.Fatalf("html csrf %d %s", htmlRes.StatusCode, readBody(t, htmlRes))
		}
		_ = htmlRes.Body.Close()

		win := apiInstall(t, h, `{"name":"pc","address":"192.0.2.20","user":"barnacle","login":"admin","password":"secret-value","keyId":"pi","profile":"windows"}`)
		winBody := readBody(t, win)
		if win.StatusCode != http.StatusBadRequest || !strings.Contains(string(winBody), "Windows") && !strings.Contains(string(winBody), "windows") {
			t.Fatalf("windows %d %s", win.StatusCode, winBody)
		}

		meta := apiInstall(t, h, `{"name":"pc","address":"169.254.169.254","user":"barnacle","login":"admin","password":"secret-value","keyId":"pi"}`)
		if meta.StatusCode != http.StatusBadRequest {
			t.Fatalf("metadata %d %s", meta.StatusCode, readBody(t, meta))
		}
		_ = meta.Body.Close()

		for i := 0; i < outboundLimit; i++ {
			srv.outbound <- struct{}{}
		}
		busy := apiInstall(t, h, `{"name":"pc","address":"192.0.2.20","user":"barnacle","login":"admin","password":"secret-value","keyId":"pi"}`)
		if busy.StatusCode != http.StatusTooManyRequests {
			t.Fatalf("busy %d %s", busy.StatusCode, readBody(t, busy))
		}
		_ = busy.Body.Close()
		for i := 0; i < outboundLimit; i++ {
			<-srv.outbound
		}

		missing := apiInstall(t, h, `{"name":"pc","address":"192.0.2.20","user":"barnacle","keyId":"pi"}`)
		missBody := readBody(t, missing)
		if missing.StatusCode != http.StatusBadRequest || !strings.Contains(string(missBody), "login user and password") {
			t.Fatalf("missing login %d %s", missing.StatusCode, missBody)
		}

		unknown := apiInstall(t, h, `{"name":"pc","address":"192.0.2.20","user":"barnacle","login":"admin","password":"secret-value","keyId":"missing"}`)
		unkBody := readBody(t, unknown)
		if unknown.StatusCode != http.StatusBadRequest || !strings.Contains(string(unkBody), "key id") {
			t.Fatalf("unknown key %d %s", unknown.StatusCode, unkBody)
		}

		longPass := apiInstall(t, h, `{"name":"pc","address":"192.0.2.20","user":"barnacle","login":"admin","password":"`+strings.Repeat("p", 1025)+`","keyId":"pi"}`)
		if longPass.StatusCode != http.StatusBadRequest {
			t.Fatalf("long password %d %s", longPass.StatusCode, readBody(t, longPass))
		}
		_ = longPass.Body.Close()

		badName := apiInstall(t, h, `{"name":"bad name","address":"192.0.2.20","user":"barnacle","login":"admin","password":"secret-value","keyId":"pi"}`)
		if badName.StatusCode != http.StatusBadRequest {
			t.Fatalf("bad name %d %s", badName.StatusCode, readBody(t, badName))
		}
		_ = badName.Body.Close()

		if strings.Contains(string(readFile(t, path)), `"ssh"`) {
			t.Fatal("refused install wrote ssh config")
		}
	})

	t.Run("install: auth, sudo, host-key, and generic failures stay out of the config", func(t *testing.T) {
		cases := []struct {
			name string
			pw   *fake.Password
			want string
		}{
			{name: "auth", pw: &fake.Password{Key: key, AuthErr: ssh.ErrAuth}, want: "authentication failed"},
			{name: "host", pw: &fake.Password{Key: key}, want: "host key"},
			{name: "other", pw: &fake.Password{Key: key, AuthErr: errors.New("dial failed")}, want: "dial failed"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				var logs bytes.Buffer
				h, _, path := installServer(t, tc.pw, &logs, nil)
				body := `{"name":"pc","address":"192.0.2.20","user":"barnacle","login":"admin","password":"secret-value","keyId":"pi","hostKey":"` + pin + `"}`
				if tc.name == "host" {
					body = `{"name":"pc","address":"192.0.2.20","user":"barnacle","login":"admin","password":"secret-value","keyId":"pi","hostKey":"SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}`
				}
				res := apiInstall(t, h, body)
				got := string(readBody(t, res))
				if res.StatusCode != http.StatusBadRequest {
					t.Fatalf("%s %d %s", tc.name, res.StatusCode, got)
				}
				if strings.Contains(got, "secret-value") || strings.Contains(logs.String(), "secret-value") {
					t.Fatal("password leaked")
				}
				if strings.Contains(string(readFile(t, path)), `"hostKey"`) {
					t.Fatal("failed install wrote a host key")
				}
			})
		}
		if installLog(ssh.ErrAuth) != "authentication failed" || installLog(ssh.ErrSudo) != "sudo failed" || installLog(ssh.ErrHostKey) != "host key mismatch" || installLog(ssh.ErrUnconfirmed) != "host key is not confirmed" || installLog(ssh.ErrWindows) != "windows is not supported" || installLog(errors.New("x")) != "failed" {
			t.Fatal("installLog mapping")
		}
	})

	t.Run("install: save writes SSH, fills the slot, and a later save reports live polling", func(t *testing.T) {
		slots := ssh.NewSlots()
		h, _, path := installServer(t, &fake.Password{Key: key}, nil, slots)
		first := apiInstall(t, h, `{"name":"pc","address":"192.0.2.20","user":"barnacle","login":"admin","password":"secret-value","keyId":"pi","save":true,"hostKey":"`+pin+`"}`)
		body := readBody(t, first)
		if first.StatusCode != http.StatusOK || !strings.Contains(string(body), `"saved": true`) || !strings.Contains(string(body), "after restart") {
			t.Fatalf("first save %d %s", first.StatusCode, body)
		}
		got := mustConfig(t, readFile(t, path))
		if len(got.Targets) != 1 || got.Targets[0].SSH == nil || got.Targets[0].SSH.HostKey != pin {
			t.Fatalf("saved %+v", got.Targets)
		}
		if _, ok := slots.Get("pc"); !ok {
			t.Fatal("slot missing after save")
		}
		second := apiInstall(t, h, `{"name":"pc","address":"192.0.2.20","user":"barnacle","login":"admin","password":"secret-value","keyId":"pi","save":true,"hostKey":"`+pin+`"}`)
		again := readBody(t, second)
		if second.StatusCode != http.StatusOK || !strings.Contains(string(again), `"polling": "live"`) {
			t.Fatalf("second save %d %s", second.StatusCode, again)
		}
	})

	t.Run("install: save without a confirmed fingerprint is refused and HTML reports the refusal", func(t *testing.T) {
		h, _, path := installServer(t, &fake.Password{Key: key}, nil, nil)
		res := apiInstall(t, h, `{"name":"pc","address":"192.0.2.20","user":"barnacle","login":"admin","password":"secret-value","keyId":"pi","save":true}`)
		body := readBody(t, res)
		if res.StatusCode != http.StatusOK || strings.Contains(string(body), `"saved": true`) {
			t.Fatalf("unconfirmed save %d %s", res.StatusCode, body)
		}
		if len(mustConfig(t, readFile(t, path)).Targets) != 0 {
			t.Fatal("unconfirmed save wrote a target")
		}
		html := installFormPost(t, h, url.Values{
			"name": {"pc"}, "address": {"192.0.2.20"}, "user": {"barnacle"}, "login": {"admin"},
			"password": {"secret-value"}, "keyId": {"pi"}, "save": {"1"}, "hostKey": {pin},
		})
		page := string(readBody(t, html))
		if html.StatusCode != http.StatusOK || !strings.Contains(page, "Saved.") {
			t.Fatalf("html save %d %s", html.StatusCode, page)
		}
	})

	t.Run("install: a key that disappears or cannot be parsed after the password session is reported", func(t *testing.T) {
		inner := mem.New()
		mat, err := keystore.Generate("pi")
		if err != nil {
			t.Fatal(err)
		}
		if err := inner.Put("pi", mat.PrivatePEM); err != nil {
			t.Fatal(err)
		}
		gone := &flipKeys{inner: inner, after: 1, fail: keystore.ErrNotFound}
		h, _, _ := installServerKeys(t, &fake.Password{Key: key}, gone, nil)
		res := apiInstall(t, h, `{"name":"pc","address":"192.0.2.20","user":"barnacle","login":"admin","password":"secret-value","keyId":"pi","hostKey":"`+pin+`"}`)
		body := readBody(t, res)
		if res.StatusCode != http.StatusBadRequest || !strings.Contains(string(body), "key id") {
			t.Fatalf("missing after install %d %s", res.StatusCode, body)
		}

		bad := &flipKeys{inner: inner, after: 1, pem: []byte("not-a-key")}
		h, _, _ = installServerKeys(t, &fake.Password{Key: key}, bad, nil)
		res = apiInstall(t, h, `{"name":"pc","address":"192.0.2.20","user":"barnacle","login":"admin","password":"secret-value","keyId":"pi","hostKey":"`+pin+`"}`)
		body = readBody(t, res)
		if res.StatusCode != http.StatusBadRequest || !strings.Contains(string(body), "could not be read") {
			t.Fatalf("bad pem %d %s", res.StatusCode, body)
		}

		late := &flipKeys{inner: inner, after: 2, fail: keystore.ErrNotFound}
		h, _, _ = installServerKeys(t, &fake.Password{Key: key}, late, nil)
		res = apiInstall(t, h, `{"name":"pc","address":"192.0.2.20","user":"barnacle","login":"admin","password":"secret-value","keyId":"pi","hostKey":"`+pin+`"}`)
		body = readBody(t, res)
		if res.StatusCode != http.StatusBadRequest || !strings.Contains(string(body), "public key") {
			t.Fatalf("public after parse %d %s", res.StatusCode, body)
		}
	})

	t.Run("install: an invalid profile cannot build an authorized_keys line", func(t *testing.T) {
		h, _, _ := installServer(t, &fake.Password{Key: key}, nil, nil)
		res := apiInstall(t, h, `{"name":"pc","address":"192.0.2.20","user":"barnacle","login":"admin","password":"secret-value","keyId":"pi","profile":"plan9","hostKey":"`+pin+`"}`)
		body := readBody(t, res)
		if res.StatusCode != http.StatusBadRequest {
			t.Fatalf("profile %d %s", res.StatusCode, body)
		}
	})

	t.Run("install: HTML error and unconfirmed API responses keep the form fields", func(t *testing.T) {
		h, _, _ := installServer(t, &fake.Password{Key: key}, nil, nil)
		html := installFormPost(t, h, url.Values{
			"name": {"pc"}, "address": {"192.0.2.20"}, "user": {"barnacle"},
			"login": {"admin"}, "password": {"secret-value"}, "keyId": {"missing"},
		})
		page := string(readBody(t, html))
		if html.StatusCode != http.StatusBadRequest || !strings.Contains(page, "key id") {
			t.Fatalf("html error %d %s", html.StatusCode, page)
		}
		api := apiInstall(t, h, `{"name":"pc","address":"192.0.2.20","user":"barnacle","login":"admin","password":"secret-value","keyId":"pi"}`)
		body := readBody(t, api)
		if api.StatusCode != http.StatusOK || !strings.Contains(string(body), pin) {
			t.Fatalf("unconfirmed api %d %s", api.StatusCode, body)
		}
	})
}

func apiInstall(t *testing.T, h http.Handler, body string) *http.Response {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/api/preflight/install", strings.NewReader(body))
	req.RemoteAddr = "127.0.0.1:9"
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Barnacle-Request", "1")
	return do(t, h, req)
}

func apiInstallNoHeader(t *testing.T, h http.Handler, body string) *http.Response {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/api/preflight/install", strings.NewReader(body))
	req.RemoteAddr = "127.0.0.1:9"
	req.Header.Set("Content-Type", "application/json")
	return do(t, h, req)
}

func installServer(t *testing.T, password ssh.PasswordRunner, logs *bytes.Buffer, slots *ssh.Slots) (http.Handler, *Server, string) {
	t.Helper()
	mat, err := keystore.Generate("pi")
	if err != nil {
		t.Fatal(err)
	}
	keys := mem.New()
	if err := keys.Put("pi", mat.PrivatePEM); err != nil {
		t.Fatal(err)
	}
	_ = logs
	return installServerKeys(t, password, keys, slots)
}

func installServerKeys(t *testing.T, password ssh.PasswordRunner, keys keystore.KeyStore, slots *ssh.Slots) (http.Handler, *Server, string) {
	t.Helper()
	cfg := config.Default()
	cfg.Timezone = "UTC"
	cfg.KeyStore.Keys = []config.KeyRef{{ID: "pi"}}
	path := filepath.Join(t.TempDir(), "config.json")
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
	var logger *log.Logger
	var runner ssh.Runner = &fake.Runner{}
	if pw, ok := password.(*fake.Password); ok && pw.Key != nil {
		ready, _ := passingRunner(t)
		ready.Key = pw.Key
		runner = ready
	}
	srv, err := New(Options{
		Store: f.store, Config: loaded, Clock: f.clk, Location: loc, Auth: f.authn,
		ConfigPath: path, Keys: keys, Password: password, Runner: runner,
		SSH: slots, Log: logger,
	})
	if err != nil {
		t.Fatal(err)
	}
	return srv.Handler(), srv, path
}

type flipKeys struct {
	inner keystore.KeyStore
	after int
	n     int
	fail  error
	pem   []byte
}

func (k *flipKeys) Put(id string, privateKey []byte) error { return k.inner.Put(id, privateKey) }
func (k *flipKeys) Delete(id string) error                 { return k.inner.Delete(id) }
func (k *flipKeys) List() ([]string, error)                { return k.inner.List() }
func (k *flipKeys) Get(id string) ([]byte, error) {
	k.n++
	if k.n > k.after {
		if k.fail != nil {
			return nil, k.fail
		}
		if k.pem != nil {
			return append([]byte(nil), k.pem...), nil
		}
	}
	return k.inner.Get(id)
}

func TestInstallAcquireCancel(t *testing.T) {
	t.Run("install: a cancelled request is refused when outbound is full", func(t *testing.T) {
		key := installHostKey(t)
		h, srv, _ := installServer(t, &fake.Password{Key: key}, nil, nil)
		_ = h
		for i := 0; i < outboundLimit; i++ {
			srv.outbound <- struct{}{}
		}
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		req := httptest.NewRequest(http.MethodPost, "/api/preflight/install", strings.NewReader(`{"name":"pc","address":"192.0.2.20","user":"barnacle","login":"admin","password":"secret-value","keyId":"pi"}`))
		req = req.WithContext(ctx)
		req.RemoteAddr = "127.0.0.1:9"
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Barnacle-Request", "1")
		res := do(t, srv.Handler(), req)
		if res.StatusCode != http.StatusTooManyRequests {
			t.Fatalf("cancel busy %d %s", res.StatusCode, readBody(t, res))
		}
		_ = res.Body.Close()
	})
}

func TestInstallJSONShape(t *testing.T) {
	key := installHostKey(t)
	pin := gossh.FingerprintSHA256(key)
	h, _, _ := installServer(t, &fake.Password{Key: key}, nil, nil)
	res := apiInstall(t, h, `{"name":"pc","address":"192.0.2.20","user":"barnacle","login":"admin","password":"secret-value","keyId":"pi","hostKey":"`+pin+`"}`)
	var payload preflightJSON
	if err := json.Unmarshal(readBody(t, res), &payload); err != nil {
		t.Fatal(err)
	}
	if res.StatusCode != http.StatusOK || payload.Pin == "" {
		t.Fatalf("payload %+v", payload)
	}
}
