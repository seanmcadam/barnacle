// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package web

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/seanmcadam/barnacle/internal/collect/ssh"
	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/keystore"
	"github.com/seanmcadam/barnacle/internal/keystore/mem"
	"github.com/seanmcadam/barnacle/internal/timefmt"
)

func TestPreflightHTTPErrors(t *testing.T) {
	runner, pin := passingRunner(t)

	t.Run("preflight: malformed JSON, oversized bodies, missing fields, and a bad port are 400", func(t *testing.T) {
		h, path := preflightHandler(t, sshTarget(pin), runner)
		bad := preflightJSONPost(t, h, "/api/preflight", `{`)
		if bad.StatusCode != http.StatusBadRequest {
			t.Fatalf("bad json %d %s", bad.StatusCode, readBody(t, bad))
		}
		_ = bad.Body.Close()

		huge := preflightJSONPost(t, h, "/api/preflight", `{"name":"`+strings.Repeat("a", maxFormBytes)+`"}`)
		if huge.StatusCode != http.StatusBadRequest {
			t.Fatalf("oversized json %d %s", huge.StatusCode, readBody(t, huge))
		}
		_ = huge.Body.Close()

		missing := preflightJSONPost(t, h, "/api/preflight", `{"name":"pc","address":"192.0.2.20"}`)
		missBody := readBody(t, missing)
		if missing.StatusCode != http.StatusBadRequest || !strings.Contains(string(missBody), "required") {
			t.Fatalf("missing %d %s", missing.StatusCode, missBody)
		}

		port := preflightJSONPost(t, h, "/api/preflight", `{"name":"pc","address":"192.0.2.20","user":"barnacle","keyId":"pi","port":70000}`)
		if port.StatusCode != http.StatusBadRequest {
			t.Fatalf("port %d %s", port.StatusCode, readBody(t, port))
		}
		_ = port.Body.Close()

		token := csrfFromGET(t, h, "/preflight")
		over := httptest.NewRequest(http.MethodPost, "/preflight", strings.NewReader("csrf="+token+"&name="+strings.Repeat("n", maxFormBytes)))
		over.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		over.AddCookie(&http.Cookie{Name: csrfCookie, Value: token})
		overRes := do(t, h, over)
		if overRes.StatusCode != http.StatusBadRequest {
			t.Fatalf("oversized form %d %s", overRes.StatusCode, readBody(t, overRes))
		}
		_ = overRes.Body.Close()

		formPort := preflightFormPost(t, h, url.Values{
			"name": {"pc"}, "address": {"192.0.2.20"}, "user": {"barnacle"}, "keyId": {"pi"}, "port": {"nope"},
		})
		if formPort.StatusCode != http.StatusBadRequest {
			t.Fatalf("form port %d %s", formPort.StatusCode, readBody(t, formPort))
		}
		_ = formPort.Body.Close()

		if mustConfig(t, readFile(t, path)).Targets[0].Address != "192.0.2.20" {
			t.Fatal("rejected preflight changed the address")
		}
	})

	t.Run("preflight: JSON without the API header and HTML without CSRF are 403", func(t *testing.T) {
		h, _ := preflightHandler(t, sshTarget(pin), runner)
		req := httptest.NewRequest(http.MethodPost, "/api/preflight", strings.NewReader(`{"name":"pc","address":"192.0.2.20","user":"barnacle","keyId":"pi"}`))
		req.Header.Set("Content-Type", "application/json")
		res := do(t, h, req)
		if res.StatusCode != http.StatusForbidden {
			t.Fatalf("api csrf %d %s", res.StatusCode, readBody(t, res))
		}
		_ = res.Body.Close()

		html := httptest.NewRequest(http.MethodPost, "/preflight", strings.NewReader("name=pc&address=192.0.2.20&user=barnacle&keyId=pi"))
		html.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		htmlRes := do(t, h, html)
		if htmlRes.StatusCode != http.StatusForbidden {
			t.Fatalf("html csrf %d %s", htmlRes.StatusCode, readBody(t, htmlRes))
		}
		_ = htmlRes.Body.Close()
	})

	t.Run("preflight: metadata, unknown key, invalid profile, and a busy outbound slot are refused", func(t *testing.T) {
		h, srv, path := preflightServer(t, sshTarget(pin), runner, nil)
		meta := preflightJSONPost(t, h, "/api/preflight", `{"name":"pc","address":"169.254.169.254","user":"barnacle","keyId":"pi"}`)
		if meta.StatusCode != http.StatusBadRequest {
			t.Fatalf("metadata %d %s", meta.StatusCode, readBody(t, meta))
		}
		_ = meta.Body.Close()

		unknown := preflightJSONPost(t, h, "/api/preflight", `{"name":"pc","address":"192.0.2.20","user":"barnacle","keyId":"nope"}`)
		unkBody := readBody(t, unknown)
		if unknown.StatusCode != http.StatusBadRequest || !strings.Contains(string(unkBody), "key id") {
			t.Fatalf("unknown key %d %s", unknown.StatusCode, unkBody)
		}

		profile := preflightJSONPost(t, h, "/api/preflight", `{"name":"pc","address":"192.0.2.20","user":"barnacle","keyId":"pi","profile":"plan9","hostKey":"`+pin+`"}`)
		if profile.StatusCode != http.StatusBadRequest {
			t.Fatalf("profile %d %s", profile.StatusCode, readBody(t, profile))
		}
		_ = profile.Body.Close()

		for i := 0; i < outboundLimit; i++ {
			srv.outbound <- struct{}{}
		}
		busy := preflightJSONPost(t, h, "/api/preflight", `{"name":"pc","address":"192.0.2.20","user":"barnacle","keyId":"pi","hostKey":"`+pin+`"}`)
		if busy.StatusCode != http.StatusTooManyRequests {
			t.Fatalf("busy %d %s", busy.StatusCode, readBody(t, busy))
		}
		_ = busy.Body.Close()
		for i := 0; i < outboundLimit; i++ {
			<-srv.outbound
		}

		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		for i := 0; i < outboundLimit; i++ {
			srv.outbound <- struct{}{}
		}
		req := httptest.NewRequest(http.MethodPost, "/api/preflight", strings.NewReader(`{"name":"pc","address":"192.0.2.20","user":"barnacle","keyId":"pi"}`))
		req = req.WithContext(ctx)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Barnacle-Request", "1")
		cancelRes := do(t, h, req)
		if cancelRes.StatusCode != http.StatusTooManyRequests {
			t.Fatalf("cancel busy %d %s", cancelRes.StatusCode, readBody(t, cancelRes))
		}
		_ = cancelRes.Body.Close()

		if mustConfig(t, readFile(t, path)).Targets[0].SSH.HostKey != pin {
			t.Fatal("refused preflight changed the pin")
		}
	})

	t.Run("preflight: a key that cannot be parsed or whose public line fails is reported", func(t *testing.T) {
		inner := mem.New()
		mat, err := keystore.Generate("pi")
		if err != nil {
			t.Fatal(err)
		}
		if err := inner.Put("pi", mat.PrivatePEM); err != nil {
			t.Fatal(err)
		}
		h, _ := preflightHandlerKeys(t, sshTarget(pin), runner, &flipKeys{inner: inner, after: 0, pem: []byte("not-a-key")})
		res := preflightJSONPost(t, h, "/api/preflight", `{"name":"pc","address":"192.0.2.20","user":"barnacle","keyId":"pi","hostKey":"`+pin+`"}`)
		body := readBody(t, res)
		if res.StatusCode != http.StatusBadRequest || !strings.Contains(string(body), "could not be read") {
			t.Fatalf("bad pem %d %s", res.StatusCode, body)
		}

		h, _ = preflightHandlerKeys(t, sshTarget(pin), runner, &flipKeys{inner: inner, after: 1, fail: keystore.ErrNotFound})
		res = preflightJSONPost(t, h, "/api/preflight", `{"name":"pc","address":"192.0.2.20","user":"barnacle","keyId":"pi","hostKey":"`+pin+`"}`)
		body = readBody(t, res)
		if res.StatusCode != http.StatusBadRequest || !strings.Contains(string(body), "public key") {
			t.Fatalf("public %d %s", res.StatusCode, body)
		}
	})

	t.Run("preflight: save of an existing slot reports live polling and HTML mismatch stays unsaved", func(t *testing.T) {
		slots := ssh.NewSlots()
		slots.Put(ssh.Slot{Target: "pc", KeyID: "pi"})
		h, _, path := preflightServer(t, sshTarget(pin), runner, slots)
		res := preflightJSONPost(t, h, "/api/preflight", `{"name":"pc","address":"192.0.2.20","user":"barnacle","keyId":"pi","save":true,"hostKey":"`+pin+`"}`)
		body := readBody(t, res)
		if res.StatusCode != http.StatusOK || !strings.Contains(string(body), `"saved": true`) || !strings.Contains(string(body), `"polling": "live"`) {
			t.Fatalf("live save %d %s", res.StatusCode, body)
		}
		if mustConfig(t, readFile(t, path)).Targets[0].SSH.User != "barnacle" {
			t.Fatal("save did not keep the target")
		}

		html, htmlPath := preflightHandler(t, config.Default(), runner)
		form := preflightFormPost(t, html, url.Values{
			"name": {"nas"}, "address": {"192.0.2.30"}, "user": {"barnacle"}, "keyId": {"pi"},
			"save": {"1"}, "hostKey": {"SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"},
		})
		page := string(readBody(t, form))
		if form.StatusCode != http.StatusOK || strings.Contains(page, "Saved.") {
			t.Fatalf("html mismatch %d %s", form.StatusCode, page)
		}
		if !strings.Contains(page, "does not match") {
			t.Fatalf("mismatch hint missing\n%s", page)
		}
		if len(mustConfig(t, readFile(t, htmlPath)).Targets) != 0 {
			t.Fatal("mismatch wrote a target")
		}
	})

	t.Run("preflight: confirmHintWhen covers an empty pin and a generic error", func(t *testing.T) {
		if got := confirmHintWhen(ssh.ErrUnconfirmed, "", "before saving"); !strings.Contains(got, "before saving") {
			t.Fatalf("empty pin %q", got)
		}
		if got := confirmHintWhen(ssh.ErrHostKey, pin, "before saving"); !strings.Contains(got, "does not match") {
			t.Fatalf("mismatch %q", got)
		}
		if got := confirmHintWhen(errCSRF, pin, "before saving"); got != errCSRF.Error() {
			t.Fatalf("generic %q", got)
		}
	})
}

func preflightServer(t *testing.T, cfg config.Config, runner ssh.Runner, slots *ssh.Slots) (http.Handler, *Server, string) {
	t.Helper()
	return preflightServerKeys(t, cfg, runner, nil, slots)
}

func preflightHandlerKeys(t *testing.T, cfg config.Config, runner ssh.Runner, keys keystore.KeyStore) (http.Handler, string) {
	t.Helper()
	h, _, path := preflightServerKeys(t, cfg, runner, keys, nil)
	return h, path
}

func preflightServerKeys(t *testing.T, cfg config.Config, runner ssh.Runner, keys keystore.KeyStore, slots *ssh.Slots) (http.Handler, *Server, string) {
	t.Helper()
	if keys == nil {
		mat, err := keystore.Generate("pi")
		if err != nil {
			t.Fatal(err)
		}
		store := mem.New()
		if err := store.Put("pi", mat.PrivatePEM); err != nil {
			t.Fatal(err)
		}
		keys = store
	}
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
	f := newFixture(t, time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC))
	srv, err := New(Options{
		Store: f.store, Config: loaded, Clock: f.clk, Location: loc, Auth: f.authn,
		ConfigPath: path, Keys: keys, Runner: runner, SSH: slots,
	})
	if err != nil {
		t.Fatal(err)
	}
	return srv.Handler(), srv, path
}
