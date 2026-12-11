// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package web

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/seanmcadam/barnacle/internal/auth/local"
	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/keystore"
	"github.com/seanmcadam/barnacle/internal/keystore/mem"
	"github.com/seanmcadam/barnacle/internal/timefmt"
	"golang.org/x/crypto/bcrypt"
)

func TestKeysHTTP(t *testing.T) {
	t.Run("keys: the HTTP body has the public key and a command= line, and no private key", func(t *testing.T) {
		h, ks := keyServer(t, config.ModeKeystore, false)
		body := postKey(t, h, url.Values{
			"id": {"ci"}, "comment": {"pc"}, "profile": {"linux"}, "smart": {"1"}, "from": {"192.0.2.10"},
		})
		if strings.Contains(body, "PRIVATE KEY") || strings.Contains(body, "OPENSSH PRIVATE") {
			t.Fatal("private key leaked into the HTTP body")
		}
		var doc keyJSON
		if err := json.Unmarshal([]byte(body), &doc); err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(doc.PublicKey, "ssh-ed25519 ") || !strings.Contains(doc.AuthorizedKeys, "command=") {
			t.Fatalf("%+v", doc)
		}
		if !strings.Contains(doc.AuthorizedKeys, `from="192.0.2.10"`) || !strings.Contains(doc.AuthorizedKeys, "-n standby") {
			t.Fatalf("authorized line\n%s", doc.AuthorizedKeys)
		}
		ids, err := ks.List()
		if err != nil || len(ids) != 1 || ids[0] != "ci" {
			t.Fatalf("stored %v %v", ids, err)
		}
		page := mustOK(t, h, "/keys")
		if !strings.Contains(page, "ssh-ed25519 ") || strings.Contains(page, "PRIVATE KEY") {
			t.Fatal("list page")
		}
	})

	t.Run("keys: include-keys download decrypts with the export passphrase", func(t *testing.T) {
		h, _ := keyServer(t, config.ModeKeystore, false)
		postKey(t, h, url.Values{"id": {"ci"}, "profile": {"linux"}})
		res := do(t, h, formReq(http.MethodPost, "/api/keys/export", url.Values{"passphrase": {"correct horse"}}))
		defer func() { _ = res.Body.Close() }()
		doc, err := io.ReadAll(res.Body)
		if err != nil {
			t.Fatal(err)
		}
		if res.StatusCode != http.StatusOK {
			t.Fatalf("%d %s", res.StatusCode, doc)
		}
		if strings.Contains(string(doc), "PRIVATE KEY") || strings.Contains(string(doc), "ssh-ed25519") {
			t.Fatal("export document contains key material in the clear")
		}
		restored := mem.New()
		if err := keystore.Restore(doc, "correct horse", restored); err != nil {
			t.Fatal(err)
		}
		pem, err := restored.Get("ci")
		if err != nil {
			t.Fatal(err)
		}
		pub, err := keystore.PublicLine(pem)
		if err != nil || !strings.HasPrefix(pub, "ssh-ed25519 ") {
			t.Fatalf("restored %v %q", err, pub)
		}
		wrong := mem.New()
		if err := keystore.Restore(doc, "nope", wrong); err == nil {
			t.Fatal("wrong passphrase restored")
		}
		if ids, err := wrong.List(); err != nil || len(ids) != 0 {
			t.Fatalf("wrong passphrase wrote %v", ids)
		}
	})

	t.Run("auth local: GET /keys with no session redirects to login", func(t *testing.T) {
		f := newFixture(t, wireNow())
		hash, err := bcrypt.GenerateFromPassword([]byte("secret"), bcrypt.MinCost)
		if err != nil {
			t.Fatal(err)
		}
		f.cfg.Auth = config.AuthConfig{Mode: config.AuthLocal, Users: []config.User{{Name: "ada", PasswordHash: string(hash)}}}
		a, err := local.New(local.Options{Users: []local.User{{Name: "ada", Hash: string(hash)}}, Clock: f.clk})
		if err != nil {
			t.Fatal(err)
		}
		f.authn = a
		f.login = a
		res := do(t, f.handler(t), httptest.NewRequest(http.MethodGet, "/keys", nil))
		defer func() { _ = res.Body.Close() }()
		if res.StatusCode != http.StatusSeeOther {
			t.Fatalf("status %d", res.StatusCode)
		}
	})
}

func keyServer(t *testing.T, mode string, inlineAck bool) (http.Handler, keystore.KeyStore) {
	t.Helper()
	f := newFixture(t, wireNow())
	f.cfg.KeyStore.Mode = mode
	f.cfg.KeyStore.InlineAck = inlineAck
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	if err := config.Save(path, f.cfg); err != nil {
		t.Fatal(err)
	}
	loc, err := timefmt.LoadZone(f.cfg.Timezone)
	if err != nil {
		t.Fatal(err)
	}
	ks := mem.New()
	srv, err := New(Options{
		Store: f.store, Config: f.cfg, Clock: f.clk, Location: loc,
		Auth: f.authn, ConfigPath: path, Keys: ks,
	})
	if err != nil {
		t.Fatal(err)
	}
	return srv.Handler(), ks
}

func postKey(t *testing.T, h http.Handler, form url.Values) string {
	t.Helper()
	res := do(t, h, formReq(http.MethodPost, "/api/keys", form))
	defer func() { _ = res.Body.Close() }()
	body, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	if res.StatusCode != http.StatusOK {
		t.Fatalf("%d %s", res.StatusCode, body)
	}
	return string(body)
}

func formReq(method, path string, form url.Values) *http.Request {
	req := httptest.NewRequest(method, path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return req
}
