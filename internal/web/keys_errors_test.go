// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package web

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/seanmcadam/barnacle/internal/collect/ssh"
	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/keystore"
	"github.com/seanmcadam/barnacle/internal/keystore/mem"
	"github.com/seanmcadam/barnacle/internal/timefmt"
)

func TestKeysPostErrors(t *testing.T) {
	h, ks := keyServer(t, config.ModeKeystore, false)

	oversized := httptest.NewRequest(http.MethodPost, "/api/keys", strings.NewReader("id="+strings.Repeat("a", maxFormBytes+10)))
	oversized.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	oversized.Header.Set("X-Barnacle-Request", "1")
	res := do(t, h, oversized)
	if res.StatusCode != http.StatusBadRequest {
		t.Fatalf("oversized %d %s", res.StatusCode, readBody(t, res))
	}
	_ = res.Body.Close()

	badID := do(t, h, apiFormReq(http.MethodPost, "/api/keys", url.Values{"id": {"../x"}, "profile": {"linux"}}))
	if badID.StatusCode != http.StatusBadRequest {
		t.Fatalf("bad id %d %s", badID.StatusCode, readBody(t, badID))
	}
	_ = badID.Body.Close()

	postKey(t, h, url.Values{"id": {"ci"}})
	dup := do(t, h, apiFormReq(http.MethodPost, "/api/keys", url.Values{"id": {"ci"}, "profile": {"linux"}}))
	if dup.StatusCode != http.StatusConflict {
		t.Fatalf("duplicate %d %s", dup.StatusCode, readBody(t, dup))
	}
	_ = dup.Body.Close()

	badProfile := do(t, h, apiFormReq(http.MethodPost, "/api/keys", url.Values{"id": {"other"}, "profile": {"plan9"}}))
	if badProfile.StatusCode != http.StatusBadRequest {
		t.Fatalf("profile %d %s", badProfile.StatusCode, readBody(t, badProfile))
	}
	_ = badProfile.Body.Close()

	smartOn := postKey(t, h, url.Values{"id": {"smarton"}, "profile": {"linux"}, "smart": {"on"}})
	if !strings.Contains(smartOn, "smartctl") {
		t.Fatalf("smart on line %s", smartOn)
	}
	smartTrue := postKey(t, h, url.Values{"id": {"smarttrue"}, "profile": {"linux"}, "smart": {"true"}})
	if !strings.Contains(smartTrue, "smartctl") {
		t.Fatalf("smart true line %s", smartTrue)
	}

	html, path, store := keyHTMLServer(t, config.ModeKeystore, false, mem.New())
	token := csrfOf(t, editorGet(t, html, "/keys"))
	badHTML := postFormCookie(t, html, "/keys", token, url.Values{
		"csrf": {token}, "id": {"../x"}, "profile": {"linux"},
	})
	if badHTML.StatusCode != http.StatusBadRequest || !strings.Contains(string(readBody(t, badHTML)), "key id") {
		t.Fatalf("html bad id %d", badHTML.StatusCode)
	}
	okHTML := postFormCookie(t, html, "/keys", token, url.Values{
		"csrf": {token}, "id": {"edge"}, "profile": {"linux"}, "comment": {"pc"},
	})
	if okHTML.StatusCode != http.StatusOK {
		t.Fatalf("html create %d %s", okHTML.StatusCode, readBody(t, okHTML))
	}
	_ = okHTML.Body.Close()
	if _, err := store.Get("edge"); err != nil {
		t.Fatal(err)
	}
	_ = path

	prev := generateKey
	t.Cleanup(func() { generateKey = prev })
	generateKey = func(comment string) (keystore.Material, error) {
		mat, err := keystore.Generate(comment)
		if err != nil {
			return mat, err
		}
		mat.Public = "not-a-public-key"
		return mat, nil
	}
	badLine := do(t, h, apiFormReq(http.MethodPost, "/api/keys", url.Values{
		"id": {"quoted"}, "profile": {"linux"},
	}))
	if badLine.StatusCode != http.StatusBadRequest {
		t.Fatalf("authorized line %d %s", badLine.StatusCode, readBody(t, badLine))
	}
	_ = badLine.Body.Close()
	if _, err := ks.Get("quoted"); !errors.Is(err, keystore.ErrNotFound) {
		t.Fatalf("quoted key remained: %v", err)
	}
}

func TestKeysPostStoreAndGenerateErrors(t *testing.T) {
	h, _ := keyServer(t, config.ModeKeystore, false)
	prev := generateKey
	t.Cleanup(func() { generateKey = prev })
	generateKey = func(string) (keystore.Material, error) {
		return keystore.Material{}, errors.New("keystore: generate failed")
	}
	res := do(t, h, apiFormReq(http.MethodPost, "/api/keys", url.Values{"id": {"ci"}, "profile": {"linux"}}))
	if res.StatusCode != http.StatusInternalServerError {
		t.Fatalf("generate %d %s", res.StatusCode, readBody(t, res))
	}
	_ = res.Body.Close()
	generateKey = prev

	failing, _ := keyServerStore(t, config.ModeKeystore, false, getErrStore{KeyStore: mem.New(), err: errors.New("keystore: disk failed")})
	res = do(t, failing, apiFormReq(http.MethodPost, "/api/keys", url.Values{"id": {"ci"}, "profile": {"linux"}}))
	if res.StatusCode != http.StatusBadRequest {
		t.Fatalf("get error %d %s", res.StatusCode, readBody(t, res))
	}
	_ = res.Body.Close()

	putFail, _ := keyServerStore(t, config.ModeKeystore, false, putErrStore{KeyStore: mem.New(), err: errors.New("keystore: disk full")})
	res = do(t, putFail, apiFormReq(http.MethodPost, "/api/keys", url.Values{"id": {"ci"}, "profile": {"linux"}}))
	if res.StatusCode != http.StatusBadRequest {
		t.Fatalf("put error %d %s", res.StatusCode, readBody(t, res))
	}
	_ = res.Body.Close()

	nilKeys, _ := keyServerStore(t, config.ModeKeystore, false, nil)
	res = do(t, nilKeys, apiFormReq(http.MethodPost, "/api/keys", url.Values{"id": {"ci"}, "profile": {"linux"}}))
	if res.StatusCode != http.StatusBadRequest {
		t.Fatalf("nil store %d %s", res.StatusCode, readBody(t, res))
	}
	_ = res.Body.Close()
}

func TestKeysPostSetsSignerAndUpdatesExistingRef(t *testing.T) {
	f := newFixture(t, wireNow())
	f.cfg.KeyStore.Mode = config.ModeKeystore
	f.cfg.KeyStore.Keys = []config.KeyRef{{ID: "edge"}}
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	if err := config.Save(path, f.cfg); err != nil {
		t.Fatal(err)
	}
	ks := mem.New()
	slots := ssh.NewSlots()
	slots.Put(ssh.Slot{Target: "spare", KeyID: "edge", Pinned: "pin"})
	loc, err := timefmt.LoadZone(f.cfg.Timezone)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := New(Options{
		Store: f.store, Config: f.cfg, Clock: f.clk, Location: loc,
		Auth: f.authn, ConfigPath: path, Keys: ks, SSH: slots,
	})
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()
	postKey(t, h, url.Values{"id": {"edge"}, "profile": {"macos"}, "from": {"192.0.2.10"}})
	slot, ok := slots.Get("spare")
	if !ok || slot.Signer == nil {
		t.Fatalf("signer %+v ok=%v", slot, ok)
	}
	got := srv.config()
	if len(got.KeyStore.Keys) != 1 || got.KeyStore.Keys[0].Profile != ssh.ProfileMacOS || got.KeyStore.Keys[0].From != "192.0.2.10" {
		t.Fatalf("updated ref %+v", got.KeyStore.Keys)
	}
}

func TestKeysInlineMode(t *testing.T) {
	h, path, _ := keyHTMLServer(t, config.ModeInline, true, nil)
	token := csrfOf(t, editorGet(t, h, "/keys"))
	page := string(readBody(t, editorGet(t, h, "/keys")))
	if !strings.Contains(page, "Inline mode stores the private key") {
		t.Fatalf("inline warning missing\n%s", page)
	}
	created := postFormCookie(t, h, "/keys", token, url.Values{
		"csrf": {token}, "id": {"pi"}, "profile": {"linux"},
	})
	if created.StatusCode != http.StatusOK {
		t.Fatalf("inline create %d %s", created.StatusCode, readBody(t, created))
	}
	_ = created.Body.Close()
	saved := mustConfig(t, readFile(t, path))
	if len(saved.KeyStore.Keys) != 1 || saved.KeyStore.Keys[0].PrivateKey == "" {
		t.Fatalf("inline key %+v", saved.KeyStore.Keys)
	}
	page = mustOK(t, h, "/keys")
	if !strings.Contains(page, "ssh-ed25519 ") || strings.Contains(page, "PRIVATE KEY") {
		t.Fatal("inline list page")
	}

	dup := postFormCookie(t, h, "/keys", token, url.Values{
		"csrf": {token}, "id": {"pi"}, "profile": {"linux"},
	})
	if dup.StatusCode != http.StatusConflict {
		t.Fatalf("inline duplicate %d %s", dup.StatusCode, readBody(t, dup))
	}
	_ = dup.Body.Close()

	export := postFormCookie(t, h, "/api/keys/export", token, url.Values{
		"csrf": {token}, "passphrase": {"correct horse"},
	})
	if export.StatusCode != http.StatusBadRequest {
		t.Fatalf("inline export %d %s", export.StatusCode, readBody(t, export))
	}
	_ = export.Body.Close()

	plain := postFormCookie(t, h, "/api/keys/export", token, url.Values{"csrf": {token}})
	if plain.StatusCode != http.StatusOK {
		t.Fatalf("inline plain export %d %s", plain.StatusCode, readBody(t, plain))
	}
	if plain.Header.Get("X-Barnacle-Inline-Key") != "true" {
		t.Fatal("inline export missing warning header")
	}
	_ = plain.Body.Close()

	deleted := postFormCookie(t, h, "/keys/pi/delete", token, url.Values{"csrf": {token}})
	if deleted.StatusCode != http.StatusSeeOther {
		t.Fatalf("inline delete %d %s", deleted.StatusCode, readBody(t, deleted))
	}
	_ = deleted.Body.Close()
	saved = mustConfig(t, readFile(t, path))
	if len(saved.KeyStore.Keys) != 0 {
		t.Fatalf("inline key remained %+v", saved.KeyStore.Keys)
	}
}

func TestKeysDeleteAndExportErrors(t *testing.T) {
	h, ks := keyServer(t, config.ModeKeystore, false)
	postKey(t, h, url.Values{"id": {"ci"}, "profile": {"linux"}})

	oversized := httptest.NewRequest(http.MethodPost, "/keys/ci/delete", strings.NewReader("csrf="+strings.Repeat("a", maxFormBytes+10)))
	oversized.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	res := do(t, h, oversized)
	if res.StatusCode != http.StatusBadRequest {
		t.Fatalf("delete oversized %d", res.StatusCode)
	}
	_ = res.Body.Close()

	missing := do(t, h, apiFormReq(http.MethodPost, "/keys/nope/delete", url.Values{}))
	// HTML delete without CSRF is forbidden before removeKey.
	if missing.StatusCode != http.StatusForbidden && missing.StatusCode != http.StatusBadRequest {
		t.Fatalf("delete missing %d %s", missing.StatusCode, readBody(t, missing))
	}
	_ = missing.Body.Close()

	token := csrfOf(t, editorGet(t, h, "/keys"))
	gone := postFormCookie(t, h, "/keys/nope/delete", token, url.Values{"csrf": {token}})
	if gone.StatusCode != http.StatusBadRequest {
		t.Fatalf("delete unknown %d %s", gone.StatusCode, readBody(t, gone))
	}
	_ = gone.Body.Close()

	jsonDel := httptest.NewRequest(http.MethodPost, "/keys/ci/delete", strings.NewReader(url.Values{"csrf": {token}}.Encode()))
	jsonDel.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	jsonDel.Header.Set("Accept", "application/json")
	jsonDel.AddCookie(&http.Cookie{Name: csrfCookie, Value: token})
	res = do(t, h, jsonDel)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("json delete %d %s", res.StatusCode, readBody(t, res))
	}
	_ = res.Body.Close()
	if _, err := ks.Get("ci"); !errors.Is(err, keystore.ErrNotFound) {
		t.Fatalf("json delete left the key: %v", err)
	}

	exportBig := httptest.NewRequest(http.MethodPost, "/api/keys/export", strings.NewReader("passphrase="+strings.Repeat("a", maxFormBytes+10)))
	exportBig.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	exportBig.Header.Set("X-Barnacle-Request", "1")
	res = do(t, h, exportBig)
	if res.StatusCode != http.StatusBadRequest {
		t.Fatalf("export oversized %d", res.StatusCode)
	}
	_ = res.Body.Close()
}

func TestKeysPageUnavailablePublicKey(t *testing.T) {
	f := newFixture(t, wireNow())
	f.cfg.KeyStore.Mode = config.ModeKeystore
	f.cfg.KeyStore.Keys = []config.KeyRef{{ID: "edge"}}
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	if err := config.Save(path, f.cfg); err != nil {
		t.Fatal(err)
	}
	ks := mem.New()
	h := newKeyHandler(t, f, path, ks)
	page := mustOK(t, h, "/keys")
	if !strings.Contains(page, "(public key unavailable)") {
		t.Fatalf("missing unavailable marker\n%s", page)
	}
}

func TestStorePrivateAndRemoveKeyGuards(t *testing.T) {
	mat, err := keystore.Generate("edge")
	if err != nil {
		t.Fatal(err)
	}
	srv, ks, path, _ := keyFileServer(t, "edge", mat.PrivatePEM)

	if err := srv.removeKey("../edge"); err == nil {
		t.Fatal("invalid id removed")
	}

	srv.cfg.Targets = []config.Target{{
		Name: "gw", Address: "192.0.2.1",
		SSH: &config.SSH{User: "barnacle", Port: 22, KeyID: "edge", Profile: config.ProfileLinux},
	}}
	if err := srv.removeKey("edge"); err == nil || !strings.Contains(err.Error(), "used by") {
		t.Fatalf("in-use err %v", err)
	}

	srv.cfg.KeyStore.Mode = config.ModeInline
	srv.cfg.KeyStore.InlineAck = true
	if err := srv.storePrivate(config.KeyRef{ID: "edge", Profile: ssh.ProfileLinux}, mat.PrivatePEM); err != nil {
		t.Fatal(err)
	}
	if srv.config().KeyStore.Keys[0].PrivateKey == "" {
		t.Fatal("inline store omitted the private key")
	}
	if err := srv.storePrivate(config.KeyRef{ID: "other", Profile: ssh.ProfileMacOS, From: "192.0.2.10"}, mat.PrivatePEM); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, key := range srv.config().KeyStore.Keys {
		if key.ID == "other" && key.Profile == ssh.ProfileMacOS && key.PrivateKey != "" {
			found = true
		}
	}
	if !found {
		t.Fatalf("inline update %+v", srv.config().KeyStore.Keys)
	}

	srv.cfg.KeyStore.Mode = config.ModeKeystore
	srv.cfg.KeyStore.Keys[0].PrivateKey = string(mat.PrivatePEM)
	if err := srv.storePrivate(config.KeyRef{ID: "edge", Profile: ssh.ProfileLinux}, mat.PrivatePEM); err == nil {
		t.Fatal("keystore mode stored an inline private key")
	}

	fresh, freshKS, freshPath, _ := keyFileServer(t, "edge", mat.PrivatePEM)
	if err := os.WriteFile(config.HistoryDir(freshPath), []byte("not a directory"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := fresh.storePrivate(config.KeyRef{ID: "fresh", Profile: ssh.ProfileLinux}, mat.PrivatePEM); err == nil {
		t.Fatal("config save succeeded")
	}
	if _, err := freshKS.Get("fresh"); !errors.Is(err, keystore.ErrNotFound) {
		t.Fatalf("failed save left the new key: %v", err)
	}
	_ = path
	_ = ks
}

func TestPrivatePEMInlineMissing(t *testing.T) {
	f := newFixture(t, wireNow())
	f.cfg.KeyStore.Mode = config.ModeInline
	f.cfg.KeyStore.InlineAck = true
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	if err := config.Save(path, f.cfg); err != nil {
		t.Fatal(err)
	}
	loc, err := timefmt.LoadZone(f.cfg.Timezone)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := New(Options{
		Store: f.store, Config: f.cfg, Clock: f.clk, Location: loc,
		Auth: f.authn, ConfigPath: path,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := srv.privatePEM("missing"); !errors.Is(err, keystore.ErrNotFound) {
		t.Fatalf("missing inline key = %v", err)
	}
}

type getErrStore struct {
	keystore.KeyStore
	err error
}

func (s getErrStore) Get(string) ([]byte, error) { return nil, s.err }

type putErrStore struct {
	keystore.KeyStore
	err error
}

func (s putErrStore) Put(string, []byte) error { return s.err }

func keyServerStore(t *testing.T, mode string, inlineAck bool, ks keystore.KeyStore) (http.Handler, keystore.KeyStore) {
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
	srv, err := New(Options{
		Store: f.store, Config: f.cfg, Clock: f.clk, Location: loc,
		Auth: f.authn, ConfigPath: path, Keys: ks,
	})
	if err != nil {
		t.Fatal(err)
	}
	return srv.Handler(), ks
}

func keyHTMLServer(t *testing.T, mode string, inlineAck bool, ks keystore.KeyStore) (http.Handler, string, keystore.KeyStore) {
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
	srv, err := New(Options{
		Store: f.store, Config: f.cfg, Clock: f.clk, Location: loc,
		Auth: f.authn, ConfigPath: path, Keys: ks,
	})
	if err != nil {
		t.Fatal(err)
	}
	return srv.Handler(), path, ks
}
