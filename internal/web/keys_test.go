// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package web

import (
	"bytes"
	"encoding/json"
	"errors"
	"html"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/seanmcadam/barnacle/internal/auth/local"
	"github.com/seanmcadam/barnacle/internal/collect/ssh"
	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/keystore"
	"github.com/seanmcadam/barnacle/internal/keystore/fs"
	"github.com/seanmcadam/barnacle/internal/keystore/mem"
	"github.com/seanmcadam/barnacle/internal/timefmt"
	"golang.org/x/crypto/bcrypt"
	gossh "golang.org/x/crypto/ssh"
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
		res := do(t, h, apiFormReq(http.MethodPost, "/api/keys/export", url.Values{"passphrase": {"correct horse"}}))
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
	res := do(t, h, apiFormReq(http.MethodPost, "/api/keys", form))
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

func TestKeysTablePreservesLine(t *testing.T) {
	legacy, err := keystore.Generate("legacy")
	if err != nil {
		t.Fatal(err)
	}
	f := newFixture(t, wireNow())
	f.cfg.KeyStore.Mode = config.ModeKeystore
	f.cfg.KeyStore.Keys = []config.KeyRef{{ID: "old"}}
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	if err := config.Save(path, f.cfg); err != nil {
		t.Fatal(err)
	}
	ks := mem.New()
	if err := ks.Put("old", legacy.PrivatePEM); err != nil {
		t.Fatal(err)
	}
	h := newKeyHandler(t, f, path, ks)
	macBody := postKey(t, h, url.Values{
		"id": {"mac"}, "profile": {"macos"}, "from": {"192.0.2.10"},
	})
	linBody := postKey(t, h, url.Values{
		"id": {"lin"}, "profile": {"linux"},
	})
	winBody := postKey(t, h, url.Values{
		"id": {"win"}, "profile": {"windows"}, "smart": {"1"},
	})
	mac := mustKeyJSON(t, macBody)
	lin := mustKeyJSON(t, linBody)
	win := mustKeyJSON(t, winBody)

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := config.Unmarshal(data)
	if err != nil {
		t.Fatal(err)
	}
	pretty, err := config.Marshal(loaded)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(data, pretty) {
		t.Fatal("saved config is not canonical pretty JSON")
	}
	byID := map[string]config.KeyRef{}
	for _, key := range loaded.KeyStore.Keys {
		byID[key.ID] = key
	}
	if byID["old"].Profile != "" || byID["old"].SMART != nil || byID["old"].From != "" {
		t.Fatalf("legacy key rewritten: %+v", byID["old"])
	}
	if byID["mac"].Profile != ssh.ProfileMacOS || byID["mac"].From != "192.0.2.10" || byID["mac"].SMART == nil || *byID["mac"].SMART {
		t.Fatalf("mac settings %+v", byID["mac"])
	}
	if byID["lin"].Profile != ssh.ProfileLinux || byID["lin"].From != "" || byID["lin"].SMART == nil || *byID["lin"].SMART {
		t.Fatalf("linux smart-off settings %+v", byID["lin"])
	}
	if byID["win"].Profile != ssh.ProfileWindows || byID["win"].From != "" || byID["win"].SMART == nil || !*byID["win"].SMART {
		t.Fatalf("windows settings %+v", byID["win"])
	}
	if !bytes.Contains(data, []byte("\"smart\": false")) || !bytes.Contains(data, []byte("\"profile\": \"macos\"")) || !bytes.Contains(data, []byte("\"from\": \"192.0.2.10\"")) {
		t.Fatalf("pretty settings missing\n%s", data)
	}

	oldPub, err := keystore.PublicLine(legacy.PrivatePEM)
	if err != nil {
		t.Fatal(err)
	}
	oldLine, err := ssh.AuthorizedLine(oldPub, ssh.ProfileLinux, "", true)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"old": oldLine,
		"mac": mac.AuthorizedKeys,
		"lin": lin.AuthorizedKeys,
		"win": win.AuthorizedKeys,
	}
	assertKeyLines(t, mustOK(t, h, "/keys"), want)

	reloaded, err := config.Unmarshal(data)
	if err != nil {
		t.Fatal(err)
	}
	f.cfg = reloaded
	again := newKeyHandler(t, f, path, ks)
	assertKeyLines(t, mustOK(t, again, "/keys"), want)

	wrong, err := ssh.AuthorizedLine(mac.PublicKey, ssh.ProfileLinux, "", true)
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(mac.AuthorizedKeys) == strings.TrimSpace(wrong) || !strings.Contains(mac.AuthorizedKeys, "vm_stat") || strings.Contains(mac.AuthorizedKeys, "smartctl") || !strings.Contains(mac.AuthorizedKeys, `from="192.0.2.10"`) {
		t.Fatalf("mac line\n%s", mac.AuthorizedKeys)
	}
	if strings.Contains(lin.AuthorizedKeys, "smartctl") || strings.Contains(lin.AuthorizedKeys, "from=") || !strings.Contains(lin.AuthorizedKeys, "cat /proc/loadavg") {
		t.Fatalf("linux line\n%s", lin.AuthorizedKeys)
	}
	if !strings.Contains(win.AuthorizedKeys, "powershell.exe -NoProfile -NonInteractive -Command") || !strings.Contains(win.AuthorizedKeys, "smartctl") || strings.Contains(win.AuthorizedKeys, "case $SSH_ORIGINAL_COMMAND") {
		t.Fatalf("windows line\n%s", win.AuthorizedKeys)
	}
}

func newKeyHandler(t *testing.T, f *fixture, path string, ks keystore.KeyStore) http.Handler {
	t.Helper()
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
	return srv.Handler()
}

func mustKeyJSON(t *testing.T, body string) keyJSON {
	t.Helper()
	var doc keyJSON
	if err := json.Unmarshal([]byte(body), &doc); err != nil {
		t.Fatal(err)
	}
	return doc
}

func assertKeyLines(t *testing.T, page string, want map[string]string) {
	t.Helper()
	if strings.Contains(page, "PRIVATE KEY") {
		t.Fatal("private key on the keys page")
	}
	for id, line := range want {
		got := textareaByID(t, page, id)
		// The stored public key has no comment. The line generated at
		// creation may. Profile, from, and SMART are what the table must keep.
		if commandOf(t, got) != commandOf(t, line) || fromOf(got) != fromOf(line) {
			t.Fatalf("%s line\n got %s\nwant %s", id, got, line)
		}
	}
}

func commandOf(t *testing.T, line string) string {
	t.Helper()
	cmd, err := ssh.CommandOf(line)
	if err != nil {
		t.Fatal(err)
	}
	return cmd
}

func fromOf(line string) string {
	const key = `from="`
	i := strings.Index(line, key)
	if i < 0 {
		return ""
	}
	rest := line[i+len(key):]
	j := strings.Index(rest, `"`)
	if j < 0 {
		return rest
	}
	return rest[:j]
}

func textareaByID(t *testing.T, page, id string) string {
	t.Helper()
	mark := `id="line-` + id + `"`
	i := strings.Index(page, mark)
	if i < 0 {
		t.Fatalf("missing line for %s", id)
	}
	rest := page[i+len(mark):]
	gt := strings.Index(rest, ">")
	end := strings.Index(rest, "</textarea>")
	if gt < 0 || end < 0 || end < gt {
		t.Fatalf("textarea %s", id)
	}
	return html.UnescapeString(rest[gt+1 : end])
}

func TestRemoveKey(t *testing.T) {
	mat, err := keystore.Generate("barnacle")
	if err != nil {
		t.Fatal(err)
	}

	t.Run("removeKey: a failed config save leaves the private key file", func(t *testing.T) {
		srv, ks, path, slots := keyFileServer(t, "edge", mat.PrivatePEM)
		// SaveKeeping keeps the previous file under history/ before it
		// replaces config.json. A file at that path makes the save fail
		// first, which is the failure that used to delete the key.
		if err := os.WriteFile(config.HistoryDir(path), []byte("not a directory"), 0o644); err != nil {
			t.Fatal(err)
		}
		err := srv.removeKey("edge")
		if err == nil || !strings.Contains(err.Error(), "config:") {
			t.Fatalf("save error = %v", err)
		}
		assertKeyFile(t, ks, path, "edge", mat.PrivatePEM)
		if !diskListed(t, path, "edge") || !listed("edge", srv.config().KeyStore.Keys) {
			t.Fatal("config dropped the key id")
		}
		assertSigner(t, slots, true)
	})

	t.Run("removeKey: the key file is deleted after the config write", func(t *testing.T) {
		srv, ks, path, slots := keyFileServer(t, "edge", mat.PrivatePEM)
		if err := srv.removeKey("edge"); err != nil {
			t.Fatal(err)
		}
		if _, err := ks.Get("edge"); !errors.Is(err, keystore.ErrNotFound) {
			t.Fatalf("get = %v", err)
		}
		if _, err := os.Stat(keyPath(path, "edge")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("key file = %v", err)
		}
		if diskListed(t, path, "edge") || listed("edge", srv.config().KeyStore.Keys) {
			t.Fatal("config still lists the key")
		}
		if !diskListed(t, path, "other") {
			t.Fatal("config dropped an unrelated key")
		}
		assertSigner(t, slots, false)
	})

	t.Run("removeKey: no key store is rejected before the config changes", func(t *testing.T) {
		srv, ks, path, slots := keyFileServer(t, "edge", mat.PrivatePEM)
		srv.keys = nil
		err := srv.removeKey("edge")
		if err == nil || err.Error() != "web: no key store" {
			t.Fatalf("err = %v", err)
		}
		assertKeyFile(t, ks, path, "edge", mat.PrivatePEM)
		if !diskListed(t, path, "edge") {
			t.Fatal("config dropped the key id")
		}
		assertSigner(t, slots, true)
	})

	t.Run("removeKey: a failed file delete leaves the key file and drops the config id", func(t *testing.T) {
		srv, ks, path, slots := keyFileServer(t, "edge", mat.PrivatePEM)
		srv.keys = deleteErrStore{KeyStore: ks, err: errors.New("keystore: disk full")}
		err := srv.removeKey("edge")
		if err == nil || err.Error() != "keystore: disk full" {
			t.Fatalf("err = %v", err)
		}
		assertKeyFile(t, ks, path, "edge", mat.PrivatePEM)
		if diskListed(t, path, "edge") || listed("edge", srv.config().KeyStore.Keys) {
			t.Fatal("config still lists the removed key")
		}
		if !diskListed(t, path, "other") {
			t.Fatal("config dropped an unrelated key")
		}
		assertSigner(t, slots, false)
	})
}

// deleteErrStore fails Delete and leaves every other call to the inner store.
type deleteErrStore struct {
	keystore.KeyStore
	err error
}

func (s deleteErrStore) Delete(string) error { return s.err }

func keyFileServer(t *testing.T, id string, pem []byte) (*Server, *fs.FS, string, *ssh.Slots) {
	t.Helper()
	f := newFixture(t, wireNow())
	f.cfg.KeyStore.Mode = config.ModeKeystore
	f.cfg.KeyStore.Keys = []config.KeyRef{{ID: id}, {ID: "other"}}
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	if err := config.Save(path, f.cfg); err != nil {
		t.Fatal(err)
	}
	ks, err := fs.Open(filepath.Join(dir, "keys"))
	if err != nil {
		t.Fatal(err)
	}
	if err := ks.Put(id, pem); err != nil {
		t.Fatal(err)
	}
	signer, err := gossh.ParsePrivateKey(pem)
	if err != nil {
		t.Fatal(err)
	}
	slots := ssh.NewSlots()
	slots.Put(ssh.Slot{Target: "spare", KeyID: id, Signer: signer, Pinned: "pin"})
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
	return srv, ks, path, slots
}

func keyPath(configPath, id string) string {
	return filepath.Join(filepath.Dir(configPath), "keys", id)
}

func assertKeyFile(t *testing.T, ks keystore.KeyStore, path, id string, pem []byte) {
	t.Helper()
	got, err := ks.Get(id)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, pem) {
		t.Fatal("private key bytes changed")
	}
	info, err := os.Stat(keyPath(path, id))
	if err != nil {
		t.Fatal(err)
	}
	if info.IsDir() || info.Size() == 0 {
		t.Fatalf("key file mode %s size %d", info.Mode(), info.Size())
	}
}

func diskListed(t *testing.T, path, id string) bool {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Unmarshal(data)
	if err != nil {
		t.Fatal(err)
	}
	return listed(id, cfg.KeyStore.Keys)
}

func TestSnapshotKeysIgnoresInvalidFiles(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "keys")
	store, err := fs.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	mat, err := keystore.Generate("edge")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Put("edge", mat.PrivatePEM); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "not a valid id!"), []byte("stray"), 0o600); err != nil {
		t.Fatal(err)
	}
	snap, err := snapshotKeys(store)
	if err != nil {
		t.Fatal(err)
	}
	if len(snap) != 1 {
		t.Fatalf("snapshot %d", len(snap))
	}
	if _, ok := snap["edge"]; !ok {
		t.Fatalf("snapshot %#v", snap)
	}
}

func listed(id string, keys []config.KeyRef) bool {
	for _, key := range keys {
		if key.ID == id {
			return true
		}
	}
	return false
}

func assertSigner(t *testing.T, slots *ssh.Slots, kept bool) {
	t.Helper()
	slot, ok := slots.Get("spare")
	if !ok || slot.Pinned != "pin" || (slot.Signer != nil) != kept {
		t.Fatalf("signer kept=%v slot=%+v ok=%v", kept, slot, ok)
	}
}

func formReq(method, path string, form url.Values) *http.Request {
	req := httptest.NewRequest(method, path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return req
}

func apiFormReq(method, path string, form url.Values) *http.Request {
	req := formReq(method, path, form)
	req.Header.Set("X-Barnacle-Request", "1")
	return req
}
