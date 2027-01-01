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
	"encoding/json"
	"errors"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/keystore"
	"github.com/seanmcadam/barnacle/internal/keystore/mem"
)

var errKeys = errors.New("keystore failed")

type failKeys struct {
	keystore.KeyStore
	list error
	get  error
	put  error
	del  error
}

func (k failKeys) List() ([]string, error) {
	if k.list != nil {
		return nil, k.list
	}
	return k.KeyStore.List()
}

func (k failKeys) Get(id string) ([]byte, error) {
	if k.get != nil {
		return nil, k.get
	}
	return k.KeyStore.Get(id)
}

func (k failKeys) Put(id string, privateKey []byte) error {
	if k.put != nil {
		return k.put
	}
	return k.KeyStore.Put(id, privateKey)
}

func (k failKeys) Delete(id string) error {
	if k.del != nil {
		return k.del
	}
	return k.KeyStore.Delete(id)
}

func TestConfigRestoreNamedAndHistoryErrors(t *testing.T) {
	t.Run("history: API and form restore reject CSRF, bad JSON, and a missing revision", func(t *testing.T) {
		h, path := editorHandler(t, config.Default())
		noHeader := do(t, h, httptest.NewRequest(http.MethodGet, "/api/config/history", nil))
		if noHeader.StatusCode != http.StatusForbidden {
			t.Fatalf("history csrf %d %s", noHeader.StatusCode, readBody(t, noHeader))
		}
		denied := apiJSON(t, h, "/api/config/history/restore", `{"id":"x"}`, "https://evil.example")
		if denied.StatusCode != http.StatusForbidden {
			t.Fatalf("restore csrf %d %s", denied.StatusCode, readBody(t, denied))
		}
		bad := apiJSON(t, h, "/api/config/history/restore", `{`, "")
		if bad.StatusCode != http.StatusBadRequest {
			t.Fatalf("restore json %d %s", bad.StatusCode, readBody(t, bad))
		}
		missing := apiJSON(t, h, "/api/config/history/restore", `{"id":"missing"}`, "")
		if missing.StatusCode != http.StatusBadRequest {
			t.Fatalf("missing revision %d %s", missing.StatusCode, readBody(t, missing))
		}
		token := csrfOf(t, editorGet(t, h, "/config"))
		formDenied := postFormCookie(t, h, "/config/history/restore", token, url.Values{"id": {"missing"}})
		if formDenied.StatusCode != http.StatusForbidden {
			t.Fatalf("form csrf %d %s", formDenied.StatusCode, readBody(t, formDenied))
		}
		formMissing := postFormCookie(t, h, "/config/history/restore", token, url.Values{"csrf": {token}, "id": {"missing"}})
		if formMissing.StatusCode != http.StatusBadRequest {
			t.Fatalf("form missing %d %s", formMissing.StatusCode, readBody(t, formMissing))
		}

		added := apiJSON(t, h, "/api/config/target", `{"name":"gw","address":"192.0.2.1"}`, "")
		if added.StatusCode != http.StatusOK {
			t.Fatalf("add %d %s", added.StatusCode, readBody(t, added))
		}
		hist := apiJSON(t, h, "/api/config/history", "", "")
		var listed saveBody
		if err := json.Unmarshal(readBody(t, hist), &listed); err != nil {
			t.Fatal(err)
		}
		if len(listed.Revisions) == 0 {
			t.Fatal("no revisions")
		}
		token = csrfOf(t, editorGet(t, h, "/config"))
		restored := postFormCookie(t, h, "/config/history/restore", token, url.Values{
			"csrf": {token}, "id": {listed.Revisions[0]},
		})
		if restored.StatusCode != http.StatusSeeOther {
			t.Fatalf("form restore %d %s", restored.StatusCode, readBody(t, restored))
		}
		got := mustConfig(t, readFile(t, path))
		if len(got.Targets) != 0 {
			t.Fatalf("form restore kept %+v", got.Targets)
		}
	})

	t.Run("history: ListHistory errors are reported by the API", func(t *testing.T) {
		h, path := editorHandler(t, config.Default())
		if err := os.WriteFile(config.HistoryDir(path), []byte("not-a-dir"), 0o600); err != nil {
			t.Fatal(err)
		}
		res := apiJSON(t, h, "/api/config/history", "", "")
		if res.StatusCode != http.StatusBadRequest {
			t.Fatalf("history list %d %s", res.StatusCode, readBody(t, res))
		}
	})

	t.Run("named: save and restore reject bad names, missing files, and API errors", func(t *testing.T) {
		h, path := editorHandler(t, config.Default())
		token := csrfOf(t, editorGet(t, h, "/config"))
		badSave := postFormCookie(t, h, "/config/named/save", token, url.Values{"csrf": {token}, "name": {"../x"}})
		if badSave.StatusCode != http.StatusBadRequest {
			t.Fatalf("bad save %d %s", badSave.StatusCode, readBody(t, badSave))
		}
		missing := postFormCookie(t, h, "/config/named/restore", token, url.Values{"csrf": {token}, "name": {"nope"}})
		if missing.StatusCode != http.StatusBadRequest {
			t.Fatalf("missing named %d %s", missing.StatusCode, readBody(t, missing))
		}
		formDenied := postFormCookie(t, h, "/config/named/save", token, url.Values{"name": {"lab"}})
		if formDenied.StatusCode != http.StatusForbidden {
			t.Fatalf("named csrf %d %s", formDenied.StatusCode, readBody(t, formDenied))
		}
		apiDenied := postRaw(t, h, "/api/config/named", `{"name":"lab"}`)
		if apiDenied.StatusCode != http.StatusForbidden {
			t.Fatalf("api named csrf %d %s", apiDenied.StatusCode, readBody(t, apiDenied))
		}
		apiBad := apiJSON(t, h, "/api/config/named", `{`, "")
		if apiBad.StatusCode != http.StatusBadRequest {
			t.Fatalf("api named json %d %s", apiBad.StatusCode, readBody(t, apiBad))
		}
		apiSave := apiJSON(t, h, "/api/config/named", `{"name":"lab"}`, "")
		if apiSave.StatusCode != http.StatusOK {
			t.Fatalf("api save %d %s", apiSave.StatusCode, readBody(t, apiSave))
		}
		apiRestoreMissing := apiJSON(t, h, "/api/config/named/restore", `{"name":"gone"}`, "")
		if apiRestoreMissing.StatusCode != http.StatusBadRequest {
			t.Fatalf("api restore missing %d %s", apiRestoreMissing.StatusCode, readBody(t, apiRestoreMissing))
		}
		added := apiJSON(t, h, "/api/config/target", `{"name":"gw","address":"192.0.2.1"}`, "")
		if added.StatusCode != http.StatusOK {
			t.Fatalf("add %d %s", added.StatusCode, readBody(t, added))
		}
		restoreDenied := postFormCookie(t, h, "/config/named/restore", token, url.Values{"name": {"lab"}})
		if restoreDenied.StatusCode != http.StatusForbidden {
			t.Fatalf("named restore csrf %d %s", restoreDenied.StatusCode, readBody(t, restoreDenied))
		}
		apiRestoreBad := apiJSON(t, h, "/api/config/named/restore", `{`, "")
		if apiRestoreBad.StatusCode != http.StatusBadRequest {
			t.Fatalf("api restore json %d %s", apiRestoreBad.StatusCode, readBody(t, apiRestoreBad))
		}
		apiRestore := apiJSON(t, h, "/api/config/named/restore", `{"name":"lab"}`, "")
		if apiRestore.StatusCode != http.StatusOK {
			t.Fatalf("api restore %d %s", apiRestore.StatusCode, readBody(t, apiRestore))
		}
		got := mustConfig(t, readFile(t, path))
		if len(got.Targets) != 0 {
			t.Fatalf("named restore %+v", got.Targets)
		}

		dir := t.TempDir()
		cfgPath := dir + "/config.json"
		live := config.Default()
		live.Timezone = "UTC"
		if err := config.Save(cfgPath, live); err != nil {
			t.Fatal(err)
		}
		if err := config.SaveNamed(dir+"/configs", "lab", live); err != nil {
			t.Fatal(err)
		}
		f := newFixture(t, wireNow())
		srv, err := New(Options{
			Store: f.store, Config: live, Clock: f.clk, Auth: f.authn,
			ConfigPath: cfgPath, Configs: dir + "/configs",
			Apply: func(context.Context, config.Config) (ApplyResult, error) {
				return ApplyResult{}, errStore
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		h = srv.Handler()
		token = csrfOf(t, editorGet(t, h, "/config"))
		failed := postFormCookie(t, h, "/config/named/restore", token, url.Values{"csrf": {token}, "name": {"lab"}})
		if failed.StatusCode != http.StatusBadRequest {
			t.Fatalf("named restore apply %d %s", failed.StatusCode, readBody(t, failed))
		}
	})
}

func TestConfigExportUploadAndRestoreRollback(t *testing.T) {
	t.Run("export: CSRF, inline warning, and include-keys without a store", func(t *testing.T) {
		h, _ := editorHandler(t, config.Default())
		token := csrfOf(t, editorGet(t, h, "/config"))
		denied := postFormCookie(t, h, "/config/export", token, url.Values{})
		if denied.StatusCode != http.StatusForbidden {
			t.Fatalf("export csrf %d %s", denied.StatusCode, readBody(t, denied))
		}

		cfg := config.Default()
		cfg.KeyStore.Mode = config.ModeInline
		cfg.KeyStore.InlineAck = true
		mat, err := keystore.Generate("barnacle")
		if err != nil {
			t.Fatal(err)
		}
		cfg.KeyStore.Keys = []config.KeyRef{{ID: "pi", PrivateKey: string(mat.PrivatePEM)}}
		h, _ = editorHandler(t, cfg)
		token = csrfOf(t, editorGet(t, h, "/config"))
		exported := postFormCookie(t, h, "/config/export", token, url.Values{"csrf": {token}})
		if exported.StatusCode != http.StatusOK || exported.Header.Get("X-Barnacle-Warning") == "" {
			t.Fatalf("inline export %d warning %q", exported.StatusCode, exported.Header.Get("X-Barnacle-Warning"))
		}
		_ = readBody(t, exported)

		keysCfg := config.Default()
		keysCfg.KeyStore.Keys = []config.KeyRef{{ID: "pi"}}
		h, _ = editorHandler(t, keysCfg)
		token = csrfOf(t, editorGet(t, h, "/config"))
		noStore := postFormCookie(t, h, "/config/export", token, url.Values{
			"csrf": {token}, "include": {"1"}, "passphrase": {"correct horse"},
		})
		if noStore.StatusCode != http.StatusBadRequest {
			t.Fatalf("include without store %d %s", noStore.StatusCode, readBody(t, noStore))
		}
	})

	t.Run("upload: multipart, CSRF, missing file, bad JSON, and size errors", func(t *testing.T) {
		h, _ := editorHandler(t, config.Default())
		token := csrfOf(t, editorGet(t, h, "/config"))
		plain := postFormCookie(t, h, "/config/upload", token, url.Values{"csrf": {token}})
		if plain.StatusCode != http.StatusBadRequest {
			t.Fatalf("not multipart %d %s", plain.StatusCode, readBody(t, plain))
		}

		var buf bytes.Buffer
		w := multipart.NewWriter(&buf)
		if err := w.WriteField("csrf", token); err != nil {
			t.Fatal(err)
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodPost, "/config/upload", &buf)
		req.Header.Set("Content-Type", w.FormDataContentType())
		req.AddCookie(&http.Cookie{Name: csrfCookie, Value: token})
		missing := do(t, h, req)
		if missing.StatusCode != http.StatusBadRequest {
			t.Fatalf("missing file %d %s", missing.StatusCode, readBody(t, missing))
		}

		buf.Reset()
		w = multipart.NewWriter(&buf)
		part, err := w.CreateFormFile("file", "config.json")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := part.Write([]byte("{")); err != nil {
			t.Fatal(err)
		}
		if err := w.WriteField("csrf", "ffffffffffffffffffffffffffffffff"); err != nil {
			t.Fatal(err)
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		req = httptest.NewRequest(http.MethodPost, "/config/upload", &buf)
		req.Header.Set("Content-Type", w.FormDataContentType())
		req.AddCookie(&http.Cookie{Name: csrfCookie, Value: token})
		csrf := do(t, h, req)
		if csrf.StatusCode != http.StatusForbidden {
			t.Fatalf("upload csrf %d %s", csrf.StatusCode, readBody(t, csrf))
		}

		bad := upload(t, h, token, []byte("{"), "")
		if bad.StatusCode != http.StatusBadRequest {
			t.Fatalf("bad json %d %s", bad.StatusCode, readBody(t, bad))
		}

		over := upload(t, h, token, bytes.Repeat([]byte("a"), maxUpload+1), "")
		if over.StatusCode != http.StatusBadRequest {
			t.Fatalf("oversize %d %s", over.StatusCode, readBody(t, over))
		}

		apiDown := do(t, h, httptest.NewRequest(http.MethodGet, "/api/config", nil))
		if apiDown.StatusCode != http.StatusForbidden {
			t.Fatalf("api download csrf %d %s", apiDown.StatusCode, readBody(t, apiDown))
		}
	})

	t.Run("restore: keys without a store, snapshot errors, and rollback failures", func(t *testing.T) {
		src := mem.New()
		mat, err := keystore.Generate("edge")
		if err != nil {
			t.Fatal(err)
		}
		if err := src.Put("edge", mat.PrivatePEM); err != nil {
			t.Fatal(err)
		}
		exportedCfg := config.Default()
		exportedCfg.Timezone = "UTC"
		exportedCfg.KeyStore.Keys = []config.KeyRef{{ID: "edge"}}
		doc, err := keystore.Export(exportedCfg, src, "correct horse")
		if err != nil {
			t.Fatal(err)
		}

		h, _ := editorHandler(t, config.Default())
		token := csrfOf(t, editorGet(t, h, "/config"))
		noStore := upload(t, h, token, doc.Document, "correct horse")
		if noStore.StatusCode != http.StatusBadRequest || !strings.Contains(string(readBody(t, noStore)), "key store") {
			t.Fatalf("no store %d", noStore.StatusCode)
		}

		liveWrong := mem.New()
		keptWrong, err := keystore.Generate("kept")
		if err != nil {
			t.Fatal(err)
		}
		if err := liveWrong.Put("edge", keptWrong.PrivatePEM); err != nil {
			t.Fatal(err)
		}
		wrongCfg := config.Default()
		wrongCfg.KeyStore.Keys = []config.KeyRef{{ID: "edge"}}
		h, _ = editorHandlerKeys(t, wrongCfg, liveWrong)
		token = csrfOf(t, editorGet(t, h, "/config"))
		wrong := upload(t, h, token, doc.Document, "wrong horse battery")
		if wrong.StatusCode != http.StatusBadRequest {
			t.Fatalf("wrong passphrase %d %s", wrong.StatusCode, readBody(t, wrong))
		}
		gotWrong, err := liveWrong.Get("edge")
		if err != nil || !bytes.Equal(gotWrong, keptWrong.PrivatePEM) {
			t.Fatal("wrong passphrase changed the stored key")
		}

		live := mem.New()
		kept, err := keystore.Generate("kept")
		if err != nil {
			t.Fatal(err)
		}
		if err := live.Put("edge", kept.PrivatePEM); err != nil {
			t.Fatal(err)
		}
		cfg := config.Default()
		cfg.KeyStore.Keys = []config.KeyRef{{ID: "edge"}}
		h, _ = editorHandlerKeys(t, cfg, failKeys{KeyStore: live, list: errKeys})
		token = csrfOf(t, editorGet(t, h, "/config"))
		listed := upload(t, h, token, doc.Document, "correct horse")
		if listed.StatusCode != http.StatusBadRequest {
			t.Fatalf("snapshot list %d %s", listed.StatusCode, readBody(t, listed))
		}

		h, _ = editorHandlerKeys(t, cfg, failKeys{KeyStore: live, get: errKeys})
		token = csrfOf(t, editorGet(t, h, "/config"))
		got := upload(t, h, token, doc.Document, "correct horse")
		if got.StatusCode != http.StatusBadRequest {
			t.Fatalf("snapshot get %d %s", got.StatusCode, readBody(t, got))
		}

		dir := t.TempDir()
		path := filepath.Join(dir, "config.json")
		if err := config.Save(path, cfg); err != nil {
			t.Fatal(err)
		}
		loaded, err := config.Unmarshal(readFile(t, path))
		if err != nil {
			t.Fatal(err)
		}
		f := newFixture(t, wireNow())
		failing := failKeys{KeyStore: live, del: errKeys}
		srv, err := New(Options{
			Store: f.store, Config: loaded, Clock: f.clk, Auth: f.authn,
			ConfigPath: path, Configs: filepath.Join(dir, "configs"), Keys: failing,
			Apply: func(context.Context, config.Config) (ApplyResult, error) {
				return ApplyResult{}, errors.New("apply failed")
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		h = srv.Handler()
		token = csrfOf(t, editorGet(t, h, "/config"))
		rolled := upload(t, h, token, doc.Document, "correct horse")
		if rolled.StatusCode == http.StatusSeeOther {
			t.Fatal("failed apply restored")
		}
		_ = readBody(t, rolled)

		if err := restoreKeySnapshot(failKeys{KeyStore: live, list: errKeys}, map[string][]byte{"edge": kept.PrivatePEM}); err == nil {
			t.Fatal("rollback list")
		}
		if err := live.Put("extra", kept.PrivatePEM); err != nil {
			t.Fatal(err)
		}
		if err := restoreKeySnapshot(failKeys{KeyStore: live, del: errKeys}, map[string][]byte{"edge": kept.PrivatePEM}); err == nil {
			t.Fatal("rollback delete")
		}
		if err := restoreKeySnapshot(failKeys{KeyStore: live, put: errKeys}, map[string][]byte{"edge": kept.PrivatePEM}); err == nil {
			t.Fatal("rollback put")
		}
		if err := restoreKeySnapshot(live, map[string][]byte{"edge": kept.PrivatePEM}); err != nil {
			t.Fatal(err)
		}
		if _, err := live.Get("extra"); err == nil {
			t.Fatal("extra key stayed after rollback")
		}
	})
}
