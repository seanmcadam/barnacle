// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package web

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/keystore"
	"github.com/seanmcadam/barnacle/internal/keystore/mem"
	"github.com/seanmcadam/barnacle/internal/timefmt"
)

func TestWriteCSRFAuthNone(t *testing.T) {
	now := time.Date(2026, 12, 21, 1, 40, 0, 0, time.UTC)

	t.Run("csrf: GET pages stay readable and graph forms carry a token", func(t *testing.T) {
		h, _ := csrfFixture(t, now)
		for _, path := range []string{"/", "/graph/uplink", "/keys", "/preflight", "/config"} {
			body := mustOK(t, h, path)
			if path == "/" || path == "/graph/uplink" {
				if !strings.Contains(body, `name="csrf"`) {
					t.Fatalf("%s missing csrf field\n%s", path, body)
				}
			}
			if path == "/keys" && (!strings.Contains(body, `action="/keys"`) || !strings.Contains(body, `name="csrf"`)) {
				t.Fatalf("keys form missing csrf\n%s", body)
			}
			if path == "/preflight" && strings.Count(body, `name="csrf"`) < 2 {
				t.Fatalf("preflight forms missing csrf\n%s", body)
			}
		}
	})

	t.Run("csrf: POST /graph/renderer without a token is refused and a valid token is accepted", func(t *testing.T) {
		h, path := csrfFixture(t, now)
		denied := postFormRaw(t, h, "/graph/renderer", url.Values{"renderer": {"grafana"}, "next": {"/"}})
		if denied.StatusCode != http.StatusForbidden {
			t.Fatalf("missing token status %d", denied.StatusCode)
		}
		_ = denied.Body.Close()
		token := csrfFromGET(t, h, "/")
		bad := postFormCookie(t, h, "/graph/renderer", token, url.Values{
			"csrf": {"ffffffffffffffffffffffffffffffff"}, "renderer": {"grafana"}, "next": {"/"},
		})
		if bad.StatusCode != http.StatusForbidden {
			t.Fatalf("bad token status %d", bad.StatusCode)
		}
		_ = bad.Body.Close()
		ok := postFormCookie(t, h, "/graph/renderer", token, url.Values{
			"csrf": {token}, "renderer": {"grafana"}, "next": {"/"},
		})
		if ok.StatusCode != http.StatusSeeOther {
			t.Fatalf("valid token status %d", ok.StatusCode)
		}
		_ = ok.Body.Close()
		kept := mustConfig(t, readFile(t, path))
		if kept.GraphRenderer != config.RendererNative && kept.GraphRenderer != "" {
			t.Fatalf("session toggle wrote %q", kept.GraphRenderer)
		}
	})

	t.Run("csrf: POST /graph/uplink/selection requires a matching token", func(t *testing.T) {
		h, path := csrfFixture(t, now)
		form := url.Values{"mode.gw": {config.DisplayGraph}, "pick.gw": {config.UplinkAvg}}
		denied := postFormRaw(t, h, "/graph/uplink/selection", form)
		if denied.StatusCode != http.StatusForbidden {
			t.Fatalf("missing token status %d", denied.StatusCode)
		}
		_ = denied.Body.Close()
		before := mustConfig(t, readFile(t, path))
		if before.Targets[0].Display == config.DisplayGraph {
			t.Fatal("selection applied without csrf")
		}
		token := csrfFromGET(t, h, "/graph/uplink")
		form.Set("csrf", "00000000000000000000000000000000")
		bad := postFormCookie(t, h, "/graph/uplink/selection", token, form)
		if bad.StatusCode != http.StatusForbidden {
			t.Fatalf("bad token status %d", bad.StatusCode)
		}
		_ = bad.Body.Close()
		form.Set("csrf", token)
		ok := postFormCookie(t, h, "/graph/uplink/selection", token, form)
		if ok.StatusCode != http.StatusSeeOther {
			t.Fatalf("valid token status %d", ok.StatusCode)
		}
		_ = ok.Body.Close()
		got := mustConfig(t, readFile(t, path))
		if got.Targets[0].Display != config.DisplayGraph {
			t.Fatalf("selection %+v", got.Targets[0])
		}
	})

	t.Run("csrf: POST /keys, delete, and export require a token under auth none", func(t *testing.T) {
		h, _, ks := csrfKeyFixture(t, now)
		denied := postFormRaw(t, h, "/keys", url.Values{"id": {"edge"}, "profile": {"linux"}})
		if denied.StatusCode != http.StatusForbidden {
			t.Fatalf("create missing token %d", denied.StatusCode)
		}
		_ = denied.Body.Close()
		if ids, err := ks.List(); err != nil || len(ids) != 1 {
			t.Fatalf("key created without csrf: %v %v", ids, err)
		}
		token := csrfFromGET(t, h, "/keys")
		bad := postFormCookie(t, h, "/keys", token, url.Values{
			"csrf": {"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}, "id": {"edge"}, "profile": {"linux"},
		})
		if bad.StatusCode != http.StatusForbidden {
			t.Fatalf("create bad token %d", bad.StatusCode)
		}
		_ = bad.Body.Close()
		ok := postFormCookie(t, h, "/keys", token, url.Values{
			"csrf": {token}, "id": {"edge"}, "profile": {"linux"},
		})
		if ok.StatusCode != http.StatusOK {
			t.Fatalf("create valid token %d %s", ok.StatusCode, readBody(t, ok))
		} else {
			_ = ok.Body.Close()
		}
		if _, err := ks.Get("edge"); err != nil {
			t.Fatal(err)
		}

		denied = postFormRaw(t, h, "/keys/edge/delete", url.Values{})
		if denied.StatusCode != http.StatusForbidden {
			t.Fatalf("delete missing token %d", denied.StatusCode)
		}
		_ = denied.Body.Close()
		if _, err := ks.Get("edge"); err != nil {
			t.Fatal("delete without csrf removed the key")
		}
		bad = postFormCookie(t, h, "/keys/edge/delete", token, url.Values{"csrf": {"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}})
		if bad.StatusCode != http.StatusForbidden {
			t.Fatalf("delete bad token %d", bad.StatusCode)
		}
		_ = bad.Body.Close()
		ok = postFormCookie(t, h, "/keys/edge/delete", token, url.Values{"csrf": {token}})
		if ok.StatusCode != http.StatusSeeOther {
			t.Fatalf("delete valid token %d", ok.StatusCode)
		}
		_ = ok.Body.Close()
		if _, err := ks.Get("edge"); err == nil {
			t.Fatal("valid delete left the key")
		}

		denied = postFormRaw(t, h, "/api/keys/export", url.Values{"passphrase": {"correct horse"}})
		if denied.StatusCode != http.StatusForbidden {
			t.Fatalf("export missing token %d", denied.StatusCode)
		}
		_ = denied.Body.Close()
		ok = postFormCookie(t, h, "/api/keys/export", token, url.Values{"csrf": {token}, "passphrase": {"correct horse"}})
		if ok.StatusCode != http.StatusOK {
			t.Fatalf("export valid token %d %s", ok.StatusCode, readBody(t, ok))
		} else {
			_ = ok.Body.Close()
		}
		apiDenied := do(t, h, formReq(http.MethodPost, "/api/keys", url.Values{"id": {"api"}, "profile": {"linux"}}))
		if apiDenied.StatusCode != http.StatusForbidden {
			t.Fatalf("api keys missing header %d", apiDenied.StatusCode)
		}
		_ = apiDenied.Body.Close()
		apiOK := do(t, h, apiFormReq(http.MethodPost, "/api/keys", url.Values{"id": {"api"}, "profile": {"linux"}}))
		if apiOK.StatusCode != http.StatusOK {
			t.Fatalf("api keys with header %d %s", apiOK.StatusCode, readBody(t, apiOK))
		} else {
			_ = apiOK.Body.Close()
		}
	})

	t.Run("csrf: POST /preflight and /preflight/install require a token under auth none", func(t *testing.T) {
		h, _, _ := csrfKeyFixture(t, now)
		form := url.Values{
			"name": {"pc"}, "address": {"192.0.2.20"}, "port": {"22"},
			"user": {"barnacle"}, "keyId": {"pi"}, "profile": {"linux"},
		}
		denied := postFormRaw(t, h, "/preflight", form)
		if denied.StatusCode != http.StatusForbidden {
			t.Fatalf("preflight missing token %d %s", denied.StatusCode, readBody(t, denied))
		} else {
			_ = denied.Body.Close()
		}
		token := csrfFromGET(t, h, "/preflight")
		form.Set("csrf", "cccccccccccccccccccccccccccccccc")
		bad := postFormCookie(t, h, "/preflight", token, form)
		if bad.StatusCode != http.StatusForbidden {
			t.Fatalf("preflight bad token %d", bad.StatusCode)
		}
		_ = bad.Body.Close()
		form.Set("csrf", token)
		ok := postFormCookie(t, h, "/preflight", token, form)
		if ok.StatusCode == http.StatusForbidden {
			t.Fatalf("preflight valid token refused %s", readBody(t, ok))
		}
		_ = ok.Body.Close()

		install := url.Values{
			"name": {"pc"}, "address": {"192.0.2.20"}, "port": {"22"},
			"user": {"barnacle"}, "keyId": {"pi"}, "profile": {"linux"},
			"login": {"admin"}, "password": {"secret"},
		}
		denied = postInstallForm(t, h, "", install)
		deniedBody := string(readBody(t, denied))
		if denied.StatusCode != http.StatusForbidden || !strings.Contains(deniedBody, errCSRF.Error()) {
			t.Fatalf("install missing token %d %s", denied.StatusCode, deniedBody)
		}
		install.Set("csrf", "dddddddddddddddddddddddddddddddd")
		bad = postInstallForm(t, h, token, install)
		badBody := string(readBody(t, bad))
		if bad.StatusCode != http.StatusForbidden || !strings.Contains(badBody, errCSRF.Error()) {
			t.Fatalf("install bad token %d %s", bad.StatusCode, badBody)
		}
		install.Set("csrf", token)
		ok = postInstallForm(t, h, token, install)
		body := string(readBody(t, ok))
		if ok.StatusCode == http.StatusForbidden && strings.Contains(body, errCSRF.Error()) {
			t.Fatal("install valid token refused as csrf")
		}

		api := httptest.NewRequest(http.MethodPost, "/api/preflight", strings.NewReader(`{"name":"pc","address":"192.0.2.20","user":"barnacle","keyId":"pi"}`))
		api.Header.Set("Content-Type", "application/json")
		apiDenied := do(t, h, api)
		if apiDenied.StatusCode != http.StatusForbidden {
			t.Fatalf("api preflight missing header %d", apiDenied.StatusCode)
		}
		_ = apiDenied.Body.Close()
	})
}

func csrfFixture(t *testing.T, now time.Time) (http.Handler, string) {
	t.Helper()
	f := newFixture(t, now)
	f.target("gw", "192.0.2.1")
	path := saveConfig(t, f.cfg)
	return f.handlerAt(t, path, readyProbe{}), path
}

func csrfKeyFixture(t *testing.T, now time.Time) (http.Handler, string, keystore.KeyStore) {
	t.Helper()
	f := newFixture(t, now)
	f.cfg.KeyStore.Mode = config.ModeKeystore
	f.cfg.KeyStore.Keys = []config.KeyRef{{ID: "pi"}}
	f.target("gw", "192.0.2.1")
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	if err := config.Save(path, f.cfg); err != nil {
		t.Fatal(err)
	}
	mat, err := keystore.Generate("pi")
	if err != nil {
		t.Fatal(err)
	}
	ks := mem.New()
	if err := ks.Put("pi", mat.PrivatePEM); err != nil {
		t.Fatal(err)
	}
	loc, err := timefmt.LoadZone("UTC")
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

func postFormRaw(t *testing.T, h http.Handler, path string, form url.Values) *http.Response {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return do(t, h, req)
}

func postInstallForm(t *testing.T, h http.Handler, token string, form url.Values) *http.Response {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/preflight/install", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.RemoteAddr = "127.0.0.1:9"
	if token != "" {
		req.AddCookie(&http.Cookie{Name: csrfCookie, Value: token})
	}
	return do(t, h, req)
}

func TestApplyTargetRename(t *testing.T) {
	pin := "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	base := func() config.Config {
		cfg := config.Default()
		cfg.KeyStore.Keys = []config.KeyRef{{ID: "pi"}}
		cfg.Targets = []config.Target{
			{
				Name: "gw", Address: "192.0.2.1", Display: config.DisplayStatus,
				UplinkMetrics: []string{config.UplinkMin, config.UplinkMax},
				SNMP: &config.SNMP{
					Version: config.SNMPV2c, Community: "public",
					Interfaces: []config.Interface{{Name: "eth0", Metrics: []string{config.IfaceIn}}},
				},
				SSH: &config.SSH{
					User: "barnacle", Port: 22, KeyID: "pi", Profile: config.ProfileLinux,
					HostKey: pin, Timeout: "30s",
				},
			},
			{Name: "nas", Address: "192.0.2.2"},
		}
		return cfg
	}

	t.Run("rename: orig_name updates the target in place and keeps SNMP and SSH", func(t *testing.T) {
		cfg := base()
		err := applyTarget(&cfg, url.Values{
			"orig_name": {"gw"}, "name": {"gateway"}, "address": {"192.0.2.1"},
			"display": {config.DisplayStatus},
		})
		if err != nil {
			t.Fatal(err)
		}
		if len(cfg.Targets) != 2 {
			t.Fatalf("targets %+v", cfg.Targets)
		}
		if cfg.Targets[0].Name != "gateway" || cfg.Targets[1].Name != "nas" {
			t.Fatalf("names %s %s", cfg.Targets[0].Name, cfg.Targets[1].Name)
		}
		got := cfg.Targets[0]
		if got.SNMP == nil || got.SNMP.Community != "public" || got.SNMP.Interfaces[0].Name != "eth0" {
			t.Fatalf("snmp dropped %+v", got.SNMP)
		}
		if got.SSH == nil || got.SSH.HostKey != pin || got.SSH.Timeout != "30s" {
			t.Fatalf("ssh dropped %+v", got.SSH)
		}
		if strings.Join(got.UplinkMetrics, ",") != "min,max" {
			t.Fatalf("uplink %v", got.UplinkMetrics)
		}
	})

	t.Run("rename: a name that belongs to another target is rejected", func(t *testing.T) {
		cfg := base()
		err := applyTarget(&cfg, url.Values{
			"orig_name": {"gw"}, "name": {"nas"}, "address": {"192.0.2.1"},
		})
		if err == nil || !strings.Contains(err.Error(), `a target named "nas" already exists`) {
			t.Fatalf("collision %v", err)
		}
		if cfg.Targets[0].Name != "gw" || cfg.Targets[1].Name != "nas" {
			t.Fatalf("config changed %+v", cfg.Targets)
		}
	})

	t.Run("rename: create and same-name edit stay unchanged", func(t *testing.T) {
		cfg := base()
		if err := applyTarget(&cfg, url.Values{"name": {"edge"}, "address": {"192.0.2.3"}}); err != nil {
			t.Fatal(err)
		}
		if len(cfg.Targets) != 3 || cfg.Targets[2].Name != "edge" {
			t.Fatalf("create %+v", cfg.Targets)
		}
		if err := applyTarget(&cfg, url.Values{
			"orig_name": {"gw"}, "name": {"gw"}, "address": {"192.0.2.9"},
			"display": {config.DisplayStatus},
		}); err != nil {
			t.Fatal(err)
		}
		if len(cfg.Targets) != 3 || cfg.Targets[0].Name != "gw" || cfg.Targets[0].Address != "192.0.2.9" {
			t.Fatalf("edit %+v", cfg.Targets[0])
		}
		if err := applyStarlink(&cfg, url.Values{
			"name": {"dish"}, "address": {"10.0.0.2:9200"}, "sourceIp": {"192.0.2.10"},
		}); err != nil {
			t.Fatal(err)
		}
		if err := applyStarlink(&cfg, url.Values{
			"orig_name": {"dish"}, "name": {"roof"}, "address": {"10.0.0.2:9200"}, "sourceIp": {"192.0.2.10"},
		}); err != nil {
			t.Fatal(err)
		}
		if len(cfg.Starlink) != 1 || cfg.Starlink[0].Name != "roof" {
			t.Fatalf("starlink rename %+v", cfg.Starlink)
		}
		if cfg.Targets[0].SNMP == nil || cfg.Targets[0].SSH == nil {
			t.Fatalf("same-name edit dropped sections %+v", cfg.Targets[0])
		}
	})
}

func TestEditorRenameHTTP(t *testing.T) {
	pin := "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	cfg := config.Default()
	cfg.KeyStore.Keys = []config.KeyRef{{ID: "pi"}}
	cfg.Targets = []config.Target{
		{
			Name: "gw", Address: "192.0.2.1",
			SNMP: &config.SNMP{
				Version: config.SNMPV2c, Community: "public",
				Interfaces: []config.Interface{{Name: "eth0"}},
			},
			SSH: &config.SSH{
				User: "barnacle", Port: 22, KeyID: "pi", Profile: config.ProfileLinux, HostKey: pin,
			},
		},
		{Name: "nas", Address: "192.0.2.2"},
	}
	h, path := editorHandler(t, cfg)
	token := csrfOf(t, editorGet(t, h, "/config?edit=gw"))
	page := string(readBody(t, editorGet(t, h, "/config?edit=gw")))
	if !strings.Contains(page, `name="orig_name" value="gw"`) {
		t.Fatalf("edit form\n%s", between(page, "<h2>Targets</h2>", "</section>"))
	}

	saveTarget(t, h, token, url.Values{
		"orig_name": {"gw"}, "name": {"gateway"}, "address": {"192.0.2.1"},
	})
	got := mustConfig(t, readFile(t, path))
	if len(got.Targets) != 2 || got.Targets[0].Name != "gateway" || got.Targets[1].Name != "nas" {
		t.Fatalf("renamed %+v", got.Targets)
	}
	if got.Targets[0].SNMP == nil || got.Targets[0].SSH == nil || got.Targets[0].SSH.HostKey != pin {
		t.Fatalf("sections %+v", got.Targets[0])
	}
	raw := readFile(t, path)
	again, err := config.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != string(again) {
		t.Fatal("renamed config is not pretty JSON")
	}

	res := postFormCookie(t, h, "/config/target", token, url.Values{
		"csrf": {token}, "orig_name": {"gateway"}, "name": {"nas"}, "address": {"192.0.2.1"},
	})
	body := string(readBody(t, res))
	if res.StatusCode != http.StatusBadRequest || !strings.Contains(body, "already exists") || !strings.Contains(body, "nas") {
		t.Fatalf("collision %d %s", res.StatusCode, body)
	}
	got = mustConfig(t, readFile(t, path))
	if got.Targets[0].Name != "gateway" || got.Targets[1].Name != "nas" {
		t.Fatalf("collision wrote %+v", got.Targets)
	}

	saveTarget(t, h, token, url.Values{"name": {"edge"}, "address": {"192.0.2.3"}})
	got = mustConfig(t, readFile(t, path))
	if len(got.Targets) != 3 || got.Targets[2].Name != "edge" {
		t.Fatalf("create %+v", got.Targets)
	}
}
