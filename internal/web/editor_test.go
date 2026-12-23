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
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/keystore"
	"github.com/seanmcadam/barnacle/internal/keystore/mem"
	"github.com/seanmcadam/barnacle/internal/parse"
	"github.com/seanmcadam/barnacle/internal/probe"
	"github.com/seanmcadam/barnacle/internal/probe/fake"
	"github.com/seanmcadam/barnacle/internal/testutil"
	"github.com/seanmcadam/barnacle/internal/timefmt"
)

func TestEditorSections(t *testing.T) {
	t.Run("editor: each config section rejects an invalid form and accepts a minimal valid one", func(t *testing.T) {
		cases := []struct {
			name    string
			valid   url.Values
			invalid url.Values
			apply   func(*config.Config, url.Values) error
		}{
			{
				name:    "general",
				valid:   url.Values{"interval": {"45s"}, "notifier": {"null"}},
				invalid: url.Values{"notifier": {"email"}},
				apply:   applyGeneral,
			},
			{
				name:    "auth",
				valid:   url.Values{"mode": {"none"}},
				invalid: url.Values{"mode": {"local"}},
				apply:   applyAuth,
			},
			{
				name:    "host",
				valid:   url.Values{"proc": {"/proc"}, "sys": {"/sys"}, "disks": {"/"}},
				invalid: url.Values{"proc": {"proc"}, "sys": {"/sys"}, "disks": {"/"}},
				apply:   applyHost,
			},
			{
				name:    "target",
				valid:   url.Values{"name": {"gw"}, "address": {"192.0.2.1"}},
				invalid: url.Values{"name": {"gw"}, "address": {"bad host"}},
				apply:   applyTarget,
			},
			{
				name:    "check",
				valid:   url.Values{"name": {"resolver"}, "kind": {"dns"}, "server": {"192.0.2.1"}, "query": {"example.com"}},
				invalid: url.Values{"name": {"resolver"}, "kind": {"ftp"}},
				apply:   applyCheck,
			},
			{
				name:    "starlink",
				valid:   url.Values{"name": {"dish"}, "address": {"10.0.0.2:9200"}, "sourceIp": {"192.0.2.10"}},
				invalid: url.Values{"name": {"dish"}, "sourceIp": {"not-an-ip"}},
				apply:   applyStarlink,
			},
			{
				name:    "syslog",
				valid:   url.Values{"enabled": {"1"}, "udp": {":514"}, "tcp": {":514"}},
				invalid: url.Values{"enabled": {"1"}, "udp": {"nope"}, "tcp": {":514"}},
				apply:   applySyslog,
			},
			{
				name:    "traps",
				valid:   url.Values{"enabled": {"1"}, "listen": {":162"}, "community": {"public"}},
				invalid: url.Values{"enabled": {"1"}, "listen": {"nope"}},
				apply:   applyTraps,
			},
			{
				name:    "rule",
				valid:   url.Values{"name": {"disk"}, "host": {"nas"}},
				invalid: url.Values{"name": {"everything"}},
				apply:   applyRule,
			},
		}
		for _, tc := range cases {
			ok := config.Default()
			if err := tc.apply(&ok, tc.valid); err != nil {
				t.Fatalf("%s valid: %v", tc.name, err)
			}
			bad := config.Default()
			if err := tc.apply(&bad, tc.invalid); err == nil {
				t.Fatalf("%s invalid was accepted", tc.name)
			}
		}
		cfg := config.Default()
		cfg.KeyStore.Keys = []config.KeyRef{{ID: "pi"}}
		err := applyTarget(&cfg, url.Values{
			"name": {"pc"}, "address": {"192.0.2.20"}, "ssh": {"1"},
			"sshUser": {"barnacle"}, "keyId": {"pi"}, "profile": {"linux"},
		})
		if err == nil || !strings.Contains(err.Error(), "preflight") {
			t.Fatalf("ssh without preflight: %v", err)
		}
	})
}

func TestEditorHTTP(t *testing.T) {
	t.Run("editor: download matches MarshalIndent of the saved config, including the trailing newline", func(t *testing.T) {
		h, path := editorHandler(t, config.Default())
		res := editorGet(t, h, "/config/download")
		body := readBody(t, res)
		if res.StatusCode != http.StatusOK {
			t.Fatalf("status %d %s", res.StatusCode, body)
		}
		want, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(body, want) || !bytes.HasSuffix(body, []byte("\n")) {
			t.Fatalf("download does not match the file")
		}
		again, err := config.Marshal(mustConfig(t, want))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(body, again) {
			t.Fatal("download is not pretty JSON")
		}
	})

	t.Run("editor: upload of that download round-trips", func(t *testing.T) {
		h, path := editorHandler(t, config.Default())
		res := editorGet(t, h, "/config")
		token := csrfOf(t, res)
		down := readBody(t, editorGet(t, h, "/config/download"))
		up := upload(t, h, token, down, "")
		if up.StatusCode != http.StatusSeeOther {
			t.Fatalf("upload %d %s", up.StatusCode, readBody(t, up))
		}
		got, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, down) {
			t.Fatal("uploaded file differs")
		}
	})

	t.Run("editor: a normal download contains no private key; an inline-key download sets the warning", func(t *testing.T) {
		h, _ := editorHandler(t, config.Default())
		res := editorGet(t, h, "/config/download")
		body := readBody(t, res)
		if bytes.Contains(body, []byte("PRIVATE KEY")) || res.Header.Get("X-Barnacle-Warning") != "" {
			t.Fatal("normal download leaked a key")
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
		res = editorGet(t, h, "/config/download")
		body = readBody(t, res)
		if !bytes.Contains(body, []byte("PRIVATE KEY")) {
			t.Fatal("inline download omitted the key")
		}
		if res.Header.Get("X-Barnacle-Warning") == "" {
			t.Fatal("inline download did not set the warning")
		}
		page := readBody(t, editorGet(t, h, "/config"))
		if !bytes.Contains(page, []byte("inline private key")) || !bytes.Contains(page, []byte("Save general")) {
			t.Fatal("editor page did not render")
		}
		targets := readBody(t, editorGet(t, h, "/config?section=targets"))
		if !bytes.Contains(targets, []byte("Save target")) {
			t.Fatal("targets section did not render")
		}
	})

	t.Run("editor: include-keys asks for a passphrase and the restore path prompts", func(t *testing.T) {
		cfg := config.Default()
		cfg.KeyStore.Keys = []config.KeyRef{{ID: "pi"}}
		keys := mem.New()
		mat, err := keystore.Generate("barnacle")
		if err != nil {
			t.Fatal(err)
		}
		if err := keys.Put("pi", mat.PrivatePEM); err != nil {
			t.Fatal(err)
		}
		h, _ := editorHandlerKeys(t, cfg, keys)
		res := editorGet(t, h, "/config")
		token := csrfOf(t, res)
		missing := postFormCookie(t, h, "/config/export", token, url.Values{"include": {"1"}, "csrf": {token}})
		if missing.StatusCode != http.StatusBadRequest || !bytes.Contains(readBody(t, missing), []byte("passphrase is required")) {
			t.Fatalf("missing passphrase %d", missing.StatusCode)
		}
		exported := postFormCookie(t, h, "/config/export", token, url.Values{
			"include": {"1"}, "csrf": {token}, "passphrase": {"correct horse"},
		})
		doc := readBody(t, exported)
		if exported.StatusCode != http.StatusOK || bytes.Contains(doc, []byte("PRIVATE KEY")) {
			t.Fatalf("export %d", exported.StatusCode)
		}
		if err := keys.Delete("pi"); err != nil {
			t.Fatal(err)
		}
		refused := upload(t, h, token, doc, "")
		if refused.StatusCode != http.StatusBadRequest || !bytes.Contains(readBody(t, refused), []byte("passphrase is required")) {
			t.Fatalf("restore prompt %d %s", refused.StatusCode, readBody(t, refused))
		}
		if _, err := keys.Get("pi"); err == nil {
			t.Fatal("wrong restore wrote a key")
		}
		restored := upload(t, h, token, doc, "correct horse")
		if restored.StatusCode != http.StatusSeeOther {
			t.Fatalf("restore %d %s", restored.StatusCode, readBody(t, restored))
		}
		if _, err := keys.Get("pi"); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("editor: a failed include-keys restore leaves the previous private keys", func(t *testing.T) {
		srcEdge, err := keystore.Generate("edge")
		if err != nil {
			t.Fatal(err)
		}
		srcCore, err := keystore.Generate("core")
		if err != nil {
			t.Fatal(err)
		}
		src := mem.New()
		if err := src.Put("edge", srcEdge.PrivatePEM); err != nil {
			t.Fatal(err)
		}
		if err := src.Put("core", srcCore.PrivatePEM); err != nil {
			t.Fatal(err)
		}
		exportedCfg := config.Default()
		exportedCfg.Timezone = "UTC"
		exportedCfg.Interval = "45s"
		exportedCfg.KeyStore.Keys = []config.KeyRef{{ID: "edge"}, {ID: "core"}}
		doc, err := keystore.Export(exportedCfg, src, "correct horse")
		if err != nil {
			t.Fatal(err)
		}

		keptEdge, err := keystore.Generate("kept-edge")
		if err != nil {
			t.Fatal(err)
		}
		keptCore, err := keystore.Generate("kept-core")
		if err != nil {
			t.Fatal(err)
		}
		keys := mem.New()
		if err := keys.Put("edge", keptEdge.PrivatePEM); err != nil {
			t.Fatal(err)
		}
		if err := keys.Put("core", keptCore.PrivatePEM); err != nil {
			t.Fatal(err)
		}
		live := config.Default()
		live.Timezone = "UTC"
		live.KeyStore.Keys = []config.KeyRef{{ID: "edge"}, {ID: "core"}}
		dir := t.TempDir()
		path := filepath.Join(dir, "config.json")
		if err := config.Save(path, live); err != nil {
			t.Fatal(err)
		}
		before, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		loaded, err := config.Unmarshal(before)
		if err != nil {
			t.Fatal(err)
		}
		loc, err := timefmt.LoadZone("UTC")
		if err != nil {
			t.Fatal(err)
		}
		f := newFixture(t, time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC))
		srv, err := New(Options{
			Store: f.store, Config: loaded, Clock: f.clk, Location: loc,
			Auth: f.authn, ConfigPath: path, Configs: filepath.Join(dir, "configs"),
			Keys: keys, Transport: &fake.Transport{},
			Apply: func(context.Context, config.Config) (ApplyResult, error) {
				return ApplyResult{}, errors.New("apply failed")
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		h := srv.Handler()
		token := csrfOf(t, editorGet(t, h, "/config"))
		res := upload(t, h, token, doc.Document, "correct horse")
		if res.StatusCode == http.StatusOK {
			t.Fatalf("restore succeeded %s", readBody(t, res))
		}
		_ = readBody(t, res)
		got, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, before) {
			t.Fatal("failed restore changed config.json")
		}
		edge, err := keys.Get("edge")
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(edge, keptEdge.PrivatePEM) {
			t.Fatal("edge key was replaced")
		}
		core, err := keys.Get("core")
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(core, keptCore.PrivatePEM) {
			t.Fatal("core key was replaced")
		}
	})

	t.Run("editor: a form without the csrf token is refused and the api requires its header", func(t *testing.T) {
		h, path := editorHandler(t, config.Default())
		res := postRaw(t, h, "/config/general", "interval=45s")
		if res.StatusCode != http.StatusForbidden {
			t.Fatalf("form status %d", res.StatusCode)
		}
		page := editorGet(t, h, "/config")
		token := csrfOf(t, page)
		ok := postFormCookie(t, h, "/config/general", token, url.Values{"csrf": {token}, "interval": {"45s"}, "notifier": {"null"}})
		if ok.StatusCode != http.StatusSeeOther {
			t.Fatalf("valid form %d %s", ok.StatusCode, readBody(t, ok))
		}
		got := mustConfig(t, readFile(t, path))
		if got.Interval != "45s" {
			t.Fatalf("interval %s", got.Interval)
		}
		denied := postRaw(t, h, "/api/config/target", `{"name":"gw","address":"192.0.2.1"}`)
		if denied.StatusCode != http.StatusForbidden {
			t.Fatalf("api status %d", denied.StatusCode)
		}
		evil := apiJSON(t, h, "/api/config/target", `{"name":"gw","address":"192.0.2.1"}`, "https://evil.example")
		if evil.StatusCode != http.StatusForbidden {
			t.Fatalf("origin status %d", evil.StatusCode)
		}
		added := apiJSON(t, h, "/api/config/target", `{"name":"gw","address":"192.0.2.1"}`, "")
		if added.StatusCode != http.StatusOK {
			t.Fatalf("add %d %s", added.StatusCode, readBody(t, added))
		}
		second := apiJSON(t, h, "/api/config/target", `{"name":"nas","address":"192.0.2.2"}`, "")
		if second.StatusCode != http.StatusOK {
			t.Fatalf("second %d %s", second.StatusCode, readBody(t, second))
		}
		hist := apiJSON(t, h, "/api/config/history", "", "")
		if hist.StatusCode != http.StatusOK {
			t.Fatalf("history %d %s", hist.StatusCode, readBody(t, hist))
		}
		var listed saveBody
		if err := json.Unmarshal(readBody(t, hist), &listed); err != nil {
			t.Fatal(err)
		}
		if len(listed.Revisions) < 2 {
			t.Fatalf("revisions %v", listed.Revisions)
		}
		restored := apiJSON(t, h, "/api/config/history/restore", `{"id":"`+listed.Revisions[0]+`"}`, "")
		if restored.StatusCode != http.StatusOK {
			t.Fatalf("restore %d %s", restored.StatusCode, readBody(t, restored))
		}
		final := mustConfig(t, readFile(t, path))
		if len(final.Targets) != 1 || final.Targets[0].Name != "gw" {
			t.Fatalf("targets %+v", final.Targets)
		}
	})

	t.Run("probe: a second probe inside the rate-limit window is refused", func(t *testing.T) {
		h, _ := editorHandler(t, config.Default())
		body := `{"host":"192.0.2.10"}`
		first := apiJSON(t, h, "/api/probe", body, "")
		if first.StatusCode != http.StatusOK {
			t.Fatalf("probe %d %s", first.StatusCode, readBody(t, first))
		}
		second := apiJSON(t, h, "/api/probe", body, "")
		if second.StatusCode != http.StatusTooManyRequests {
			t.Fatalf("second probe %d %s", second.StatusCode, readBody(t, second))
		}
		if !bytes.Contains(readBody(t, second), []byte(probe.ErrLimited.Error())) {
			t.Fatal("rate-limit text missing")
		}
	})
}

func TestEditorUplink(t *testing.T) {
	t.Run("editor: a graph target round-trips chosen uplink metrics and uplinkSeries yields them", func(t *testing.T) {
		h, path := editorHandler(t, config.Default())
		token := csrfOf(t, editorGet(t, h, "/config"))
		saveTarget(t, h, token, url.Values{
			"name": {"gw"}, "address": {"192.0.2.1"}, "display": {config.DisplayGraph},
			"uplink": {config.UplinkMax, config.UplinkMin},
		})
		got := mustConfig(t, readFile(t, path))
		if len(got.Targets) != 1 || got.Targets[0].Display != config.DisplayGraph {
			t.Fatalf("%+v", got.Targets)
		}
		if strings.Join(got.Targets[0].UplinkMetrics, ",") != "min,max" {
			t.Fatalf("uplink %v", got.Targets[0].UplinkMetrics)
		}
		assertUplink(t, got, "gw min", "gw max")
	})

	t.Run("editor: a graph target with no metrics saves avg and loss", func(t *testing.T) {
		cfg := config.Default()
		cfg.Targets = []config.Target{{
			Name: "gw", Address: "192.0.2.1", Display: config.DisplayGraph,
			UplinkMetrics: []string{config.UplinkMin},
		}}
		h, path := editorHandler(t, cfg)
		token := csrfOf(t, editorGet(t, h, "/config"))
		saveTarget(t, h, token, url.Values{
			"name": {"gw"}, "address": {"8.8.8.8"}, "display": {config.DisplayGraph},
			"snmpVersion": {""}, "iface": {"eth0"}, "profile": {config.ProfileLinux},
		})
		got := mustConfig(t, readFile(t, path))
		target := got.Targets[0]
		if target.Address != "8.8.8.8" || target.SNMP != nil {
			t.Fatalf("%+v", target)
		}
		if strings.Join(target.UplinkMetrics, ",") != "avg,loss" {
			t.Fatalf("uplink %v", target.UplinkMetrics)
		}
		assertUplink(t, got, "gw avg", "gw loss")
	})

	t.Run("editor: status keeps stored uplink metrics and uplinkSeries yields nothing", func(t *testing.T) {
		cfg := config.Default()
		cfg.Targets = []config.Target{{
			Name: "gw", Address: "192.0.2.1", Display: config.DisplayStatus,
			UplinkMetrics: []string{config.UplinkMin, config.UplinkMax},
			Unreachable:   &config.Threshold{Warn: 1, Critical: 1},
			SNMP: &config.SNMP{
				Version: config.SNMPV2c, Community: "public",
				Interfaces: []config.Interface{{Name: "eth0"}},
			},
		}}
		h, path := editorHandler(t, cfg)
		token := csrfOf(t, editorGet(t, h, "/config"))
		saveTarget(t, h, token, url.Values{
			"name": {"gw"}, "address": {"192.0.2.1"}, "display": {config.DisplayStatus},
		})
		got := mustConfig(t, readFile(t, path))
		target := got.Targets[0]
		if target.Display != config.DisplayStatus || strings.Join(target.UplinkMetrics, ",") != "min,max" {
			t.Fatalf("kept %+v", target.UplinkMetrics)
		}
		if target.SNMP == nil || target.SNMP.Community != "public" || target.Unreachable == nil || target.Unreachable.Critical != 1 {
			t.Fatalf("sections dropped %+v", target)
		}
		assertUplink(t, got)
		saveTarget(t, h, token, url.Values{
			"name": {"gw"}, "address": {"192.0.2.1"}, "display": {config.DisplayStatus},
			"uplink": {config.UplinkAvg},
		})
		got = mustConfig(t, readFile(t, path))
		if got.Targets[0].Display != config.DisplayStatus || strings.Join(got.Targets[0].UplinkMetrics, ",") != "avg" {
			t.Fatalf("stored %v", got.Targets[0].UplinkMetrics)
		}
		assertUplink(t, got)
	})

	t.Run("editor: the targets list shows display and metrics, and edit pre-checks them", func(t *testing.T) {
		cfg := config.Default()
		cfg.Targets = []config.Target{
			{
				Name: "gw", Address: "192.0.2.1", Display: config.DisplayGraph,
				UplinkMetrics: []string{config.UplinkAvg, config.UplinkLoss},
				Latency:       &config.Threshold{Warn: 50, Critical: 200},
			},
			{
				Name: "dish", Address: "192.168.100.1", Display: config.DisplayStatus,
				UplinkMetrics: []string{config.UplinkMin, config.UplinkMax},
			},
		}
		h, _ := editorHandler(t, cfg)
		plain := string(readBody(t, editorGet(t, h, "/config?section=targets")))
		blank := between(plain, "<h2>Targets</h2>", "</section>")
		if !strings.Contains(blank, "gw 192.0.2.1 graph ping") || !strings.Contains(blank, "avg, loss") || !strings.Contains(blank, "dish 192.168.100.1 status ping") || !strings.Contains(blank, "min, max") {
			t.Fatalf("list\n%s", blank)
		}
		if strings.Count(blank, `name="uplink"`) != 4 || strings.Contains(blank, `name="uplink" value="min" checked`) {
			t.Fatalf("blank form\n%s", blank)
		}
		if strings.Contains(blank, `name="orig_name"`) {
			t.Fatalf("blank form has orig_name\n%s", blank)
		}
		page := string(readBody(t, editorGet(t, h, "/config?edit=gw")))
		section := between(page, "<h2>Targets</h2>", "</section>")
		if !strings.Contains(section, "Replacing gw.") || !strings.Contains(section, `value="graph" selected`) {
			t.Fatalf("edit\n%s", section)
		}
		if !strings.Contains(section, `name="orig_name" value="gw"`) {
			t.Fatalf("edit missing orig_name\n%s", section)
		}
		if !strings.Contains(section, `value="avg" checked`) || !strings.Contains(section, `value="loss" checked`) {
			t.Fatalf("pre-check\n%s", section)
		}
		if strings.Contains(section, `value="min" checked`) || strings.Contains(section, `value="max" checked`) {
			t.Fatalf("extra check\n%s", section)
		}
		if !strings.Contains(section, "only when Display is graph") || !strings.Contains(section, `value="50"`) {
			t.Fatalf("note or latency\n%s", section)
		}
		testutil.Golden(t, filepath.Join("testdata", "config-uplink.html"), []byte(stableCSRF(section)))
	})

	t.Run("editor: choosing graph on a probe suggestion saves avg and loss", func(t *testing.T) {
		h, path := editorHandlerOpt(t, config.Default(), nil, &fake.Transport{
			Burst: parse.Burst{Reachable: true, Avg: 12},
			Dish:  true,
		})
		token := csrfOf(t, editorGet(t, h, "/config"))
		probed := postFormCookie(t, h, "/probe", token, url.Values{"csrf": {token}, "host": {"192.0.2.10"}})
		body := string(readBody(t, probed))
		if probed.StatusCode != http.StatusOK || !strings.Contains(body, `name="display.ping"`) || !strings.Contains(body, `name="display.starlink"`) {
			t.Fatalf("probe %d %s", probed.StatusCode, body)
		}
		form := applyForm(body)
		form.Set("csrf", token)
		form["suggestion"] = []string{"ping", "starlink"}
		form.Set("display.ping", config.DisplayGraph)
		form.Set("display.starlink", config.DisplayGraph)
		saved := postFormCookie(t, h, "/probe/apply", token, form)
		if saved.StatusCode != http.StatusOK {
			t.Fatalf("apply %d %s", saved.StatusCode, readBody(t, saved))
		}
		got := mustConfig(t, readFile(t, path))
		if len(got.Targets) != 2 {
			t.Fatalf("%+v", got.Targets)
		}
		for _, target := range got.Targets {
			if target.Display != config.DisplayGraph || strings.Join(target.UplinkMetrics, ",") != "avg,loss" {
				t.Fatalf("%+v", target)
			}
		}
		assertUplink(t, got, "192.0.2.10 avg", "192.0.2.10 loss", "starlink avg", "starlink loss")
	})
}

func TestCheckPartialUpdate(t *testing.T) {
	router := config.Check{
		Name: "router", Kind: config.KindHTTP, Display: config.DisplayStatus, Liveness: true,
		DownAfter: 4, UpAfter: 3, Timeout: "12s",
		URL: "https://203.0.113.5/health", Method: "POST", Status: []int{200, 204},
		FollowRedirects: true, SkipVerify: true,
		Match:    &config.Match{Kind: config.MatchSubstring, Expr: "ok"},
		Slow:     &config.Threshold{Warn: 400, Critical: 900},
		CertDays: &config.CertDays{Warn: 30, Critical: 7},
	}
	resolver := config.Check{
		Name: "resolver", Kind: config.KindDNS, Display: config.DisplayStatus, Liveness: true,
		DownAfter: 5, UpAfter: 4, Timeout: "8s",
		Server: "192.0.2.53", Query: "example.com", Type: "AAAA", Expected: "2001:db8::1",
	}

	t.Run("check: editing with name, kind, and url keeps fields the form did not send", func(t *testing.T) {
		cfg := config.Default()
		cfg.SetCheck(router)
		cfg.SetCheck(resolver)
		if err := applyCheck(&cfg, url.Values{
			"name": {"router"}, "kind": {config.KindHTTP}, "url": {"https://203.0.113.5/status"},
		}); err != nil {
			t.Fatal(err)
		}
		got := cfg.Checks()[0]
		if got.URL != "https://203.0.113.5/status" || got.Timeout != "12s" || got.DownAfter != 4 || got.UpAfter != 3 {
			t.Fatalf("shared fields %+v", got)
		}
		if !got.FollowRedirects || !got.Liveness || !got.SkipVerify || got.Method != "POST" {
			t.Fatalf("flags %+v", got)
		}
		if got.CertDays == nil || got.CertDays.Warn != 30 || got.CertDays.Critical != 7 {
			t.Fatalf("certDays %+v", got.CertDays)
		}
		if got.Slow == nil || got.Slow.Warn != 400 || got.Match == nil || got.Match.Expr != "ok" {
			t.Fatalf("slow or match %+v", got)
		}
		if strings.Join(ints(got.Status), ",") != "200,204" {
			t.Fatalf("status %v", got.Status)
		}
		if cfg.Checks()[1].Name != "resolver" || cfg.Checks()[1].Timeout != "8s" || cfg.Checks()[1].Expected != "2001:db8::1" {
			t.Fatalf("other check %+v", cfg.Checks()[1])
		}
	})

	t.Run("check: a posted field updates, and a blank number does not wipe the stored one", func(t *testing.T) {
		cfg := config.Default()
		cfg.SetCheck(router)
		if err := applyCheck(&cfg, url.Values{
			"name": {"router"}, "kind": {config.KindHTTP},
			"timeout": {"9s"}, "downAfter": {"6"}, "upAfter": {""},
			"follow": {"0"}, "liveness": {""},
			"certWarn": {"14"}, "certCritical": {"3"},
			"status": {""}, "method": {""},
		}); err != nil {
			t.Fatal(err)
		}
		got := cfg.Checks()[0]
		if got.Timeout != "9s" || got.DownAfter != 6 || got.UpAfter != 3 {
			t.Fatalf("counts %+v timeout %s", got, got.Timeout)
		}
		if got.FollowRedirects || got.Liveness || got.Method != config.DefaultHTTPMethod {
			t.Fatalf("cleared %+v", got)
		}
		if got.CertDays == nil || got.CertDays.Warn != 14 || got.CertDays.Critical != 3 {
			t.Fatalf("cert %+v", got.CertDays)
		}
		if strings.Join(ints(got.Status), ",") != "200,204" || got.URL != router.URL {
			t.Fatalf("kept %+v", got)
		}
	})

	t.Run("check: changing kind drops the other kind's fields and keeps the shared ones", func(t *testing.T) {
		cfg := config.Default()
		cfg.SetCheck(router)
		if err := applyCheck(&cfg, url.Values{
			"name": {"router"}, "kind": {config.KindDNS},
			"server": {"192.0.2.53"}, "query": {"example.com"},
		}); err != nil {
			t.Fatal(err)
		}
		got := cfg.Checks()[0]
		if got.Kind != config.KindDNS || got.Server != "192.0.2.53" || got.Query != "example.com" || got.Type != config.DefaultDNSType {
			t.Fatalf("dns %+v", got)
		}
		if got.URL != "" || got.FollowRedirects || got.CertDays != nil || got.Slow != nil || got.Match != nil || got.SkipVerify || len(got.Status) != 0 {
			t.Fatalf("http fields left %+v", got)
		}
		if got.Timeout != "12s" || got.DownAfter != 4 || got.UpAfter != 3 || !got.Liveness {
			t.Fatalf("shared %+v", got)
		}
		cfg = config.Default()
		cfg.SetCheck(resolver)
		if err := applyCheck(&cfg, url.Values{
			"name": {"resolver"}, "kind": {config.KindHTTP}, "url": {"https://203.0.113.5/"},
		}); err != nil {
			t.Fatal(err)
		}
		got = cfg.Checks()[0]
		if got.Kind != config.KindHTTP || got.URL != "https://203.0.113.5/" || got.Server != "" || got.Query != "" || got.Expected != "" || got.Type != "" {
			t.Fatalf("http %+v", got)
		}
		if got.Timeout != "8s" || got.DownAfter != 5 || got.Method != config.DefaultHTTPMethod || strings.Join(ints(got.Status), ",") != "200" {
			t.Fatalf("prepared %+v", got)
		}
	})

	t.Run("check: a new check still fills defaults, and a bad kind change is not saved over HTTP", func(t *testing.T) {
		cfg := config.Default()
		if err := applyCheck(&cfg, url.Values{
			"name": {"resolver"}, "kind": {config.KindDNS}, "server": {"192.0.2.1"}, "query": {"example.com"},
		}); err != nil {
			t.Fatal(err)
		}
		got := cfg.Checks()[0]
		if got.Timeout != config.DefaultCheckTimeout || got.DownAfter != config.DefaultDownAfter || got.UpAfter != config.DefaultUpAfter || got.Type != config.DefaultDNSType {
			t.Fatalf("defaults %+v", got)
		}
		checkCfg := config.Config{Timezone: "UTC"}
		checkCfg.SetCheck(router)
		h, path := editorHandler(t, checkCfg)
		before := readFile(t, path)
		token := csrfOf(t, editorGet(t, h, "/config"))
		res := postFormCookie(t, h, "/config/check", token, url.Values{
			"csrf": {token}, "name": {"router"}, "kind": {config.KindDNS},
		})
		if res.StatusCode != http.StatusBadRequest {
			t.Fatalf("status %d %s", res.StatusCode, readBody(t, res))
		}
		if !bytes.Equal(before, readFile(t, path)) {
			t.Fatal("rejected kind change was written")
		}
	})

	t.Run("check: POST /config/check with name, kind, and url keeps certDays and timeout", func(t *testing.T) {
		checkCfg := config.Config{Timezone: "UTC"}
		checkCfg.SetCheck(router)
		checkCfg.SetCheck(resolver)
		h, path := editorHandler(t, checkCfg)
		token := csrfOf(t, editorGet(t, h, "/config"))
		res := postFormCookie(t, h, "/config/check", token, url.Values{
			"csrf": {token}, "name": {"router"}, "kind": {config.KindHTTP},
			"url": {"https://203.0.113.5/live"},
		})
		if res.StatusCode != http.StatusSeeOther {
			t.Fatalf("save %d %s", res.StatusCode, readBody(t, res))
		}
		saved := mustConfig(t, readFile(t, path))
		if len(saved.Checks()) != 2 {
			t.Fatalf("%+v", saved.Checks())
		}
		got := saved.Checks()[0]
		if got.URL != "https://203.0.113.5/live" || got.Timeout != "12s" || got.DownAfter != 4 || got.UpAfter != 3 {
			t.Fatalf("%+v", got)
		}
		if got.CertDays == nil || got.CertDays.Warn != 30 || got.CertDays.Critical != 7 || !got.FollowRedirects {
			t.Fatalf("cert or redirects %+v", got)
		}
		if !got.Liveness || got.Method != "POST" || got.Slow == nil || got.Slow.Critical != 900 {
			t.Fatalf("other fields %+v", got)
		}
		if saved.Checks()[1].Expected != "2001:db8::1" || saved.Checks()[1].Timeout != "8s" {
			t.Fatalf("resolver %+v", saved.Checks()[1])
		}
		again, err := config.Marshal(saved)
		if err != nil {
			t.Fatal(err)
		}
		if string(again) != string(readFile(t, path)) {
			t.Fatal("check file is not stable pretty JSON")
		}
	})
}

func TestHostDiskClear(t *testing.T) {
	t.Run("host: an omitted disks field keeps the list and an empty field clears it", func(t *testing.T) {
		cfg := config.Default()
		cfg.Host.Disks = []string{"/", "/data"}
		cfg.Host.Enabled = true
		if err := applyHost(&cfg, url.Values{"enabled": {"1"}, "proc": {"/proc"}, "sys": {"/sys"}}); err != nil {
			t.Fatal(err)
		}
		if strings.Join(cfg.Host.Disks, ",") != "/,/data" || !cfg.Host.Enabled {
			t.Fatalf("omitted %+v", cfg.Host)
		}
		if err := applyHost(&cfg, url.Values{"enabled": {"1"}, "disks": {""}}); err != nil {
			t.Fatal(err)
		}
		if cfg.Host.Disks == nil || len(cfg.Host.Disks) != 0 {
			t.Fatalf("cleared %#v", cfg.Host.Disks)
		}
		if err := applyHost(&cfg, url.Values{"enabled": {"1"}, "disks": {" /var , /data "}}); err != nil {
			t.Fatal(err)
		}
		if strings.Join(cfg.Host.Disks, ",") != "/var,/data" {
			t.Fatalf("trimmed %v", cfg.Host.Disks)
		}
		if err := applyHost(&cfg, url.Values{"enabled": {"1"}, "disks": {" , "}}); err != nil {
			t.Fatal(err)
		}
		if cfg.Host.Disks == nil || len(cfg.Host.Disks) != 0 {
			t.Fatalf("blank parts %#v", cfg.Host.Disks)
		}
	})

	t.Run("host: POST /config/host with an empty disks field clears the saved list", func(t *testing.T) {
		start := config.Default()
		start.Timezone = "UTC"
		start.Host.Enabled = true
		start.Host.Disks = []string{"/", "/data"}
		start.Host.SkipNet = true
		h, path := editorHandler(t, start)
		token := csrfOf(t, editorGet(t, h, "/config"))
		keep := postFormCookie(t, h, "/config/host", token, url.Values{
			"csrf": {token}, "enabled": {"1"}, "skipNet": {"1"},
		})
		if keep.StatusCode != http.StatusSeeOther {
			t.Fatalf("keep %d %s", keep.StatusCode, readBody(t, keep))
		}
		kept := mustConfig(t, readFile(t, path))
		if strings.Join(kept.Host.Disks, ",") != "/,/data" || !kept.Host.SkipNet {
			t.Fatalf("omitted %+v", kept.Host)
		}
		clear := postFormCookie(t, h, "/config/host", token, url.Values{
			"csrf": {token}, "enabled": {"1"}, "skipNet": {"1"}, "disks": {""},
		})
		if clear.StatusCode != http.StatusSeeOther {
			t.Fatalf("clear %d %s", clear.StatusCode, readBody(t, clear))
		}
		cleared := mustConfig(t, readFile(t, path))
		if cleared.Host.Disks == nil || len(cleared.Host.Disks) != 0 || !cleared.Host.Enabled || !cleared.Host.SkipNet {
			t.Fatalf("cleared %+v", cleared.Host)
		}
		raw := readFile(t, path)
		again, err := config.Marshal(cleared)
		if err != nil {
			t.Fatal(err)
		}
		if string(again) != string(raw) {
			t.Fatal("host file is not stable pretty JSON")
		}
	})
}

func ints(values []int) []string {
	out := make([]string, len(values))
	for i, n := range values {
		out[i] = strconv.Itoa(n)
	}
	return out
}

func TestEditorKeepsDependsOn(t *testing.T) {
	t.Run("editor: saving a target keeps dependsOn", func(t *testing.T) {
		cfg := config.Default()
		cfg.Targets = []config.Target{
			{Name: "gateway", Address: "192.0.2.1", Display: config.DisplayStatus},
			{Name: "camera", Address: "192.0.2.10", Display: config.DisplayStatus, DependsOn: "192.0.2.1"},
		}
		h, path := editorHandler(t, cfg)
		token := csrfOf(t, editorGet(t, h, "/config"))
		saveTarget(t, h, token, url.Values{
			"name": {"camera"}, "address": {"192.0.2.10"}, "display": {config.DisplayStatus},
		})
		raw := readFile(t, path)
		got := mustConfig(t, raw)
		var camera config.Target
		for _, target := range got.Targets {
			if target.Name == "camera" {
				camera = target
			}
		}
		if camera.DependsOn != "192.0.2.1" {
			t.Fatalf("dependsOn %q\n%s", camera.DependsOn, raw)
		}
		if !bytes.Contains(raw, []byte("      \"dependsOn\": \"192.0.2.1\"")) {
			t.Fatalf("pretty dependsOn missing\n%s", raw)
		}
	})
}

func saveTarget(t *testing.T, h http.Handler, token string, form url.Values) {
	t.Helper()
	form.Set("csrf", token)
	res := postFormCookie(t, h, "/config/target", token, form)
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("save %d %s", res.StatusCode, readBody(t, res))
	}
}

func assertUplink(t *testing.T, cfg config.Config, legends ...string) {
	t.Helper()
	series := uplinkSeries(cfg, nil)
	if len(series) != len(legends) {
		t.Fatalf("series %+v", series)
	}
	for i, legend := range legends {
		if series[i].Legend != legend || !strings.Contains(series[i].Query, "target=") {
			t.Fatalf("series[%d] %+v", i, series[i])
		}
	}
}

var csrfValue = regexp.MustCompile(`value="[0-9a-f]{32}"`)

func stableCSRF(section string) string {
	return csrfValue.ReplaceAllString(section, `value="csrf"`)
}

func editorHandler(t *testing.T, cfg config.Config) (http.Handler, string) {
	t.Helper()
	return editorHandlerKeys(t, cfg, nil)
}

func editorHandlerKeys(t *testing.T, cfg config.Config, keys keystore.KeyStore) (http.Handler, string) {
	t.Helper()
	return editorHandlerOpt(t, cfg, keys, &fake.Transport{})
}

func editorHandlerOpt(t *testing.T, cfg config.Config, keys keystore.KeyStore, tr probe.Transport) (http.Handler, string) {
	t.Helper()
	if cfg.Timezone == "" {
		cfg.Timezone = "UTC"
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
	loc, err := timefmt.LoadZone("UTC")
	if err != nil {
		t.Fatal(err)
	}
	f := newFixture(t, time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC))
	srv, err := New(Options{
		Store: f.store, Config: loaded, Clock: f.clk, Location: loc,
		Auth: f.authn, ConfigPath: path, Configs: filepath.Join(dir, "configs"),
		Keys: keys, Transport: tr,
	})
	if err != nil {
		t.Fatal(err)
	}
	return srv.Handler(), path
}

func editorGet(t *testing.T, h http.Handler, path string) *http.Response {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	return do(t, h, req)
}

func csrfOf(t *testing.T, res *http.Response) string {
	t.Helper()
	for _, c := range res.Cookies() {
		if c.Name == csrfCookie {
			return c.Value
		}
	}
	t.Fatal("missing csrf cookie")
	return ""
}

func postFormCookie(t *testing.T, h http.Handler, path, token string, form url.Values) *http.Response {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(&http.Cookie{Name: csrfCookie, Value: token})
	return do(t, h, req)
}

func postRaw(t *testing.T, h http.Handler, path, body string) *http.Response {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	return do(t, h, req)
}

func apiJSON(t *testing.T, h http.Handler, path, body, origin string) *http.Response {
	t.Helper()
	method := http.MethodPost
	if path == "/api/config/history" || path == "/api/config" {
		method = http.MethodGet
	}
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Barnacle-Request", "1")
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	return do(t, h, req)
}

func upload(t *testing.T, h http.Handler, token string, doc []byte, pass string) *http.Response {
	t.Helper()
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	part, err := w.CreateFormFile("file", "config.json")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := part.Write(doc); err != nil {
		t.Fatal(err)
	}
	if err := w.WriteField("csrf", token); err != nil {
		t.Fatal(err)
	}
	if err := w.WriteField("passphrase", pass); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/config/upload", &buf)
	req.Header.Set("Content-Type", w.FormDataContentType())
	req.AddCookie(&http.Cookie{Name: csrfCookie, Value: token})
	return do(t, h, req)
}

func readBody(t *testing.T, res *http.Response) []byte {
	t.Helper()
	defer func() { _ = res.Body.Close() }()
	body, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	return body
}

func readFile(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func mustConfig(t *testing.T, data []byte) config.Config {
	t.Helper()
	cfg, err := config.Unmarshal(data)
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func TestEditorKeepsPerIPFields(t *testing.T) {
	cfg := config.Default()
	cfg.Targets = []config.Target{{
		Name: "gateway", Address: "192.0.2.1", DependsOn: "192.0.2.9",
		SNMP: &config.SNMP{Community: "public", Interfaces: []config.Interface{{Name: "eth0"}}},
	}, {
		Name: "upstream", Address: "192.0.2.9",
	}}
	cfg.SetCheck(config.Check{Name: "admin", Kind: config.KindHTTP, URL: "https://192.0.2.1/admin", SkipVerify: true})
	cfg.HomeGraphs = &config.HomeGraphs{
		SelectedGroup: "uplinks",
		Groups: []config.HomeGraphGroup{{
			ID: "uplinks", Title: "Uplink latency", Order: 1,
			Graphs: []config.HomeGraph{{
				Title:  "Gateway latency",
				Series: []config.HomeSeries{{Target: "192.0.2.1", Metric: "ping_rtt_avg_ms"}},
			}},
		}},
	}
	h, path := editorHandler(t, cfg)
	token := csrfOf(t, editorGet(t, h, "/config"))
	saveTarget(t, h, token, url.Values{
		"orig_name": {"gateway"}, "name": {"gateway"}, "address": {"192.0.2.1"},
		"display": {config.DisplayStatus},
	})
	saved := mustConfig(t, readFile(t, path))
	gw := saved.Targets[0]
	if gw.DependsOn != "192.0.2.9" || gw.SNMP == nil || gw.SNMP.Community != "public" {
		t.Fatalf("target %+v", gw)
	}
	if len(gw.Checks) != 1 || gw.Checks[0].Name != "admin" || !gw.Checks[0].SkipVerify {
		t.Fatalf("checks %+v", gw.Checks)
	}
	if saved.HomeGraphs == nil || saved.HomeGraphs.SelectedGroup != "uplinks" || saved.HomeGraphs.Groups[0].Title != "Uplink latency" {
		t.Fatalf("homeGraphs %+v", saved.HomeGraphs)
	}
}

func TestEditorSlashInterface(t *testing.T) {
	h, path := editorHandler(t, config.Default())
	token := csrfOf(t, editorGet(t, h, "/config"))
	saveTarget(t, h, token, url.Values{
		"name": {"switch"}, "address": {"192.0.2.20"}, "display": {config.DisplayGraph},
		"snmp": {"1"}, "snmpVersion": {"2c"}, "community": {"public"},
		"iface":      {"GigabitEthernet1/0/1", "vlan:10"},
		"ifaceIn":    {"GigabitEthernet1/0/1"},
		"ifaceOut":   {"vlan:10"},
		"ifaceIndex": {"", ""},
	})
	got := mustConfig(t, readFile(t, path))
	if len(got.Targets) != 1 || got.Targets[0].SNMP == nil || len(got.Targets[0].SNMP.Interfaces) != 2 {
		t.Fatalf("%+v", got.Targets)
	}
	first, second := got.Targets[0].SNMP.Interfaces[0], got.Targets[0].SNMP.Interfaces[1]
	if first.Name != "GigabitEthernet1/0/1" || strings.Join(first.Metrics, ",") != "in" {
		t.Fatalf("first %+v", first)
	}
	if second.Name != "vlan:10" || strings.Join(second.Metrics, ",") != "out" {
		t.Fatalf("second %+v", second)
	}
	page := string(readBody(t, editorGet(t, h, "/config?edit=switch")))
	if !strings.Contains(page, `value="GigabitEthernet1/0/1"`) || !strings.Contains(page, `value="vlan:10"`) {
		t.Fatalf("editor form\n%s", page)
	}
}
