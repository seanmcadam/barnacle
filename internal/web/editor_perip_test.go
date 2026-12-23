// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package web

import (
	"bytes"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/parse"
	"github.com/seanmcadam/barnacle/internal/probe"
	"github.com/seanmcadam/barnacle/internal/probe/fake"
)

func TestEditorPerIP(t *testing.T) {
	pin := "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

	t.Run("editor: a ping, SNMP, SSH, and web check on one IP stay on that entry", func(t *testing.T) {
		cfg := config.Default()
		cfg.KeyStore.Keys = []config.KeyRef{{ID: "pi"}}
		h, path := editorHandler(t, cfg)
		token := csrfOf(t, editorGet(t, h, "/config"))
		saveTarget(t, h, token, url.Values{
			"orig_name": {}, "name": {"gateway"}, "address": {"192.0.2.1"},
			"display": {config.DisplayStatus}, "pingSet": {"1"}, "ping": {"1"},
			"snmpSet": {"1"}, "snmp": {"1"}, "snmpVersion": {config.SNMPV2c},
			"community": {"public"}, "iface": {"eth0"},
			"sshSet": {"1"}, "ssh": {"1"}, "sshUser": {"barnacle"}, "keyId": {"pi"},
			"profile": {config.ProfileLinux}, "hostKey": {pin},
		})
		res := postFormCookie(t, h, "/config/check", token, url.Values{
			"csrf": {token}, "name": {"admin"}, "kind": {config.KindHTTP},
			"url": {"https://192.0.2.1/admin"},
		})
		if res.StatusCode != http.StatusSeeOther {
			t.Fatalf("check %d %s", res.StatusCode, readBody(t, res))
		}
		saved := mustConfig(t, readFile(t, path))
		if len(saved.Targets) != 1 {
			t.Fatalf("targets %+v", saved.Targets)
		}
		got := saved.Targets[0]
		if !got.Pinged() || got.SNMP == nil || got.SSH == nil || len(got.Checks) != 1 || got.Checks[0].URL != "https://192.0.2.1/admin" {
			t.Fatalf("entry %+v", got)
		}
		down := readBody(t, editorGet(t, h, "/config/download"))
		again, err := config.Marshal(saved)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(down, again) {
			t.Fatal("download does not match MarshalIndent of the saved config")
		}
	})

	t.Run("editor: homepage graph groups round-trip through save and download", func(t *testing.T) {
		cfg := config.Default()
		cfg.Targets = []config.Target{{Name: "gateway", Address: "192.0.2.1"}}
		h, path := editorHandler(t, cfg)
		token := csrfOf(t, editorGet(t, h, "/config"))
		raw := `{
  "selectedGroup": "uplinks",
  "groups": [
    {
      "id": "uplinks",
      "title": "Uplink latency",
      "order": 1,
      "graphs": [
        {
          "title": "Gateway latency",
          "series": [{"target": "192.0.2.1", "metric": "ping_rtt_avg_ms"}]
        }
      ]
    }
  ]
}`
		res := postFormCookie(t, h, "/config/homegraphs", token, url.Values{
			"csrf": {token}, "homeGraphs": {raw},
		})
		if res.StatusCode != http.StatusSeeOther {
			t.Fatalf("save %d %s", res.StatusCode, readBody(t, res))
		}
		saved := mustConfig(t, readFile(t, path))
		if saved.HomeGraphs == nil || saved.HomeGraphs.SelectedGroup != "uplinks" || saved.HomeGraphs.Groups[0].Title != "Uplink latency" {
			t.Fatalf("homeGraphs %+v", saved.HomeGraphs)
		}
		down := readBody(t, editorGet(t, h, "/config/download"))
		if !bytes.Contains(down, []byte(`"title": "Uplink latency"`)) {
			t.Fatalf("download missing homeGraphs\n%s", down)
		}
		saveTarget(t, h, token, url.Values{
			"orig_name": {"gateway"}, "name": {"gateway"}, "address": {"192.0.2.1"},
			"display": {config.DisplayStatus},
		})
		saved = mustConfig(t, readFile(t, path))
		if saved.HomeGraphs == nil || saved.HomeGraphs.Groups[0].Graphs[0].Series[0].Metric != "ping_rtt_avg_ms" {
			t.Fatalf("target save dropped homeGraphs %+v", saved.HomeGraphs)
		}
	})

	t.Run("editor: check-only units are listed and ping can be turned on", func(t *testing.T) {
		cfg := config.Default()
		off := false
		cfg.Targets = []config.Target{{
			Address: "192.0.2.80", Ping: &off,
			Checks: []config.Check{{Name: "wiki", Kind: config.KindHTTP, URL: "http://192.0.2.80/"}},
		}}
		h, path := editorHandler(t, cfg)
		page := string(readBody(t, editorGet(t, h, "/config?section=targets")))
		if !strings.Contains(page, "192.0.2.80") || !strings.Contains(page, "no ping") || !strings.Contains(page, "wiki") {
			t.Fatalf("check-only unit missing\n%s", page)
		}
		if !strings.Contains(page, "Edit check") || !strings.Contains(page, "Save target") || !strings.Contains(page, "Homepage graphs") {
			t.Fatalf("config page truncated\n%s", page)
		}
		token := csrfOf(t, editorGet(t, h, "/config?edit=192.0.2.80"))
		saveTarget(t, h, token, url.Values{
			"orig_name": {"192.0.2.80"}, "address": {"192.0.2.80"},
			"display": {config.DisplayStatus}, "pingSet": {"1"}, "ping": {"1"},
		})
		saved := mustConfig(t, readFile(t, path))
		if len(saved.Targets) != 1 || !saved.Targets[0].Pinged() || len(saved.Targets[0].Checks) != 1 {
			t.Fatalf("%+v", saved.Targets)
		}
	})

	t.Run("editor: unnamed entries can be edited and deleted", func(t *testing.T) {
		cfg := config.Default()
		cfg.Targets = []config.Target{{Address: "192.0.2.9", Display: config.DisplayStatus}}
		h, path := editorHandler(t, cfg)
		page := string(readBody(t, editorGet(t, h, "/config?edit=192.0.2.9")))
		if !strings.Contains(page, `name="orig_name" value="192.0.2.9"`) || !strings.Contains(page, `value="192.0.2.9"`) {
			t.Fatalf("unnamed edit\n%s", page)
		}
		token := csrfOf(t, editorGet(t, h, "/config"))
		saveTarget(t, h, token, url.Values{
			"orig_name": {"192.0.2.9"}, "name": {"edge"}, "address": {"192.0.2.9"},
			"display": {config.DisplayStatus},
		})
		saved := mustConfig(t, readFile(t, path))
		if saved.Targets[0].Name != "edge" {
			t.Fatalf("%+v", saved.Targets[0])
		}
		res := postFormCookie(t, h, "/config/target/delete", token, url.Values{
			"csrf": {token}, "name": {"edge"},
		})
		if res.StatusCode != http.StatusSeeOther {
			t.Fatalf("delete %d %s", res.StatusCode, readBody(t, res))
		}
		saved = mustConfig(t, readFile(t, path))
		if len(saved.Targets) != 0 {
			t.Fatalf("still there %+v", saved.Targets)
		}
	})

	t.Run("editor: dependsOn can be set and cleared", func(t *testing.T) {
		cfg := config.Default()
		cfg.Targets = []config.Target{
			{Name: "gateway", Address: "192.0.2.1"},
			{Name: "camera", Address: "192.0.2.10"},
		}
		h, path := editorHandler(t, cfg)
		token := csrfOf(t, editorGet(t, h, "/config"))
		saveTarget(t, h, token, url.Values{
			"orig_name": {"camera"}, "name": {"camera"}, "address": {"192.0.2.10"},
			"display": {config.DisplayStatus}, "dependsOn": {"192.0.2.1"},
		})
		saved := mustConfig(t, readFile(t, path))
		if saved.Targets[1].DependsOn != "192.0.2.1" {
			t.Fatalf("set %+v", saved.Targets[1])
		}
		saveTarget(t, h, token, url.Values{
			"orig_name": {"camera"}, "name": {"camera"}, "address": {"192.0.2.10"},
			"display": {config.DisplayStatus}, "dependsOn": {""},
		})
		saved = mustConfig(t, readFile(t, path))
		if saved.Targets[1].DependsOn != "" {
			t.Fatalf("clear %+v", saved.Targets[1])
		}
		bad := postFormCookie(t, h, "/config/target", token, url.Values{
			"csrf": {token}, "orig_name": {"camera"}, "name": {"camera"}, "address": {"192.0.2.10"},
			"display": {config.DisplayStatus}, "dependsOn": {"camera.example"},
		})
		body := string(readBody(t, bad))
		if bad.StatusCode != http.StatusBadRequest || !strings.Contains(body, "dependsOn") {
			t.Fatalf("invalid parent %d %s", bad.StatusCode, body)
		}
	})

	t.Run("editor: deleting a referenced entry names the references", func(t *testing.T) {
		cfg := config.Default()
		cfg.Targets = []config.Target{
			{Name: "gateway", Address: "192.0.2.1"},
			{Name: "camera", Address: "192.0.2.10", DependsOn: "192.0.2.1"},
		}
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
		before := readFile(t, path)
		token := csrfOf(t, editorGet(t, h, "/config"))
		res := postFormCookie(t, h, "/config/target/delete", token, url.Values{
			"csrf": {token}, "name": {"gateway"},
		})
		body := string(readBody(t, res))
		if res.StatusCode != http.StatusBadRequest || !strings.Contains(body, "camera") || !strings.Contains(body, "cannot delete") {
			t.Fatalf("delete %d %s", res.StatusCode, body)
		}
		if !strings.Contains(body, "Save target") || strings.Contains(body, "Save general") {
			t.Fatalf("delete left targets\n%s", body)
		}
		if !bytes.Equal(before, readFile(t, path)) {
			t.Fatal("blocked delete wrote the file")
		}
		moved := postFormCookie(t, h, "/config/target", token, url.Values{
			"csrf": {token}, "orig_name": {"gateway"}, "name": {"gateway"}, "address": {"192.0.2.2"},
			"display": {config.DisplayStatus},
		})
		body = string(readBody(t, moved))
		if moved.StatusCode != http.StatusBadRequest || !strings.Contains(body, "camera") {
			t.Fatalf("readdress %d %s", moved.StatusCode, body)
		}
	})

	t.Run("named: a v0.2.0 file loads and is not rewritten until save", func(t *testing.T) {
		legacy := []byte(`{
  "targets": [{"name": "gateway", "address": "192.0.2.1"}],
  "checks": [{"name": "resolver", "kind": "dns", "server": "192.0.2.1", "query": "example.com"}]
}
`)
		h, path := editorHandler(t, config.Default())
		dir := filepath.Join(filepath.Dir(path), "configs")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		named := filepath.Join(dir, "legacy.json")
		if err := os.WriteFile(named, legacy, 0o600); err != nil {
			t.Fatal(err)
		}
		page := editorGet(t, h, "/config")
		if page.StatusCode != http.StatusOK {
			t.Fatalf("view %d", page.StatusCode)
		}
		_ = readBody(t, page)
		got, err := os.ReadFile(named)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, legacy) {
			t.Fatal("viewing named configs rewrote the legacy file")
		}
		token := csrfOf(t, editorGet(t, h, "/config"))
		res := postFormCookie(t, h, "/config/named/restore", token, url.Values{
			"csrf": {token}, "name": {"legacy"},
		})
		if res.StatusCode != http.StatusSeeOther {
			t.Fatalf("restore %d %s", res.StatusCode, readBody(t, res))
		}
		got, err = os.ReadFile(named)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, legacy) {
			t.Fatal("restore rewrote the named file")
		}
		active := mustConfig(t, readFile(t, path))
		if len(active.Targets) != 1 || len(active.Targets[0].Checks) != 1 || active.Targets[0].Checks[0].Name != "resolver" {
			t.Fatalf("migrated %+v", active.Targets)
		}
		save := postFormCookie(t, h, "/config/named/save", token, url.Values{
			"csrf": {token}, "name": {"legacy"},
		})
		if save.StatusCode != http.StatusSeeOther {
			t.Fatalf("named save %d %s", save.StatusCode, readBody(t, save))
		}
		written, err := os.ReadFile(named)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(written, []byte(`"checks": [`)) && !bytes.Contains(written, []byte(`"address": "192.0.2.1"`)) {
			t.Fatalf("named save kept the legacy shape\n%s", written)
		}
		loaded := mustConfig(t, written)
		if len(loaded.Targets[0].Checks) != 1 {
			t.Fatalf("saved %+v", loaded.Targets)
		}
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o644 && info.Mode().Perm() != 0o600 {
			t.Fatalf("mode %o", info.Mode().Perm())
		}
	})
}

func TestProbeApplyIdempotent(t *testing.T) {
	cfg := config.Default()
	cfg.Targets = []config.Target{{
		Name: "gateway", Address: "192.0.2.10",
		Latency: &config.Threshold{Warn: 10, Critical: 20},
		SNMP:    &config.SNMP{Community: "private", Interfaces: []config.Interface{{Name: "eth0"}}},
	}}
	h, path := editorHandlerOpt(t, cfg, nil, &fake.Transport{
		Burst: parse.Burst{Reachable: true, Avg: 12},
		UDP:   map[int]bool{161: true},
		TCP:   map[int]bool{80: true, 8080: true},
		Agent: probe.SNMPFacts{
			Interfaces: []string{"eth0", "eth1"}, Port: 161, Version: config.SNMPV2c, Community: "public",
		},
	})
	token := csrfOf(t, editorGet(t, h, "/probe"))
	probed := postFormCookie(t, h, "/probe", token, url.Values{"csrf": {token}, "host": {"192.0.2.10"}})
	body := string(readBody(t, probed))
	if probed.StatusCode != http.StatusOK {
		t.Fatalf("probe %d %s", probed.StatusCode, body)
	}
	apply := func() {
		t.Helper()
		form := applyForm(body)
		form.Set("csrf", token)
		form["suggestion"] = []string{"ping", "snmp", "http-http", "http-http-8080"}
		saved := postFormCookie(t, h, "/probe/apply", token, form)
		if saved.StatusCode != http.StatusOK {
			t.Fatalf("apply %d %s", saved.StatusCode, readBody(t, saved))
		}
	}
	apply()
	first := mustConfig(t, readFile(t, path))
	apply()
	second := mustConfig(t, readFile(t, path))
	if len(second.Targets) != 1 {
		t.Fatalf("duplicated targets %+v", second.Targets)
	}
	got := second.Targets[0]
	if got.Name != "gateway" || got.Latency == nil || got.Latency.Warn != 10 {
		t.Fatalf("overwrote operator settings %+v", got)
	}
	if got.SNMP == nil || got.SNMP.Community != "private" || len(got.SNMP.Interfaces) != 1 {
		t.Fatalf("overwrote SNMP %+v", got.SNMP)
	}
	if len(got.Checks) != len(first.Targets[0].Checks) {
		t.Fatalf("second apply changed checks %d -> %d", len(first.Targets[0].Checks), len(got.Checks))
	}
	if len(got.Checks) < 1 {
		t.Fatalf("web checks missing %+v", got.Checks)
	}
}
