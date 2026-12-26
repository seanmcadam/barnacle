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
	"strings"
	"testing"

	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/model"
)

func TestConfigSectionMenu(t *testing.T) {
	cfg := config.Default()
	cfg.Timezone = "UTC"
	cfg.Interval = "30s"
	cfg.Targets = []config.Target{{
		Name: "gateway", Address: "192.0.2.1", Display: config.DisplayGraph,
		UplinkMetrics: []string{config.UplinkAvg, config.UplinkLoss},
		SNMP: &config.SNMP{
			Version: config.SNMPV2c, Community: "public",
			Interfaces: []config.Interface{{Name: "eth0", Metrics: []string{config.IfaceIn, config.IfaceOut}}},
		},
		Checks: []config.Check{{Name: "admin", Kind: config.KindHTTP, URL: "https://192.0.2.1/admin"}},
	}}
	h, path := editorHandler(t, cfg)

	t.Run("editor: the config menu lists every section", func(t *testing.T) {
		page := string(readBody(t, editorGet(t, h, "/config")))
		if !strings.Contains(page, `aria-label="Config sections"`) {
			t.Fatalf("menu missing\n%s", page)
		}
		for _, item := range configNav {
			href := `href="/config?section=` + item.Slug + `"`
			if !strings.Contains(page, href) {
				t.Fatalf("missing %s\n%s", item.Slug, page)
			}
		}
		if !strings.Contains(page, ">General</a>") || !strings.Contains(page, "Syslog &amp; traps") {
			t.Fatalf("menu titles\n%s", page)
		}
		if !strings.Contains(page, "Save general") || strings.Contains(page, "Save target") {
			t.Fatalf("default section\n%s", page)
		}
	})

	t.Run("editor: ?section= renders only that section and an unknown section falls back", func(t *testing.T) {
		targets := string(readBody(t, editorGet(t, h, "/config?section=targets")))
		if !strings.Contains(targets, "Save target") || strings.Contains(targets, "Save general") {
			t.Fatalf("targets\n%s", targets)
		}
		if !strings.Contains(targets, `aria-current="page"`) || !strings.Contains(targets, ">Targets</a>") {
			t.Fatalf("targets menu\n%s", targets)
		}
		graphs := string(readBody(t, editorGet(t, h, "/config?section=homegraphs")))
		if !strings.Contains(graphs, "Homepage graphs") || strings.Contains(graphs, "Save target") {
			t.Fatalf("homegraphs\n%s", graphs)
		}
		unknown := string(readBody(t, editorGet(t, h, "/config?section=missing")))
		if !strings.Contains(unknown, "Save general") || strings.Contains(unknown, "Save target") {
			t.Fatalf("unknown\n%s", unknown)
		}
		edit := string(readBody(t, editorGet(t, h, "/config?edit=gateway")))
		if !strings.Contains(edit, "Replacing gateway.") || strings.Contains(edit, "Save general") {
			t.Fatalf("edit inference\n%s", edit)
		}
	})

	t.Run("editor: saving a section keeps the other sections and returns there", func(t *testing.T) {
		token := csrfOf(t, editorGet(t, h, "/config"))
		res := postFormCookie(t, h, "/config/general", token, url.Values{
			"csrf": {token}, "section": {configSectionGeneral},
			"timezone": {"UTC"}, "clock": {"24"}, "listen": {":8080"},
			"interval": {"45s"}, "notifier": {"null"}, "graphRenderer": {"native"},
			"retentionMetrics": {"90d"}, "retentionEvents": {"90d"},
			"pingCount": {"3"}, "pingPeriod": {"1s"}, "pingTimeout": {"1s"},
		})
		if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/config?section=general" {
			t.Fatalf("save general %d %s", res.StatusCode, res.Header.Get("Location"))
		}
		body := followConfig(t, h, token, res)
		if !strings.Contains(body, "Saved.") || !strings.Contains(body, "Save general") {
			t.Fatalf("save general page\n%s", body)
		}
		if strings.Contains(body, "Save target") {
			t.Fatalf("save left general\n%s", body)
		}
		saved := mustConfig(t, readFile(t, path))
		if saved.Interval != "45s" {
			t.Fatalf("interval %s", saved.Interval)
		}
		if len(saved.Targets) != 1 || saved.Targets[0].Name != "gateway" || saved.Targets[0].SNMP == nil {
			t.Fatalf("targets %+v", saved.Targets)
		}
		if len(saved.Targets[0].Checks) != 1 || saved.Targets[0].Checks[0].Name != "admin" {
			t.Fatalf("checks %+v", saved.Targets[0].Checks)
		}
		raw := readFile(t, path)
		again, err := config.Marshal(saved)
		if err != nil {
			t.Fatal(err)
		}
		if string(raw) != string(again) {
			t.Fatal("saved config is not pretty JSON")
		}
	})

	t.Run("editor: csrf and validation still hold on a section save", func(t *testing.T) {
		denied := postFormCookie(t, h, "/config/general", "bad", url.Values{
			"csrf": {"bad"}, "interval": {"45s"}, "notifier": {"null"},
		})
		if denied.StatusCode != http.StatusForbidden {
			t.Fatalf("csrf %d", denied.StatusCode)
		}
		token := csrfOf(t, editorGet(t, h, "/config"))
		before := readFile(t, path)
		bad := postFormCookie(t, h, "/config/general", token, url.Values{
			"csrf": {token}, "section": {configSectionGeneral},
			"interval": {"45s"}, "notifier": {"email"},
		})
		body := string(readBody(t, bad))
		if bad.StatusCode != http.StatusBadRequest || !strings.Contains(body, "Save general") {
			t.Fatalf("validation %d %s", bad.StatusCode, body)
		}
		if string(before) != string(readFile(t, path)) {
			t.Fatal("invalid save wrote the file")
		}
	})
}

func followConfig(t *testing.T, h http.Handler, token string, res *http.Response) string {
	t.Helper()
	loc := res.Header.Get("Location")
	if loc == "" {
		t.Fatal("missing redirect")
	}
	req := httptest.NewRequest(http.MethodGet, loc, nil)
	req.AddCookie(&http.Cookie{Name: csrfCookie, Value: token})
	for _, cookie := range res.Cookies() {
		req.AddCookie(cookie)
	}
	return string(readBody(t, do(t, h, req)))
}

func TestConfigHomeGraphPick(t *testing.T) {
	cfg := config.Default()
	cfg.Timezone = "UTC"
	cfg.Targets = []config.Target{
		{
			Name: "gateway", Address: "192.0.2.1", Display: config.DisplayStatus,
			SNMP: &config.SNMP{
				Version: config.SNMPV2c, Community: "public",
				Interfaces: []config.Interface{{Name: "eth0"}},
			},
			Checks: []config.Check{{Name: "admin", Kind: config.KindHTTP, URL: "https://192.0.2.1/admin"}},
		},
		{Name: "pi", Address: "192.0.2.2"},
	}
	h, path := editorHandler(t, cfg)

	t.Run("editor: homepage graphs lists configured targets in a dropdown", func(t *testing.T) {
		page := string(readBody(t, editorGet(t, h, "/config?section=homegraphs")))
		if !strings.Contains(page, `name="target"`) || !strings.Contains(page, "gateway (192.0.2.1)") || !strings.Contains(page, "pi (192.0.2.2)") {
			t.Fatalf("dropdown\n%s", page)
		}
		if !strings.Contains(page, "Latency avg") || !strings.Contains(page, "eth0 bandwidth in") || !strings.Contains(page, "admin HTTP time") {
			t.Fatalf("gateway graphs\n%s", page)
		}
		pi := string(readBody(t, editorGet(t, h, "/config?section=homegraphs&target=pi")))
		if !strings.Contains(pi, `value="pi" selected`) || strings.Contains(pi, "eth0 bandwidth in") {
			t.Fatalf("pi graphs\n%s", pi)
		}
	})

	t.Run("editor: toggling homepage graphs saves pretty JSON and updates the home page", func(t *testing.T) {
		token := csrfOf(t, editorGet(t, h, "/config?section=homegraphs"))
		res := postFormCookie(t, h, "/config/homegraphs/target", token, url.Values{
			"csrf": {token}, "section": {configSectionHomeGraphs}, "target": {"gateway"},
			"graph": {
				homeGraphChoiceID(homeGraphChoice{Metric: model.MetricPingRTTAvg}),
				homeGraphChoiceID(homeGraphChoice{Metric: model.MetricIfInOctets, Interface: "eth0"}),
			},
		})
		if res.StatusCode != http.StatusSeeOther || !strings.Contains(res.Header.Get("Location"), "section=homegraphs") || !strings.Contains(res.Header.Get("Location"), "target=gateway") {
			t.Fatalf("save %d %s", res.StatusCode, res.Header.Get("Location"))
		}
		body := followConfig(t, h, token, res)
		if !strings.Contains(body, "Saved.") || !strings.Contains(body, "Homepage graphs") {
			t.Fatalf("save page\n%s", body)
		}
		if strings.Contains(body, "Save general") {
			t.Fatalf("left homepage graphs\n%s", body)
		}
		saved := mustConfig(t, readFile(t, path))
		if saved.HomeGraphs == nil || len(saved.HomeGraphs.Groups) == 0 {
			t.Fatalf("homeGraphs %+v", saved.HomeGraphs)
		}
		if saved.Interval != cfg.Interval || len(saved.Targets) != 2 || saved.Targets[0].SNMP == nil {
			t.Fatalf("other sections changed %+v", saved)
		}
		if !homeGraphChoiceOn(saved, saved.Targets[0], homeGraphChoice{Metric: model.MetricPingRTTAvg}) {
			t.Fatalf("avg missing %+v", saved.HomeGraphs)
		}
		if !homeGraphChoiceOn(saved, saved.Targets[0], homeGraphChoice{Metric: model.MetricIfInOctets, Interface: "eth0"}) {
			t.Fatalf("iface missing %+v", saved.HomeGraphs)
		}
		raw := readFile(t, path)
		again, err := config.Marshal(saved)
		if err != nil {
			t.Fatal(err)
		}
		if string(raw) != string(again) || !strings.Contains(string(raw), `"metric": "ping_rtt_avg_ms"`) {
			t.Fatalf("pretty json\n%s", raw)
		}
		home := string(readBody(t, editorGet(t, h, "/")))
		if !strings.Contains(home, `id="home-graphs"`) || !strings.Contains(home, "Latency avg") || !strings.Contains(home, "eth0 bandwidth in") {
			t.Fatalf("home missing graphs\n%s", home)
		}
		if strings.Contains(home, `id="uplink-`) || strings.Contains(home, `id="uplink"`) {
			t.Fatalf("legacy graphs stayed\n%s", home)
		}

		off := postFormCookie(t, h, "/config/homegraphs/target", token, url.Values{
			"csrf": {token}, "section": {configSectionHomeGraphs}, "target": {"gateway"},
			"graph": {homeGraphChoiceID(homeGraphChoice{Metric: model.MetricPingRTTAvg})},
		})
		if off.StatusCode != http.StatusSeeOther {
			t.Fatalf("toggle off %d %s", off.StatusCode, readBody(t, off))
		}
		saved = mustConfig(t, readFile(t, path))
		if homeGraphChoiceOn(saved, saved.Targets[0], homeGraphChoice{Metric: model.MetricIfInOctets, Interface: "eth0"}) {
			t.Fatalf("iface still on %+v", saved.HomeGraphs)
		}
		if !homeGraphChoiceOn(saved, saved.Targets[0], homeGraphChoice{Metric: model.MetricPingRTTAvg}) {
			t.Fatalf("avg removed %+v", saved.HomeGraphs)
		}

		clear := postFormCookie(t, h, "/config/homegraphs/target", token, url.Values{
			"csrf": {token}, "section": {configSectionHomeGraphs}, "target": {"gateway"},
		})
		if clear.StatusCode != http.StatusSeeOther {
			t.Fatalf("clear %d %s", clear.StatusCode, readBody(t, clear))
		}
		saved = mustConfig(t, readFile(t, path))
		if saved.HomeGraphs != nil {
			t.Fatalf("cleared homeGraphs %+v", saved.HomeGraphs)
		}
		home = string(readBody(t, editorGet(t, h, "/")))
		if strings.Contains(home, `id="home-graphs"`) {
			t.Fatalf("group graphs stayed after clear\n%s", home)
		}

		on := postFormCookie(t, h, "/config/homegraphs/target", token, url.Values{
			"csrf": {token}, "section": {configSectionHomeGraphs}, "target": {"pi"},
			"graph": {homeGraphChoiceID(homeGraphChoice{Metric: model.MetricPingLoss})},
		})
		if on.StatusCode != http.StatusSeeOther {
			t.Fatalf("re-enable %d %s", on.StatusCode, readBody(t, on))
		}
		saved = mustConfig(t, readFile(t, path))
		if !homeGraphChoiceOn(saved, saved.Targets[1], homeGraphChoice{Metric: model.MetricPingLoss}) {
			t.Fatalf("pi loss %+v", saved.HomeGraphs)
		}
		home = string(readBody(t, editorGet(t, h, "/")))
		if !strings.Contains(home, `id="home-graphs"`) || !strings.Contains(home, "Ping loss") {
			t.Fatalf("home missing loss\n%s", home)
		}
	})

	t.Run("editor: homepage graph pick still requires csrf and a known target", func(t *testing.T) {
		denied := postFormCookie(t, h, "/config/homegraphs/target", "bad", url.Values{
			"csrf": {"bad"}, "target": {"gateway"},
		})
		if denied.StatusCode != http.StatusForbidden {
			t.Fatalf("csrf %d", denied.StatusCode)
		}
		token := csrfOf(t, editorGet(t, h, "/config?section=homegraphs"))
		before := readFile(t, path)
		bad := postFormCookie(t, h, "/config/homegraphs/target", token, url.Values{
			"csrf": {token}, "section": {configSectionHomeGraphs}, "target": {"missing"},
			"graph": {homeGraphChoiceID(homeGraphChoice{Metric: model.MetricPingRTTAvg})},
		})
		body := string(readBody(t, bad))
		if bad.StatusCode != http.StatusBadRequest || !strings.Contains(body, "Homepage graphs") {
			t.Fatalf("unknown target %d %s", bad.StatusCode, body)
		}
		if string(before) != string(readFile(t, path)) {
			t.Fatal("invalid pick wrote the file")
		}
	})
}
