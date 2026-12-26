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
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/seanmcadam/barnacle/internal/config"
)

func TestHomeTargetGraphs(t *testing.T) {
	now := wireNow()

	t.Run("home: each target gets its own uplink and bandwidth graphs", func(t *testing.T) {
		f := newFixture(t, now)
		f.target("gw", "192.0.2.1")
		f.cfg.Targets[0].Display = config.DisplayGraph
		f.cfg.Targets[0].UplinkMetrics = []string{config.UplinkAvg, config.UplinkLoss}
		f.cfg.Targets[0].SNMP = &config.SNMP{
			Port: 161, Version: "2c", Community: "public", Timeout: "2s", Retries: 1,
			Interfaces: []config.Interface{{Name: "eth0", Metrics: []string{"in", "out"}}},
		}
		f.target("pi", "192.0.2.2")
		f.cfg.Targets[1].Display = config.DisplayGraph
		f.cfg.Targets[1].UplinkMetrics = []string{config.UplinkAvg}
		body := mustOK(t, f.handler(t), "/")
		if strings.Contains(body, `id="uplink"`) || strings.Contains(body, `id="bandwidth"`) {
			t.Fatalf("combined graphs stayed\n%s", body)
		}
		gwUp := between(body, `id="uplink-gw"`, `</section>`)
		gwBw := between(body, `id="bandwidth-gw"`, `</section>`)
		piUp := between(body, `id="uplink-pi"`, `</section>`)
		if !strings.Contains(gwUp, "gw avg") || strings.Contains(gwUp, "pi avg") {
			t.Fatalf("gw uplink\n%s", gwUp)
		}
		if !strings.Contains(gwBw, "gw eth0 in") || strings.Contains(gwBw, "pi ") {
			t.Fatalf("gw bandwidth\n%s", gwBw)
		}
		if !strings.Contains(piUp, "pi avg") || strings.Contains(piUp, "gw avg") {
			t.Fatalf("pi uplink\n%s", piUp)
		}
		if strings.Contains(body, `id="bandwidth-pi"`) {
			t.Fatalf("pi has no interfaces but drew bandwidth\n%s", body)
		}
		if strings.Index(body, `id="uplink-gw"`) > strings.Index(body, `id="bandwidth-gw"`) || strings.Index(body, `id="bandwidth-gw"`) > strings.Index(body, `id="uplink-pi"`) {
			t.Fatalf("graph order\n%s", body)
		}
		assertGraphAddrBelowTitle(t, gwUp, "gw uplink latency", "192.0.2.1")
		assertGraphAddrBelowTitle(t, gwBw, "gw interface bandwidth", "192.0.2.1")
		assertGraphAddrBelowTitle(t, piUp, "pi uplink latency", "192.0.2.2")
	})

	t.Run("home: each per-target graph shows the target IP below the title", func(t *testing.T) {
		f := newFixture(t, now)
		f.target("gateway", "::ffff:192.0.2.1")
		f.cfg.Targets[0].Display = config.DisplayGraph
		f.cfg.Targets[0].UplinkMetrics = []string{config.UplinkAvg}
		f.cfg.Targets[0].SNMP = &config.SNMP{
			Port: 161, Version: "2c", Community: "public", Timeout: "2s", Retries: 1,
			Interfaces: []config.Interface{{Name: "eth0", Metrics: []string{"in"}}},
		}
		body := mustOK(t, f.handler(t), "/")
		uplink := between(body, `id="uplink-gateway"`, `</section>`)
		bandwidth := between(body, `id="bandwidth-gateway"`, `</section>`)
		assertGraphAddrBelowTitle(t, uplink, "gateway uplink latency", "192.0.2.1")
		assertGraphAddrBelowTitle(t, bandwidth, "gateway interface bandwidth", "192.0.2.1")
		if strings.Contains(uplink, "::ffff:192.0.2.1") || strings.Contains(bandwidth, "::ffff:192.0.2.1") {
			t.Fatalf("graph kept a non-canonical address\n%s\n%s", uplink, bandwidth)
		}
		detail := mustOK(t, f.handler(t), "/graph/uplink")
		if strings.Contains(detail, `<p class="addr">`) {
			t.Fatalf("combined graph page showed a target address\n%s", detail)
		}

		host := newFixture(t, now)
		host.resolve = func(context.Context, string) (string, error) {
			return "198.51.100.8", nil
		}
		host.target("gw", "gateway.example")
		host.cfg.Targets[0].Display = config.DisplayGraph
		host.cfg.Targets[0].UplinkMetrics = []string{config.UplinkAvg}
		resolved := mustOK(t, host.handler(t), "/")
		assertGraphAddrBelowTitle(t, between(resolved, `id="uplink-gw"`, `</section>`), "gw uplink latency", "198.51.100.8")
		if strings.Contains(between(resolved, `id="uplink-gw"`, `</section>`), "gateway.example") {
			t.Fatalf("resolved hostname stayed on the graph\n%s", resolved)
		}
	})

	t.Run("home: a disabled per-target graph is omitted", func(t *testing.T) {
		f := newFixture(t, now)
		f.target("gw", "192.0.2.1")
		f.cfg.Targets[0].Display = config.DisplayGraph
		f.cfg.Targets[0].UplinkMetrics = []string{config.UplinkAvg}
		f.cfg.Targets[0].SNMP = &config.SNMP{
			Port: 161, Version: "2c", Community: "public", Timeout: "2s", Retries: 1,
			Interfaces: []config.Interface{{Name: "eth0", Metrics: []string{"in"}}},
		}
		off := false
		f.cfg.Targets[0].HomeUplink = &off
		body := mustOK(t, f.handler(t), "/")
		if strings.Contains(body, `id="uplink-gw"`) {
			t.Fatalf("disabled uplink stayed\n%s", body)
		}
		if !strings.Contains(body, `id="bandwidth-gw"`) {
			t.Fatalf("bandwidth missing\n%s", body)
		}
		f.cfg.Targets[0].HomeUplink = nil
		f.cfg.Targets[0].HomeBandwidth = &off
		body = mustOK(t, f.handler(t), "/")
		if !strings.Contains(body, `id="uplink-gw"`) || strings.Contains(body, `id="bandwidth-gw"`) {
			t.Fatalf("disabled bandwidth\n%s", body)
		}
	})

	t.Run("toggle: POST without CSRF is refused and a valid token hides the graph in config.json", func(t *testing.T) {
		f := newFixture(t, now)
		f.target("gw", "192.0.2.1")
		f.cfg.Targets[0].Display = config.DisplayGraph
		f.cfg.Targets[0].UplinkMetrics = []string{config.UplinkAvg}
		path := saveConfig(t, f.cfg)
		h := f.handlerAt(t, path, nil)
		token := csrfFromGET(t, h, "/")
		denied := postFormCookie(t, h, "/device/192.0.2.1/home-graph", token, url.Values{
			"csrf": {"ffffffffffffffffffffffffffffffff"}, "kind": {"uplink"}, "disabled": {"1"}, "next": {"/"},
		})
		if denied.StatusCode != http.StatusForbidden {
			t.Fatalf("csrf %d %s", denied.StatusCode, readBody(t, denied))
		}
		missing := postFormCookie(t, h, "/device/192.0.2.1/home-graph", token, url.Values{
			"kind": {"uplink"}, "disabled": {"1"}, "next": {"/"},
		})
		if missing.StatusCode != http.StatusForbidden {
			t.Fatalf("missing csrf %d %s", missing.StatusCode, readBody(t, missing))
		}
		off := postFormCookie(t, h, "/device/192.0.2.1/home-graph", token, url.Values{
			"csrf": {token}, "kind": {"uplink"}, "disabled": {"0", "1"}, "next": {"/"},
		})
		if off.StatusCode != http.StatusSeeOther || off.Header.Get("Location") != "/" {
			t.Fatalf("disable %d %s", off.StatusCode, off.Header.Get("Location"))
		}
		saved, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(saved), `"homeUplink": false`) {
			t.Fatalf("config\n%s", saved)
		}
		if strings.Contains(string(saved), "\t") {
			t.Fatalf("config is not pretty JSON\n%s", saved)
		}
		home := mustOK(t, h, "/")
		if strings.Contains(home, `id="uplink-gw"`) {
			t.Fatalf("home after disable\n%s", home)
		}
		loaded, err := config.Unmarshal(saved)
		if err != nil {
			t.Fatal(err)
		}
		again, err := config.Marshal(loaded)
		if err != nil {
			t.Fatal(err)
		}
		if string(saved) != string(again) {
			t.Fatalf("saved file is not stable pretty JSON\n%s\n%s", saved, again)
		}
	})

	t.Run("editor: /config renders and saves the per-target home graph controls", func(t *testing.T) {
		cfg := config.Default()
		off := false
		cfg.Targets = []config.Target{{
			Name: "gw", Address: "192.0.2.1", Display: config.DisplayGraph,
			DownAfter: 3, UpAfter: 2, UplinkMetrics: []string{config.UplinkAvg},
			HomeUplink: &off,
		}}
		h, path := editorHandler(t, cfg)
		page := string(readBody(t, editorGet(t, h, "/config?section=targets&edit=gw")))
		if !strings.Contains(page, `name="homeUplink"`) || !strings.Contains(page, `name="homeBandwidth"`) {
			t.Fatalf("controls missing\n%s", page)
		}
		if strings.Contains(page, `name="homeUplink" value="1" checked`) {
			t.Fatalf("disabled uplink still checked\n%s", page)
		}
		if !strings.Contains(page, `name="homeBandwidth" value="1" checked`) {
			t.Fatalf("default bandwidth unchecked\n%s", page)
		}
		token := csrfOf(t, editorGet(t, h, "/config?section=targets&edit=gw"))
		save := postFormCookie(t, h, "/config/target", token, url.Values{
			"csrf": {token}, "section": {"targets"}, "orig_name": {"gw"}, "name": {"gw"}, "address": {"192.0.2.1"},
			"display": {"graph"}, "uplink": {"avg"}, "homeGraphsSet": {"1"}, "homeBandwidth": {"1"},
			"pingSet": {"1"}, "ping": {"1"},
		})
		if save.StatusCode != http.StatusSeeOther {
			t.Fatalf("save %d %s", save.StatusCode, readBody(t, save))
		}
		saved, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(saved), `"homeUplink": false`) {
			t.Fatalf("uplink flag\n%s", saved)
		}
		if strings.Contains(string(saved), `"homeBandwidth"`) {
			t.Fatalf("enabled bandwidth was written\n%s", saved)
		}
		home := string(readBody(t, editorGet(t, h, "/")))
		if strings.Contains(home, `id="uplink-gw"`) {
			t.Fatalf("disabled uplink drawn\n%s", home)
		}

		token = csrfOf(t, editorGet(t, h, "/config?section=targets&edit=gw"))
		enable := postFormCookie(t, h, "/config/target", token, url.Values{
			"csrf": {token}, "section": {"targets"}, "orig_name": {"gw"}, "name": {"gw"}, "address": {"192.0.2.1"},
			"display": {"graph"}, "uplink": {"avg"}, "homeGraphsSet": {"1"}, "homeUplink": {"1"}, "homeBandwidth": {"1"},
			"pingSet": {"1"}, "ping": {"1"},
		})
		if enable.StatusCode != http.StatusSeeOther {
			t.Fatalf("enable %d %s", enable.StatusCode, readBody(t, enable))
		}
		saved, err = os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(saved), `"homeUplink"`) {
			t.Fatalf("enabled uplink stayed in the file\n%s", saved)
		}
		home = string(readBody(t, editorGet(t, h, "/")))
		if !strings.Contains(home, `id="uplink-gw"`) {
			t.Fatalf("enabled uplink missing\n%s", home)
		}
	})
}

func assertGraphAddrBelowTitle(t *testing.T, section, title, addr string) {
	t.Helper()
	heading := "<h2>" + title + "</h2>"
	line := `<p class="addr">` + addr + `</p>`
	titleAt := strings.Index(section, heading)
	addrAt := strings.Index(section, line)
	rangeAt := strings.Index(section, `class="ranges"`)
	if titleAt < 0 || addrAt < 0 || rangeAt < 0 || titleAt > addrAt || addrAt > rangeAt {
		t.Fatalf("address %q is not below title %q\n%s", addr, title, section)
	}
}
