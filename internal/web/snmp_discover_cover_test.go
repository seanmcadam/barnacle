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
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/seanmcadam/barnacle/internal/collect/snmp"
	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/probe"
	"github.com/seanmcadam/barnacle/internal/timefmt"
)

func TestSNMPDiscoverPlanAndFinish(t *testing.T) {
	cfg := discoverTargetConfig()

	t.Run("plan: an unknown orig_name is rejected", func(t *testing.T) {
		_, err := snmpDiscoverPlan(cfg, url.Values{"orig_name": {"missing"}, "address": {"192.0.2.250"}})
		if err == nil || !strings.Contains(err.Error(), `no target named "missing"`) {
			t.Fatalf("unknown orig %v", err)
		}
	})

	t.Run("plan: a missing address is rejected", func(t *testing.T) {
		_, err := snmpDiscoverPlan(config.Default(), url.Values{"name": {"fresh"}})
		if err == nil || !strings.Contains(err.Error(), "missing address") {
			t.Fatalf("missing address %v", err)
		}
	})

	t.Run("plan: a blank address uses the saved target address", func(t *testing.T) {
		plan, err := snmpDiscoverPlan(cfg, url.Values{
			"orig_name": {"switch250"}, "snmpVersion": {"2c"},
		})
		if err != nil {
			t.Fatal(err)
		}
		if plan.address != "192.0.2.250" || plan.prev == nil {
			t.Fatalf("plan %+v", plan)
		}
	})

	t.Run("plan: a posted name finds the saved target", func(t *testing.T) {
		plan, err := snmpDiscoverPlan(cfg, url.Values{
			"name": {"switch250"}, "address": {"192.0.2.250"}, "snmpVersion": {"2c"},
		})
		if err != nil {
			t.Fatal(err)
		}
		if plan.prev == nil || plan.prev.ScheduleName() != "switch250" {
			t.Fatalf("by name %+v", plan)
		}
	})

	t.Run("plan: a posted address finds the saved target", func(t *testing.T) {
		plan, err := snmpDiscoverPlan(cfg, url.Values{
			"address": {"192.0.2.250"}, "snmpVersion": {"2c"},
		})
		if err != nil {
			t.Fatal(err)
		}
		if plan.prev == nil || plan.prev.Address != "192.0.2.250" {
			t.Fatalf("by address %+v", plan)
		}
	})

	t.Run("plan: a new name builds a target from the form", func(t *testing.T) {
		plan, err := snmpDiscoverPlan(cfg, url.Values{
			"name": {"edge"}, "address": {"192.0.2.251"}, "snmpVersion": {"2c"}, "community": {"lab"},
		})
		if err != nil {
			t.Fatal(err)
		}
		if plan.prev != nil || plan.target.ScheduleName() != "edge" || plan.snmp.Community != "lab" {
			t.Fatalf("new %+v", plan)
		}
	})

	t.Run("plan: an invalid SNMP port is rejected", func(t *testing.T) {
		_, err := snmpDiscoverPlan(cfg, url.Values{
			"orig_name": {"switch250"}, "address": {"192.0.2.250"}, "snmpPort": {"nope"},
		})
		if err == nil {
			t.Fatal("bad port accepted")
		}
	})

	t.Run("finish: empty v2c fields get version, port, and public community", func(t *testing.T) {
		snmpCfg := &config.SNMP{}
		if err := finishDiscoverSNMP(snmpCfg); err != nil {
			t.Fatal(err)
		}
		if snmpCfg.Version != config.SNMPV2c || snmpCfg.Port != config.DefaultSNMPPort || snmpCfg.Community != "public" {
			t.Fatalf("defaults %+v", snmpCfg)
		}
	})

	t.Run("finish: SNMPv3 requires a user", func(t *testing.T) {
		err := finishDiscoverSNMP(&config.SNMP{Version: config.SNMPV3})
		if err == nil || !strings.Contains(err.Error(), "SNMPv3 user is required") {
			t.Fatalf("v3 user %v", err)
		}
		if err := finishDiscoverSNMP(&config.SNMP{Version: config.SNMPV3, User: "monitor"}); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("finish: an unknown version is rejected", func(t *testing.T) {
		err := finishDiscoverSNMP(&config.SNMP{Version: "1"})
		if err == nil || !strings.Contains(err.Error(), `version "1"`) {
			t.Fatalf("bad version %v", err)
		}
	})

	t.Run("finish: missing SNMP settings are rejected", func(t *testing.T) {
		if err := finishDiscoverSNMP(nil); err == nil || !strings.Contains(err.Error(), "missing SNMP settings") {
			t.Fatalf("nil snmp %v", err)
		}
	})
}

func TestSNMPDiscoverHTTPCorners(t *testing.T) {
	t.Run("editor: SNMP Discover fills v2c defaults and holds the scan for the edit screen", func(t *testing.T) {
		cfg := config.Default()
		cfg.Timezone = "UTC"
		cfg.Targets = []config.Target{{
			Name: "switch250", Address: "192.0.2.250", DownAfter: 1, UpAfter: 1,
		}}
		h, path := editorHandlerOpt(t, cfg, nil, discoverSwitchTransport())
		token := csrfOf(t, editorGet(t, h, "/config?section=targets&edit=switch250"))
		res := postFormCookie(t, h, "/config/target/snmp-discover", token, url.Values{
			"csrf": {token}, "section": {configSectionTargets},
			"orig_name": {"switch250"}, "name": {"switch250"}, "address": {"192.0.2.250"},
			"snmpSet": {"1"}, "snmp": {"1"},
		})
		if res.StatusCode != http.StatusSeeOther {
			t.Fatalf("discover %d %s", res.StatusCode, readBody(t, res))
		}
		saved := mustConfig(t, readFile(t, path))
		got := saved.Targets[0].SNMP
		if got == nil || got.Version != config.SNMPV2c || got.Community != "public" || got.Port != config.DefaultSNMPPort {
			t.Fatalf("defaults %+v", got)
		}
		if len(got.Interfaces) != 3 {
			t.Fatalf("interfaces %+v", got.Interfaces)
		}
		page := followConfig(t, h, token, res)
		if !strings.Contains(page, `id="scan-ifaces"`) || !strings.Contains(page, "GigabitEthernet1") {
			t.Fatalf("held scan missing\n%s", page)
		}
		if !strings.Contains(page, "Discovered 3 SNMP interfaces.") {
			t.Fatalf("notice\n%s", page)
		}
	})

	t.Run("editor: SNMP Discover on a hostname uses the resolver", func(t *testing.T) {
		cfg := discoverTargetConfig()
		cfg.Targets[0].Address = "switch.example"
		resolve := func(_ context.Context, host string) (string, error) {
			if host == "switch.example" {
				return "192.0.2.250", nil
			}
			return "", errors.New("unexpected host " + host)
		}
		h, path := editorHandlerDiscover(t, cfg, discoverSwitchTransport(), resolve)
		token := csrfOf(t, editorGet(t, h, "/config?section=targets&edit=switch250"))
		res := postFormCookie(t, h, "/config/target/snmp-discover", token, url.Values{
			"csrf": {token}, "section": {configSectionTargets},
			"orig_name": {"switch250"}, "name": {"switch250"}, "address": {"switch.example"},
			"snmpSet": {"1"}, "snmp": {"1"}, "snmpVersion": {"2c"},
		})
		if res.StatusCode != http.StatusSeeOther {
			t.Fatalf("hostname discover %d %s", res.StatusCode, readBody(t, res))
		}
		saved := mustConfig(t, readFile(t, path))
		if saved.Targets[0].Address != "switch.example" || saved.Targets[0].SNMP == nil || len(saved.Targets[0].SNMP.Interfaces) != 3 {
			t.Fatalf("saved %+v", saved.Targets[0])
		}
	})

	t.Run("editor: SNMP Discover can add a new target from the form", func(t *testing.T) {
		cfg := config.Default()
		cfg.Timezone = "UTC"
		h, path := editorHandlerOpt(t, cfg, nil, discoverSwitchTransport())
		token := csrfOf(t, editorGet(t, h, "/config?section=targets"))
		res := postFormCookie(t, h, "/config/target/snmp-discover", token, url.Values{
			"csrf": {token}, "section": {configSectionTargets},
			"name": {"edge"}, "address": {"192.0.2.251"},
			"snmpSet": {"1"}, "snmp": {"1"}, "snmpVersion": {"2c"}, "community": {"lab-comm"},
		})
		if res.StatusCode != http.StatusSeeOther {
			t.Fatalf("new target %d %s", res.StatusCode, readBody(t, res))
		}
		if res.Header.Get("Location") != "/config?section=targets&edit=edge" {
			t.Fatalf("redirect %q", res.Header.Get("Location"))
		}
		saved := mustConfig(t, readFile(t, path))
		if len(saved.Targets) != 1 || saved.Targets[0].Name != "edge" || saved.Targets[0].SNMP == nil || len(saved.Targets[0].SNMP.Interfaces) != 3 {
			t.Fatalf("saved %+v", saved.Targets)
		}
	})

	t.Run("editor: SNMP Discover with SNMPv3 saves the user and interfaces", func(t *testing.T) {
		cfg := config.Default()
		cfg.Timezone = "UTC"
		cfg.Targets = []config.Target{{
			Name: "switch250", Address: "192.0.2.250", DownAfter: 1, UpAfter: 1,
		}}
		tr := discoverSwitchTransport()
		tr.Agent.Version = config.SNMPV3
		tr.Agent.User = "monitor"
		tr.Agent.Community = ""
		h, path := editorHandlerOpt(t, cfg, nil, tr)
		token := csrfOf(t, editorGet(t, h, "/config?section=targets&edit=switch250"))
		res := postFormCookie(t, h, "/config/target/snmp-discover", token, url.Values{
			"csrf": {token}, "section": {configSectionTargets},
			"orig_name": {"switch250"}, "name": {"switch250"}, "address": {"192.0.2.250"},
			"snmpSet": {"1"}, "snmp": {"1"}, "snmpVersion": {"3"}, "snmpUser": {"monitor"},
		})
		if res.StatusCode != http.StatusSeeOther {
			t.Fatalf("v3 discover %d %s", res.StatusCode, readBody(t, res))
		}
		saved := mustConfig(t, readFile(t, path))
		got := saved.Targets[0].SNMP
		if got == nil || got.Version != config.SNMPV3 || got.User != "monitor" || len(got.Interfaces) != 3 {
			t.Fatalf("v3 saved %+v", got)
		}
	})

	t.Run("editor: SNMP Discover rejects a missing SNMPv3 user and a bad version", func(t *testing.T) {
		h, path := editorHandlerOpt(t, discoverTargetConfig(), nil, discoverSwitchTransport())
		token := csrfOf(t, editorGet(t, h, "/config?section=targets&edit=switch250"))
		before := readFile(t, path)

		missing := postFormCookie(t, h, "/config/target/snmp-discover", token, url.Values{
			"csrf": {token}, "orig_name": {"switch250"}, "address": {"192.0.2.250"},
			"snmp": {"1"}, "snmpVersion": {"3"},
		})
		missingBody := string(readBody(t, missing))
		if missing.StatusCode != http.StatusBadRequest || !strings.Contains(missingBody, "SNMPv3 user is required") {
			t.Fatalf("v3 user %d %s", missing.StatusCode, missingBody)
		}

		bad := postFormCookie(t, h, "/config/target/snmp-discover", token, url.Values{
			"csrf": {token}, "orig_name": {"switch250"}, "address": {"192.0.2.250"},
			"snmp": {"1"}, "snmpVersion": {"1"}, "community": {"s3cret-scan"},
		})
		badBody := html.UnescapeString(string(readBody(t, bad)))
		if bad.StatusCode != http.StatusBadRequest || !strings.Contains(badBody, `version "1"`) {
			t.Fatalf("bad version %d %s", bad.StatusCode, badBody)
		}
		if !bytes.Equal(before, readFile(t, path)) {
			t.Fatal("rejected discover wrote the file")
		}
	})

	t.Run("editor: SNMP Discover reports no interfaces and keeps the saved file", func(t *testing.T) {
		tr := discoverSwitchTransport()
		tr.Agent.Interfaces = nil
		tr.Agent.Indexes = nil
		h, path := editorHandlerOpt(t, discoverTargetConfig(), nil, tr)
		before := readFile(t, path)
		token := csrfOf(t, editorGet(t, h, "/config?section=targets&edit=switch250"))
		res := postFormCookie(t, h, "/config/target/snmp-discover", token, url.Values{
			"csrf": {token}, "orig_name": {"switch250"}, "name": {"switch250"}, "address": {"192.0.2.250"},
			"snmp": {"1"}, "snmpVersion": {"2c"},
		})
		body := string(readBody(t, res))
		if res.StatusCode != http.StatusBadRequest || !strings.Contains(body, "no interfaces found") {
			t.Fatalf("empty walk %d %s", res.StatusCode, body)
		}
		if !strings.Contains(body, "Replacing switch250.") {
			t.Fatalf("error left the edit screen\n%s", body)
		}
		if !bytes.Equal(before, readFile(t, path)) {
			t.Fatal("empty discover wrote the file")
		}
	})

	t.Run("editor: a second SNMP Discover inside the rate window is refused", func(t *testing.T) {
		h, path := editorHandlerOpt(t, discoverTargetConfig(), nil, discoverSwitchTransport())
		token := csrfOf(t, editorGet(t, h, "/config?section=targets&edit=switch250"))
		first := postFormCookie(t, h, "/config/target/snmp-discover", token, url.Values{
			"csrf": {token}, "orig_name": {"switch250"}, "name": {"switch250"}, "address": {"192.0.2.250"},
			"snmp": {"1"}, "snmpVersion": {"2c"},
		})
		if first.StatusCode != http.StatusSeeOther {
			t.Fatalf("first %d %s", first.StatusCode, readBody(t, first))
		}
		before := readFile(t, path)
		second := postFormCookie(t, h, "/config/target/snmp-discover", token, url.Values{
			"csrf": {token}, "orig_name": {"switch250"}, "name": {"switch250"}, "address": {"192.0.2.250"},
			"snmp": {"1"}, "snmpVersion": {"2c"},
		})
		body := string(readBody(t, second))
		if second.StatusCode != http.StatusTooManyRequests {
			t.Fatalf("limited %d %s", second.StatusCode, body)
		}
		if !bytes.Equal(before, readFile(t, path)) {
			t.Fatal("limited discover wrote the file")
		}
	})

	t.Run("editor: SNMP Discover refuses a metadata address", func(t *testing.T) {
		h, path := editorHandlerOpt(t, discoverTargetConfig(), nil, discoverSwitchTransport())
		before := readFile(t, path)
		token := csrfOf(t, editorGet(t, h, "/config?section=targets&edit=switch250"))
		res := postFormCookie(t, h, "/config/target/snmp-discover", token, url.Values{
			"csrf": {token}, "orig_name": {"switch250"}, "name": {"switch250"}, "address": {"169.254.169.254"},
			"snmp": {"1"}, "snmpVersion": {"2c"},
		})
		body := string(readBody(t, res))
		if res.StatusCode != http.StatusBadRequest || !strings.Contains(body, "outbound host is not allowed") {
			t.Fatalf("metadata %d %s", res.StatusCode, body)
		}
		if !bytes.Equal(before, readFile(t, path)) {
			t.Fatal("denied discover wrote the file")
		}
	})

	t.Run("editor: SNMP Discover JSON errors stay on the API body", func(t *testing.T) {
		h, path := editorHandlerOpt(t, discoverTargetConfig(), nil, discoverSwitchTransport())
		before := readFile(t, path)
		token := csrfOf(t, editorGet(t, h, "/config?section=targets&edit=switch250"))
		res := postDiscoverAPI(t, h, token, url.Values{
			"csrf": {token}, "orig_name": {"switch250"}, "address": {"192.0.2.250"},
			"snmpVersion": {"1"},
		})
		raw := readBody(t, res)
		if res.StatusCode != http.StatusBadRequest {
			t.Fatalf("api %d %s", res.StatusCode, raw)
		}
		var body saveBody
		if err := json.Unmarshal(raw, &body); err != nil {
			t.Fatalf("json %v %s", err, raw)
		}
		if body.OK || !strings.Contains(body.Error, `version "1"`) {
			t.Fatalf("api body %+v", body)
		}
		if !bytes.Equal(before, readFile(t, path)) {
			t.Fatal("api error wrote the file")
		}
	})

	t.Run("editor: SNMP Discover refuses a new target with an invalid field", func(t *testing.T) {
		cfg := config.Default()
		cfg.Timezone = "UTC"
		h, path := editorHandlerOpt(t, cfg, nil, discoverSwitchTransport())
		before := readFile(t, path)
		token := csrfOf(t, editorGet(t, h, "/config?section=targets"))
		res := postFormCookie(t, h, "/config/target/snmp-discover", token, url.Values{
			"csrf": {token}, "name": {"edge"}, "address": {"192.0.2.251"},
			"downAfter": {"nope"}, "snmp": {"1"}, "snmpVersion": {"2c"}, "community": {"lab"},
		})
		body := html.UnescapeString(string(readBody(t, res)))
		if res.StatusCode != http.StatusBadRequest || !strings.Contains(body, "integer") {
			t.Fatalf("bad downAfter %d %s", res.StatusCode, body)
		}
		if !bytes.Equal(before, readFile(t, path)) {
			t.Fatal("invalid new target wrote the file")
		}
	})

	t.Run("editor: SNMP Discover without a config path is refused", func(t *testing.T) {
		f := newFixture(t, time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC))
		f.cfg.Targets = discoverTargetConfig().Targets
		srv, err := New(Options{
			Store: f.store, Config: f.cfg, Clock: f.clk, Location: time.UTC, Auth: f.authn,
			Transport: discoverSwitchTransport(),
		})
		if err != nil {
			t.Fatal(err)
		}
		h := srv.Handler()
		token := csrfOf(t, editorGet(t, h, "/config?section=targets&edit=switch250"))
		res := postFormCookie(t, h, "/config/target/snmp-discover", token, url.Values{
			"csrf": {token}, "orig_name": {"switch250"}, "name": {"switch250"}, "address": {"192.0.2.250"},
			"snmp": {"1"}, "snmpVersion": {"2c"},
		})
		body := html.UnescapeString(string(readBody(t, res)))
		if res.StatusCode != http.StatusBadRequest || !strings.Contains(body, "config") {
			t.Fatalf("no path %d %s", res.StatusCode, body)
		}
	})

	t.Run("editor: SNMP Discover is refused while outbound checks are busy", func(t *testing.T) {
		cfg := discoverTargetConfig()
		dir := t.TempDir()
		path := filepath.Join(dir, "config.json")
		if err := config.Save(path, cfg); err != nil {
			t.Fatal(err)
		}
		loaded, err := config.Unmarshal(readFile(t, path))
		if err != nil {
			t.Fatal(err)
		}
		f := newFixture(t, time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC))
		srv, err := New(Options{
			Store: f.store, Config: loaded, Clock: f.clk, Location: time.UTC, Auth: f.authn,
			ConfigPath: path, Configs: filepath.Join(dir, "configs"), Transport: discoverSwitchTransport(),
		})
		if err != nil {
			t.Fatal(err)
		}
		for i := 0; i < outboundLimit; i++ {
			srv.outbound <- struct{}{}
		}
		h := srv.Handler()
		before := readFile(t, path)
		token := csrfOf(t, editorGet(t, h, "/config?section=targets&edit=switch250"))
		res := postFormCookie(t, h, "/config/target/snmp-discover", token, url.Values{
			"csrf": {token}, "orig_name": {"switch250"}, "name": {"switch250"}, "address": {"192.0.2.250"},
			"snmp": {"1"}, "snmpVersion": {"2c"},
		})
		body := html.UnescapeString(string(readBody(t, res)))
		if res.StatusCode != http.StatusBadRequest || !strings.Contains(body, "too many outbound checks") {
			t.Fatalf("busy %d %s", res.StatusCode, body)
		}
		if !bytes.Equal(before, readFile(t, path)) {
			t.Fatal("busy discover wrote the file")
		}
	})

	t.Run("editor: SNMP Discover without a target name still shows the targets section", func(t *testing.T) {
		h, path := editorHandlerOpt(t, discoverTargetConfig(), nil, discoverSwitchTransport())
		before := readFile(t, path)
		token := csrfOf(t, editorGet(t, h, "/config?section=targets"))
		res := postFormCookie(t, h, "/config/target/snmp-discover", token, url.Values{
			"csrf": {token}, "snmp": {"1"}, "snmpVersion": {"2c"},
		})
		body := string(readBody(t, res))
		if res.StatusCode != http.StatusBadRequest || !strings.Contains(body, "missing address") {
			t.Fatalf("no name %d %s", res.StatusCode, body)
		}
		if !bytes.Equal(before, readFile(t, path)) {
			t.Fatal("nameless discover wrote the file")
		}
	})
}

func TestApplySNMPDiscoverAndHold(t *testing.T) {
	plan := snmpDiscoverWork{
		snmp:    &config.SNMP{Version: config.SNMPV2c, Community: "public", Port: 161},
		address: "192.0.2.251",
		target:  config.Target{Name: "edge", Address: "192.0.2.251", DownAfter: 1, UpAfter: 1},
	}
	discovered := []snmp.Iface{{Name: "eth0", Index: 1}}

	if _, _, err := applySNMPDiscover(nil, plan, discovered); err == nil || !strings.Contains(err.Error(), "missing config") {
		t.Fatalf("nil cfg %v", err)
	}

	cfg := discoverTargetConfig()
	missing := plan
	prev := config.Target{Name: "gone", Address: "192.0.2.9"}
	missing.prev = &prev
	if _, _, err := applySNMPDiscover(&cfg, missing, discovered); err == nil || !strings.Contains(err.Error(), `no target named "gone"`) {
		t.Fatalf("missing stored %v", err)
	}

	name, removed, err := applySNMPDiscover(&cfg, plan, discovered)
	if err != nil {
		t.Fatal(err)
	}
	if name != "edge" || removed != 0 {
		t.Fatalf("upsert %s removed %d", name, removed)
	}
	if findTarget(&cfg, "edge") == nil || len(findTarget(&cfg, "edge").SNMP.Interfaces) != 1 {
		t.Fatalf("new target %+v", cfg.Targets)
	}

	kept, removed := mergeDiscoveredIfaces(
		[]config.Interface{{Name: "wan0", Index: 4, Label: "Office", Metrics: []string{config.IfaceIn}}},
		[]snmp.Iface{{Name: "WAN", Index: 4, Label: "WAN"}},
	)
	if removed != 0 || len(kept) != 1 || kept[0].Name != "wan0" || kept[0].Label != "Office" || kept[0].Index != 4 {
		t.Fatalf("index match %+v removed %d", kept, removed)
	}
	blank, _ := mergeDiscoveredIfaces(
		[]config.Interface{{Name: "eth0", Index: 1}},
		[]snmp.Iface{{Name: "eth0", Index: 0, Label: "LAN"}},
	)
	if len(blank) != 1 || blank[0].Label != "LAN" || blank[0].Index != 1 {
		t.Fatalf("blank discovered %+v", blank)
	}

	out := discoverProbeConfig(config.Default(), config.Target{Name: "edge", Address: "192.0.2.251", SNMP: plan.snmp}, "192.0.2.251")
	if len(out.Targets) != 1 || out.Targets[0].Address != "192.0.2.251" || out.Targets[0].SNMP == nil {
		t.Fatalf("appended %+v", out.Targets)
	}

	if snmpDiscoverEditName(nil) != "" {
		t.Fatal("nil request named a target")
	}
	req := httptest.NewRequest(http.MethodPost, "/config/target/snmp-discover?edit=switch250", nil)
	if got := snmpDiscoverEditName(req); got != "switch250" {
		t.Fatalf("query edit %q", got)
	}

	var none *snmpDiscoverWork
	(&Server{}).resolveDiscoverHost(none)

	f := newFixture(t, time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC))
	srv, err := New(Options{Store: f.store, Config: f.cfg, Clock: f.clk, Location: time.UTC, Auth: f.authn})
	if err != nil {
		t.Fatal(err)
	}
	facts := probe.SNMPFacts{Interfaces: []string{"eth0"}, Indexes: []int{1}, Port: 161, Version: config.SNMPV2c, Community: "public"}
	srv.holdDiscoverScan(snmpDiscoverWork{address: "192.0.2.251", target: config.Target{Address: "192.0.2.251"}}, facts)
	held, ok := srv.scans.get("192.0.2.251")
	if !ok || held.report.SNMP == nil || len(held.report.SNMP.Interfaces) != 1 {
		t.Fatalf("held %+v ok=%v", held, ok)
	}
	srv.holdDiscoverScan(snmpDiscoverWork{}, facts)
}

func editorHandlerDiscover(t *testing.T, cfg config.Config, tr probe.Transport, resolve func(context.Context, string) (string, error)) (http.Handler, string) {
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
		Transport: tr, Resolve: resolve,
	})
	if err != nil {
		t.Fatal(err)
	}
	return srv.Handler(), path
}

func postDiscoverAPI(t *testing.T, h http.Handler, token string, form url.Values) *http.Response {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/config/target/snmp-discover?"+form.Encode(), nil)
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(&http.Cookie{Name: csrfCookie, Value: token})
	return do(t, h, req)
}
