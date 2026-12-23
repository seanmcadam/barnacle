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
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/seanmcadam/barnacle/internal/collect/snmp"
	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/parse"
	"github.com/seanmcadam/barnacle/internal/probe"
	"github.com/seanmcadam/barnacle/internal/probe/fake"
	"github.com/seanmcadam/barnacle/internal/timefmt"
)

func TestConfigScanInterfaces(t *testing.T) {
	t.Run("editor: the scanned interface table is absent until a scan identifies interfaces", func(t *testing.T) {
		h, _ := ifaceEditor(t, ifaceTargetConfig(), ifaceScanTransport())
		page := string(readBody(t, editorGet(t, h, "/config?section=targets&edit=gateway")))
		if strings.Contains(page, `id="scan-ifaces"`) || strings.Contains(page, "Scanned SNMP interfaces") {
			t.Fatalf("table before scan\n%s", page)
		}
		if !strings.Contains(page, `href="/device/192.0.2.1/scan"`) {
			t.Fatalf("scan link missing\n%s", page)
		}
		if !strings.Contains(page, `name="iface" value="eth0"`) {
			t.Fatalf("manual interface missing\n%s", page)
		}
	})

	t.Run("editor: a scan lists discovered interfaces with enable and disable actions", func(t *testing.T) {
		h, _ := ifaceEditor(t, ifaceTargetConfig(), ifaceScanTransport())
		scanTarget(t, h)
		page := string(readBody(t, editorGet(t, h, "/config?section=targets&edit=gateway")))
		if !strings.Contains(page, `id="scan-ifaces"`) {
			t.Fatalf("table missing\n%s", page)
		}
		for _, part := range []string{
			"GigabitEthernet1/0/1", "eth0", "lo",
			`class="iface-on"`, `class="iface-off"`,
			">Disable</button>", ">Enable</button>",
			`action="/config/target/interface"`,
			`name="iface" value="eth0"`,
		} {
			if !strings.Contains(page, part) {
				t.Fatalf("missing %q\n%s", part, page)
			}
		}
		if strings.Contains(page, "s3cret-scan") && !strings.Contains(page, `name="community" value="s3cret-scan"`) {
			t.Fatalf("scan table leaked community outside the editor field\n%s", page)
		}
		table := between(page, `id="scan-ifaces"`, "</table>")
		if strings.Contains(table, "s3cret-scan") {
			t.Fatalf("table leaked community\n%s", table)
		}
		if !strings.Contains(table, ">7<") || !strings.Contains(table, ">1<") {
			t.Fatalf("ifIndex missing\n%s", table)
		}
	})

	t.Run("editor: enabling a scanned interface writes pretty JSON and returns to the edit screen", func(t *testing.T) {
		h, path := ifaceEditor(t, ifaceTargetConfig(), ifaceScanTransport())
		scanTarget(t, h)
		token := csrfOf(t, editorGet(t, h, "/config?section=targets&edit=gateway"))
		res := postFormCookie(t, h, "/config/target/interface", token, url.Values{
			"csrf": {token}, "section": {configSectionTargets},
			"name": {"gateway"}, "iface": {"GigabitEthernet1/0/1"}, "enable": {"1"},
		})
		if res.StatusCode != http.StatusSeeOther {
			t.Fatalf("enable %d %s", res.StatusCode, readBody(t, res))
		}
		if res.Header.Get("Location") != "/config?section=targets&edit=gateway" {
			t.Fatalf("redirect %q", res.Header.Get("Location"))
		}
		page := followConfig(t, h, token, res)
		if !strings.Contains(page, "Saved.") || !strings.Contains(page, "Replacing gateway.") {
			t.Fatalf("saved edit page\n%s", page)
		}
		table := between(page, `id="scan-ifaces"`, "</table>")
		if !strings.Contains(table, "GigabitEthernet1/0/1") || !strings.Contains(table, `class="iface-on"`) {
			t.Fatalf("enabled row\n%s", table)
		}
		saved := mustConfig(t, readFile(t, path))
		if saved.Targets[0].SNMP == nil || !ifaceNamed(saved.Targets[0].SNMP.Interfaces, "GigabitEthernet1/0/1") {
			t.Fatalf("saved %+v", saved.Targets[0].SNMP)
		}
		raw := readFile(t, path)
		again, err := config.Marshal(saved)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(raw, again) || !bytes.HasSuffix(raw, []byte("\n")) {
			t.Fatal("saved config is not pretty JSON")
		}
		revs, err := config.ListHistory(path)
		if err != nil {
			t.Fatal(err)
		}
		if len(revs) == 0 {
			t.Fatal("toggle wrote no history")
		}
	})

	t.Run("editor: disabling a scanned interface keeps the other target fields", func(t *testing.T) {
		cfg := ifaceTargetConfig()
		cfg.Targets[0].DependsOn = "192.0.2.9"
		cfg.Targets[0].Display = config.DisplayGraph
		cfg.Targets[0].Latency = &config.Threshold{Warn: 40, Critical: 120}
		cfg.Targets[0].SNMP.Interfaces = []config.Interface{
			{Name: "eth0", Index: 1, Metrics: []string{config.IfaceIn, config.IfaceOut}, Bandwidth: &config.Threshold{Warn: 10, Critical: 20}},
			{Name: "lo", Index: 2, Metrics: []string{config.IfaceIn}},
		}
		cfg.Targets[0].Checks = []config.Check{{
			Name: "admin", Kind: config.KindHTTP, URL: "https://192.0.2.1/admin",
			Display: config.DisplayStatus, DownAfter: 3, UpAfter: 2, Timeout: "5s",
		}}
		cfg.Targets = append(cfg.Targets, config.Target{
			Name: "edge", Address: "192.0.2.9", DownAfter: 1, UpAfter: 1,
		})
		h, path := ifaceEditor(t, cfg, ifaceScanTransport())
		scanTarget(t, h)
		token := csrfOf(t, editorGet(t, h, "/config?section=targets&edit=gateway"))
		res := postFormCookie(t, h, "/config/target/interface", token, url.Values{
			"csrf": {token}, "section": {configSectionTargets},
			"name": {"gateway"}, "iface": {"lo"}, "enable": {"0"},
		})
		if res.StatusCode != http.StatusSeeOther {
			t.Fatalf("disable %d %s", res.StatusCode, readBody(t, res))
		}
		page := followConfig(t, h, token, res)
		table := between(page, `id="scan-ifaces"`, "</table>")
		if !strings.Contains(table, `class="iface-off"`) || !strings.Contains(page, "Saved.") {
			t.Fatalf("disabled row\n%s", page)
		}
		saved := mustConfig(t, readFile(t, path))
		got := saved.Targets[0]
		if got.Name != "gateway" || got.Address != "192.0.2.1" || got.DependsOn != "192.0.2.9" {
			t.Fatalf("identity %+v", got)
		}
		if got.Display != config.DisplayGraph || got.Latency == nil || got.Latency.Warn != 40 {
			t.Fatalf("display %+v", got)
		}
		if got.SNMP == nil || got.SNMP.Community != "s3cret-scan" || got.SNMP.Timeout != "5s" {
			t.Fatalf("snmp %+v", got.SNMP)
		}
		if len(got.SNMP.Interfaces) != 1 || got.SNMP.Interfaces[0].Name != "eth0" {
			t.Fatalf("interfaces %+v", got.SNMP.Interfaces)
		}
		if got.SNMP.Interfaces[0].Bandwidth == nil || got.SNMP.Interfaces[0].Bandwidth.Critical != 20 {
			t.Fatalf("bandwidth %+v", got.SNMP.Interfaces[0])
		}
		if len(got.Checks) != 1 || got.Checks[0].Name != "admin" {
			t.Fatalf("checks %+v", got.Checks)
		}
		if len(saved.Targets) != 2 || saved.Targets[1].Name != "edge" {
			t.Fatalf("other target %+v", saved.Targets)
		}
	})

	t.Run("editor: interface toggle rejects a missing CSRF token", func(t *testing.T) {
		h, path := ifaceEditor(t, ifaceTargetConfig(), ifaceScanTransport())
		scanTarget(t, h)
		before := readFile(t, path)
		denied := postFormCookie(t, h, "/config/target/interface", "bad", url.Values{
			"csrf": {"bad"}, "name": {"gateway"}, "iface": {"lo"}, "enable": {"1"},
		})
		if denied.StatusCode != http.StatusForbidden {
			t.Fatalf("csrf %d %s", denied.StatusCode, readBody(t, denied))
		}
		if !bytes.Equal(before, readFile(t, path)) {
			t.Fatal("csrf failure wrote the file")
		}
	})

	t.Run("editor: saving other target fields keeps toggled interfaces", func(t *testing.T) {
		h, path := ifaceEditor(t, ifaceTargetConfig(), ifaceScanTransport())
		scanTarget(t, h)
		token := csrfOf(t, editorGet(t, h, "/config?section=targets&edit=gateway"))
		enabled := postFormCookie(t, h, "/config/target/interface", token, url.Values{
			"csrf": {token}, "name": {"gateway"}, "iface": {"GigabitEthernet1/0/1"}, "enable": {"1"},
		})
		if enabled.StatusCode != http.StatusSeeOther {
			t.Fatalf("enable %d %s", enabled.StatusCode, readBody(t, enabled))
		}
		saveTarget(t, h, token, url.Values{
			"orig_name": {"gateway"}, "name": {"gateway"}, "address": {"192.0.2.1"},
			"display": {config.DisplayStatus}, "downAfter": {"4"}, "upAfter": {"2"},
			"pingSet": {"1"}, "ping": {"1"},
			"snmpSet": {"1"}, "snmp": {"1"}, "snmpVersion": {"2c"}, "community": {"s3cret-scan"},
			"snmpTimeout": {"5s"},
			"iface":       {"eth0", "GigabitEthernet1/0/1"},
			"ifaceIndex":  {"1", "7"},
			"sshSet":      {"1"},
		})
		saved := mustConfig(t, readFile(t, path))
		got := saved.Targets[0]
		if got.DownAfter != 4 || got.SNMP == nil || got.SNMP.Community != "s3cret-scan" {
			t.Fatalf("saved %+v", got)
		}
		if !ifaceNamed(got.SNMP.Interfaces, "eth0") || !ifaceNamed(got.SNMP.Interfaces, "GigabitEthernet1/0/1") {
			t.Fatalf("interfaces clobbered %+v", got.SNMP.Interfaces)
		}
	})

	t.Run("editor: the last monitored interface cannot be disabled", func(t *testing.T) {
		h, path := ifaceEditor(t, ifaceTargetConfig(), ifaceScanTransport())
		scanTarget(t, h)
		token := csrfOf(t, editorGet(t, h, "/config?section=targets&edit=gateway"))
		before := readFile(t, path)
		res := postFormCookie(t, h, "/config/target/interface?section=targets&edit=gateway", token, url.Values{
			"csrf": {token}, "name": {"gateway"}, "iface": {"eth0"}, "enable": {"0"},
		})
		body := string(readBody(t, res))
		if res.StatusCode != http.StatusBadRequest || !strings.Contains(body, "snmp requires an interface") {
			t.Fatalf("last iface %d %s", res.StatusCode, body)
		}
		if !strings.Contains(body, "Replacing gateway.") {
			t.Fatalf("error left the edit screen\n%s", body)
		}
		if !bytes.Equal(before, readFile(t, path)) {
			t.Fatal("rejected disable wrote the file")
		}
	})
}

func ifaceTargetConfig() config.Config {
	cfg := config.Default()
	cfg.Timezone = "UTC"
	cfg.Targets = []config.Target{{
		Name: "gateway", Address: "192.0.2.1", DownAfter: 1, UpAfter: 1,
		SNMP: &config.SNMP{
			Version: config.SNMPV2c, Community: "s3cret-scan", Timeout: "5s",
			Interfaces: []config.Interface{{Name: "eth0", Index: 1}},
		},
	}}
	return cfg
}

func ifaceScanTransport() *fake.Transport {
	return &fake.Transport{
		Burst: parse.Burst{Reachable: true, Avg: 4},
		UDP:   map[int]bool{161: true},
		Agent: probe.SNMPFacts{
			SysDescr: "lab switch", Interfaces: []string{"GigabitEthernet1/0/1", "eth0", "lo"},
			Indexes: []int{7, 1, 2},
			Port:    161, Version: config.SNMPV2c, Community: "s3cret-scan",
		},
		CounterSnaps: [][]snmp.IfaceCounters{
			{
				{Name: "GigabitEthernet1/0/1", Index: 7, InOctets: 1000, OutOctets: 2000, InWidth: 64, OutWidth: 64, HasIn: true, HasOut: true},
				{Name: "eth0", Index: 1, InOctets: 500, OutOctets: 800, InWidth: 64, OutWidth: 64, HasIn: true, HasOut: true},
				{Name: "lo", Index: 2, InOctets: 100, OutOctets: 100, InWidth: 64, OutWidth: 64, HasIn: true, HasOut: true},
			},
			{
				{Name: "GigabitEthernet1/0/1", Index: 7, InOctets: 3000, OutOctets: 5000, InWidth: 64, OutWidth: 64, HasIn: true, HasOut: true},
				{Name: "eth0", Index: 1, InOctets: 1500, OutOctets: 1800, InWidth: 64, OutWidth: 64, HasIn: true, HasOut: true},
				{Name: "lo", Index: 2, InOctets: 200, OutOctets: 200, InWidth: 64, OutWidth: 64, HasIn: true, HasOut: true},
			},
		},
	}
}

func ifaceEditor(t *testing.T, cfg config.Config, tr probe.Transport) (http.Handler, string) {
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
		Transport: tr,
		SampleWait: func(ctx context.Context, d time.Duration) error {
			f.clk.Advance(d)
			return ctx.Err()
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return srv.Handler(), path
}

func scanTarget(t *testing.T, h http.Handler) {
	t.Helper()
	csrf := csrfOf(t, editorGet(t, h, "/device/192.0.2.1/scan"))
	scanned := postFormCookie(t, h, "/device/192.0.2.1/scan", csrf, url.Values{"csrf": {csrf}})
	if scanned.StatusCode != http.StatusOK {
		t.Fatalf("scan %d %s", scanned.StatusCode, readBody(t, scanned))
	}
}

func ifaceNamed(ifaces []config.Interface, name string) bool {
	for _, iface := range ifaces {
		if iface.Name == name {
			return true
		}
	}
	return false
}

func TestScanIfaceRowsIncludeConfigured(t *testing.T) {
	cfg := ifaceTargetConfig()
	cfg.Targets[0].SNMP.Interfaces = append(cfg.Targets[0].SNMP.Interfaces, config.Interface{Name: "wan0", Index: 9})
	h, _ := ifaceEditor(t, cfg, ifaceScanTransport())
	scanTarget(t, h)
	page := string(readBody(t, editorGet(t, h, "/config?section=targets&edit=gateway")))
	table := between(page, `id="scan-ifaces"`, "</table>")
	if !strings.Contains(table, "wan0") || !strings.Contains(table, ">9<") {
		t.Fatalf("configured interface missing from scan table\n%s", table)
	}
}
