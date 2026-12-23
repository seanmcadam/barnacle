// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package config

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func TestPerIPRoundTrip(t *testing.T) {
	cfg := Default()
	cfg.Targets = []Target{{
		Name:      "gateway",
		Address:   "192.0.2.1",
		DependsOn: "192.0.2.9",
		SNMP: &SNMP{
			Version:      SNMPV3,
			User:         "ops",
			AuthProtocol: "SHA",
			AuthPass:     "example-auth",
			PrivProtocol: "AES",
			PrivPass:     "example-priv",
			Interfaces:   []Interface{{Name: "eth0"}},
		},
	}, {
		Name:    "upstream",
		Address: "192.0.2.9",
		SNMP: &SNMP{
			Community:  "public",
			Interfaces: []Interface{{Name: "eth0"}},
		},
	}, {
		Address: "2001:db8::10",
	}}
	cfg.SetCheck(Check{
		Name: "admin", Kind: KindHTTP, URL: "https://192.0.2.1/admin", SkipVerify: true,
	})
	cfg.SetCheck(Check{
		Name: "resolver", Kind: KindDNS, Server: "192.0.2.1", Query: "example.com", Type: "A",
	})
	cfg.HomeGraphs = &HomeGraphs{
		SelectedGroup: "uplinks",
		Groups: []HomeGraphGroup{{
			ID: "uplinks", Title: "Uplink latency", Order: 1,
			Graphs: []HomeGraph{{
				Title:  "Gateway latency",
				Series: []HomeSeries{{Target: "192.0.2.1", Metric: "ping_rtt_avg_ms"}},
			}},
		}, {
			ID: "interfaces", Title: "Interface bandwidth", Order: 2,
			Graphs: []HomeGraph{{
				Title: "Gateway eth0",
				Series: []HomeSeries{
					{Target: "gateway", Metric: "if_in_octets_per_second", Interface: "eth0"},
					{Target: "gateway", Metric: "if_out_octets_per_second", Interface: "eth0"},
				},
			}},
		}},
	}
	inlineKey := testInlinePEM(t)
	cfg.KeyStore = KeyStoreConfig{
		Mode: ModeInline, InlineAck: true,
		Keys: []KeyRef{{ID: "edge", PrivateKey: inlineKey}},
	}

	first, err := Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := Unmarshal(first)
	if err != nil {
		t.Fatal(err)
	}
	second, err := Marshal(loaded)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first, second) {
		t.Fatalf("save, load, save changed the file\n%s\n%s", first, second)
	}
	if legacyChecksField(first) {
		t.Fatalf("saved file still has a top-level checks array\n%s", first)
	}
	if loaded.Targets[0].DependsOn != "192.0.2.9" {
		t.Fatalf("dependsOn %q", loaded.Targets[0].DependsOn)
	}
	if loaded.Targets[0].SNMP == nil || loaded.Targets[0].SNMP.AuthPass != "example-auth" || loaded.Targets[0].SNMP.PrivPass != "example-priv" {
		t.Fatalf("snmp secrets %+v", loaded.Targets[0].SNMP)
	}
	if loaded.Targets[1].SNMP == nil || loaded.Targets[1].SNMP.Community != "public" {
		t.Fatalf("community %+v", loaded.Targets[1].SNMP)
	}
	if loaded.KeyStore.Keys[0].PrivateKey != inlineKey {
		t.Fatalf("inline key %+v", loaded.KeyStore.Keys)
	}
	if loaded.Targets[2].Name != "" || loaded.Targets[2].ScheduleName() != "2001:db8::10" {
		t.Fatalf("unnamed %+v", loaded.Targets[2])
	}
	if !bytes.Contains(first, []byte(`"name": "gateway"`)) || bytes.Contains(first, []byte(`"name": "2001:db8::10"`)) {
		t.Fatalf("unnamed target was given a name\n%s", first)
	}
	if loaded.HomeGraphs == nil || loaded.HomeGraphs.SelectedGroup != "uplinks" {
		t.Fatalf("homeGraphs %+v", loaded.HomeGraphs)
	}
	if loaded.HomeGraphs.Groups[0].Title != "Uplink latency" || loaded.HomeGraphs.Groups[0].Order != 1 {
		t.Fatalf("group %+v", loaded.HomeGraphs.Groups[0])
	}
	if loaded.HomeGraphs.Groups[1].Order != 2 || loaded.HomeGraphs.Groups[1].Graphs[0].Series[0].Interface != "eth0" {
		t.Fatalf("series %+v", loaded.HomeGraphs.Groups[1])
	}
	if len(loaded.Targets[0].Checks) != 2 {
		t.Fatalf("checks %+v", loaded.Targets[0].Checks)
	}
}

func TestLegacyFileMigratesOnSave(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	legacy := `{
  "targets": [
    {
      "name": "gateway",
      "address": "192.0.2.1",
      "dependsOn": "192.0.2.9",
      "snmp": {
        "version": "2c",
        "community": "public",
        "interfaces": [{"name": "eth0"}]
      }
    },
    {"name": "upstream", "address": "192.0.2.9"}
  ],
  "checks": [
    {
      "name": "resolver",
      "kind": "dns",
      "server": "192.0.2.1",
      "query": "example.com",
      "type": "A"
    },
    {
      "name": "router",
      "kind": "http",
      "url": "https://203.0.113.5/",
      "skipVerify": true
    }
  ]
}
`
	if err := os.WriteFile(path, []byte(legacy), 0o644); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	file, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("load rewrote the config file")
	}
	if len(file.Config.Targets[0].Checks) != 1 || file.Config.Targets[0].Checks[0].Name != "resolver" {
		t.Fatalf("folded checks %+v", file.Config.Targets[0].Checks)
	}
	if file.Config.Targets[0].DependsOn != "192.0.2.9" || file.Config.Targets[0].SNMP.Community != "public" {
		t.Fatalf("gateway %+v", file.Config.Targets[0])
	}
	var httpTarget *Target
	for i := range file.Config.Targets {
		if file.Config.Targets[i].Address == "203.0.113.5" {
			httpTarget = &file.Config.Targets[i]
		}
	}
	if httpTarget == nil || httpTarget.Pinged() || len(httpTarget.Checks) != 1 || httpTarget.Checks[0].Name != "router" {
		t.Fatalf("http unit %+v", httpTarget)
	}
	if err := file.Save(); err != nil {
		t.Fatal(err)
	}
	saved, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if legacyChecksField(saved) {
		t.Fatalf("save kept the top-level checks array\n%s", saved)
	}
	if !bytes.Contains(saved, []byte(`"dependsOn": "192.0.2.9"`)) || !bytes.Contains(saved, []byte(`"community": "public"`)) {
		t.Fatalf("save dropped settings\n%s", saved)
	}
	reloaded, err := Unmarshal(saved)
	if err != nil {
		t.Fatal(err)
	}
	again, err := Marshal(reloaded)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(saved, again) {
		t.Fatal("migrated save is not stable")
	}
}

func TestDuplicateCanonicalIP(t *testing.T) {
	body := `{
  "targets": [
    {"name": "gateway", "address": "192.0.2.1"},
    {"name": "switch", "address": "::ffff:192.0.2.1"}
  ]
}
`
	_, err := Unmarshal([]byte(body))
	if err == nil || !strings.Contains(err.Error(), `duplicate address 192.0.2.1 on "gateway" and "switch"`) {
		t.Fatalf("error %v", err)
	}
}

func TestMigrationConflictNamesBoth(t *testing.T) {
	body := `{
  "targets": [
    {"name": "alpha", "address": "gateway.example"},
    {"name": "beta", "address": "Gateway.Example"}
  ],
  "checks": [
    {"name": "web", "kind": "http", "url": "http://gateway.example/"}
  ]
}
`
	_, err := Unmarshal([]byte(body))
	if err == nil || !strings.Contains(err.Error(), `"alpha"`) || !strings.Contains(err.Error(), `"beta"`) {
		t.Fatalf("error %v", err)
	}
}

func TestHostnameIsNotResolved(t *testing.T) {
	body := `{
  "targets": [
    {"name": "gw", "address": "dns.invalid"}
  ],
  "checks": [
    {"name": "site", "kind": "http", "url": "http://dns.invalid/"}
  ]
}
`
	cfg, err := Unmarshal([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Targets[0].Address != "dns.invalid" || len(cfg.Targets[0].Checks) != 1 {
		t.Fatalf("hostname %+v", cfg.Targets[0])
	}
}

func TestHomeGraphsValidation(t *testing.T) {
	base := func() Config {
		cfg := Default()
		cfg.Targets = []Target{{Name: "gateway", Address: "192.0.2.1"}}
		return cfg
	}
	t.Run("absent block is valid", func(t *testing.T) {
		if err := base().Validate(); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("duplicate group id", func(t *testing.T) {
		cfg := base()
		cfg.HomeGraphs = &HomeGraphs{Groups: []HomeGraphGroup{
			{ID: "uplinks", Title: "One"},
			{ID: "uplinks", Title: "Two"},
		}}
		if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "duplicate homeGraphs group") {
			t.Fatalf("error %v", err)
		}
	})
	t.Run("selected group must exist", func(t *testing.T) {
		cfg := base()
		cfg.HomeGraphs = &HomeGraphs{SelectedGroup: "missing", Groups: []HomeGraphGroup{{ID: "uplinks", Title: "Uplink"}}}
		if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "selectedGroup") {
			t.Fatalf("error %v", err)
		}
	})
	t.Run("series must name a configured target", func(t *testing.T) {
		cfg := base()
		cfg.HomeGraphs = &HomeGraphs{Groups: []HomeGraphGroup{{
			ID: "uplinks", Title: "Uplink",
			Graphs: []HomeGraph{{Title: "Missing", Series: []HomeSeries{{Target: "192.0.2.99", Metric: "ping_rtt_avg_ms"}}}},
		}}}
		if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "not configured") {
			t.Fatalf("error %v", err)
		}
	})
}

func TestUnnamedMonitorUsesAddress(t *testing.T) {
	cfg := Default()
	cfg.Targets = []Target{{Address: "192.0.2.20", DownAfter: 1, UpAfter: 1}}
	monitors := cfg.Monitors()
	if len(monitors) != 1 || monitors[0].Name != "192.0.2.20" || monitors[0].Address != "192.0.2.20" {
		t.Fatalf("monitors %+v", monitors)
	}
}

func TestLegacyBundleMigrates(t *testing.T) {
	body := `{
  "targets": [{"name": "gateway", "address": "192.0.2.1"}],
  "checks": [{"name": "web", "kind": "http", "url": "https://192.0.2.1/"}]
}
`
	bundle, err := UnmarshalBundle([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	if len(bundle.Targets) != 1 || len(bundle.Targets[0].Checks) != 1 {
		t.Fatalf("bundle %+v", bundle.Targets)
	}
	var doc map[string]json.RawMessage
	saved, err := Marshal(bundle.Config)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(saved, &doc); err != nil {
		t.Fatal(err)
	}
	if _, ok := doc["checks"]; ok {
		t.Fatal("bundle save kept top-level checks")
	}
}

func testInlinePEM(t *testing.T) string {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "edge")
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(block))
}
