// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package probe_test

import (
	"bytes"
	"testing"

	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/probe"
)

func TestMergeIPEntry(t *testing.T) {
	t.Run("merge: a checked SNMP suggestion lands on the existing IP entry", func(t *testing.T) {
		cfg := config.Default()
		cfg.Traps.Community = "trap-secret"
		cfg.Targets = []config.Target{{
			Name: "gateway", Address: "192.0.2.1", DependsOn: "192.0.2.9",
			Latency: &config.Threshold{Warn: 10, Critical: 20},
		}, {
			Name: "upstream", Address: "192.0.2.9",
		}}
		sug := probe.Suggestion{
			ID: "snmp", Kind: "snmp",
			Target: config.Target{
				Name: "192.0.2.1", Address: "192.0.2.1",
				SNMP: &config.SNMP{
					Port: 161, Version: config.SNMPV2c, Community: "public",
					Interfaces: []config.Interface{{Name: "eth0"}},
				},
			},
		}
		next, err := probe.Merge(cfg, []probe.Suggestion{sug}, []string{"snmp"}, nil, false)
		if err != nil {
			t.Fatal(err)
		}
		if len(next.Targets) != 2 {
			t.Fatalf("targets %+v", next.Targets)
		}
		got := targetByAddress(t, next, "192.0.2.1")
		if got.Name != "gateway" || got.DependsOn != "192.0.2.9" {
			t.Fatalf("kept fields %+v", got)
		}
		if got.Latency == nil || got.Latency.Warn != 10 {
			t.Fatalf("latency %+v", got.Latency)
		}
		if got.SNMP == nil || got.SNMP.Community != "public" || len(got.SNMP.Interfaces) != 1 || got.SNMP.Interfaces[0].Name != "eth0" {
			t.Fatalf("snmp %+v", got.SNMP)
		}
		if next.Traps.Community != "trap-secret" {
			t.Fatalf("traps rewritten %+v", next.Traps)
		}
	})

	t.Run("merge: a second capability on the same IP does not create a second target", func(t *testing.T) {
		cfg := config.Default()
		cfg.Targets = []config.Target{{
			Name: "gateway", Address: "::ffff:192.0.2.1",
		}}
		snmp := probe.Suggestion{
			ID: "snmp", Kind: "snmp",
			Target: config.Target{
				Name: "switch", Address: "192.0.2.1",
				SNMP: &config.SNMP{
					Version: config.SNMPV2c, Community: "public",
					Interfaces: []config.Interface{{Name: "eth0"}},
				},
			},
		}
		httpCheck := config.Check{
			Name: "gateway-http", Kind: config.KindHTTP, URL: "http://192.0.2.1/",
			Display: config.DisplayStatus,
		}
		dnsCheck := config.Check{
			Name: "gateway-dns", Kind: config.KindDNS, Server: "192.0.2.1",
			Query: "example.com", Display: config.DisplayStatus,
		}
		ssh := probe.Suggestion{
			ID: "ssh", Kind: "ssh",
			Target: config.Target{
				Name: "switch", Address: "192.0.2.1",
				SSH: &config.SSH{User: "barnacle", Port: 22, KeyID: "pi", Profile: config.ProfileLinux},
			},
		}
		cfg.KeyStore.Keys = []config.KeyRef{{ID: "pi"}}
		next, err := probe.Merge(cfg, []probe.Suggestion{
			snmp,
			{ID: "http-http", Kind: "http", Check: &httpCheck},
			{ID: "dns", Kind: "dns", Check: &dnsCheck},
			ssh,
		}, []string{"snmp"}, nil, false)
		if err != nil {
			t.Fatal(err)
		}
		next, err = probe.Merge(next, []probe.Suggestion{
			snmp,
			{ID: "http-http", Kind: "http", Check: &httpCheck},
			{ID: "dns", Kind: "dns", Check: &dnsCheck},
			ssh,
		}, []string{"http-http", "dns", "ssh"}, nil, false)
		if err != nil {
			t.Fatal(err)
		}
		if len(next.Targets) != 1 {
			t.Fatalf("second target %+v", next.Targets)
		}
		got := next.Targets[0]
		if got.Name != "gateway" || got.SNMP == nil || got.SSH == nil {
			t.Fatalf("entry %+v", got)
		}
		if len(got.Checks) != 2 {
			t.Fatalf("checks %+v", got.Checks)
		}
		again, err := probe.Merge(next, []probe.Suggestion{
			snmp,
			{ID: "http-http", Kind: "http", Check: &httpCheck},
			{ID: "dns", Kind: "dns", Check: &dnsCheck},
		}, []string{"snmp", "http-http", "dns"}, nil, false)
		if err != nil {
			t.Fatal(err)
		}
		if len(again.Targets) != 1 || len(again.Targets[0].Checks) != 2 {
			t.Fatalf("duplicated %+v", again.Targets)
		}
	})

	t.Run("merge: a name that matches another IP does not steal the suggestion", func(t *testing.T) {
		cfg := config.Default()
		cfg.Targets = []config.Target{{
			Name: "192.0.2.2", Address: "192.0.2.1",
		}}
		sug := probe.Suggestion{
			ID: "ping", Kind: "ping",
			Target: config.Target{Name: "192.0.2.2", Address: "192.0.2.2"},
		}
		next, err := probe.Merge(cfg, []probe.Suggestion{sug}, []string{"ping"}, nil, false)
		if err != nil {
			t.Fatal(err)
		}
		if len(next.Targets) != 2 {
			t.Fatalf("targets %+v", next.Targets)
		}
		if next.Targets[0].Address != "192.0.2.1" || next.Targets[0].Name != "192.0.2.2" {
			t.Fatalf("original rewritten %+v", next.Targets[0])
		}
		if next.Targets[1].Address != "192.0.2.2" {
			t.Fatalf("new target %+v", next.Targets[1])
		}
		if next.Targets[1].ScheduleName() == next.Targets[0].ScheduleName() {
			t.Fatalf("duplicate schedule name %+v", next.Targets)
		}
	})

	t.Run("merge: a colliding HTTP check name stays unique on the IP entry", func(t *testing.T) {
		cfg := config.Default()
		cfg.Targets = []config.Target{{
			Name: "gateway", Address: "192.0.2.1",
		}, {
			Name: "other", Address: "192.0.2.2",
			Checks: []config.Check{{
				Name: "gateway-http", Kind: config.KindHTTP, URL: "http://192.0.2.2/",
				Display: config.DisplayStatus,
			}},
		}}
		check := config.Check{
			Name: "gateway-http", Kind: config.KindHTTP, URL: "http://192.0.2.1/",
			Display: config.DisplayStatus,
		}
		next, err := probe.Merge(cfg, []probe.Suggestion{{
			ID: "http-http", Kind: "http", Check: &check,
		}}, []string{"http-http"}, nil, false)
		if err != nil {
			t.Fatal(err)
		}
		if len(next.Targets) != 2 {
			t.Fatalf("targets %+v", next.Targets)
		}
		other := targetByAddress(t, next, "192.0.2.2")
		if len(other.Checks) != 1 || other.Checks[0].Name != "gateway-http" || other.Checks[0].URL != "http://192.0.2.2/" {
			t.Fatalf("moved check %+v", other.Checks)
		}
		got := targetByAddress(t, next, "192.0.2.1")
		if len(got.Checks) != 1 || got.Checks[0].URL != "http://192.0.2.1/" {
			t.Fatalf("http %+v", got.Checks)
		}
		if got.Checks[0].Name == "gateway-http" {
			t.Fatalf("colliding name kept %q", got.Checks[0].Name)
		}
	})

	t.Run("pretty-JSON round trip after apply", func(t *testing.T) {
		cfg := config.Default()
		cfg.Targets = []config.Target{{
			Name: "gateway", Address: "192.0.2.1",
			DependsOn: "",
		}}
		snmp := probe.Suggestion{
			ID: "snmp", Kind: "snmp",
			Target: config.Target{
				Name: "gateway", Address: "192.0.2.1",
				SNMP: &config.SNMP{
					Version: config.SNMPV2c, Community: "public",
					Interfaces: []config.Interface{{Name: "eth0"}},
				},
			},
		}
		check := config.Check{
			Name: "gateway-http", Kind: config.KindHTTP, URL: "https://192.0.2.1/",
			Display: config.DisplayStatus, SkipVerify: true,
		}
		next, err := probe.Merge(cfg, []probe.Suggestion{
			snmp, {ID: "http-https", Kind: "http", Check: &check},
		}, []string{"snmp", "http-https"}, []string{"snmp-threshold"}, false)
		if err != nil {
			t.Fatal(err)
		}
		if err := next.Validate(); err != nil {
			t.Fatal(err)
		}
		raw, err := config.Marshal(next)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Contains(raw, []byte("\n  \"")) || raw[len(raw)-1] != '\n' {
			t.Fatalf("not pretty JSON\n%s", raw)
		}
		loaded, err := config.Unmarshal(raw)
		if err != nil {
			t.Fatal(err)
		}
		again, err := config.Marshal(loaded)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(raw, again) {
			t.Fatalf("round trip changed\n%s\n%s", raw, again)
		}
		if len(loaded.Targets) != 1 || loaded.Targets[0].SNMP == nil || len(loaded.Targets[0].Checks) != 1 {
			t.Fatalf("loaded %+v", loaded.Targets)
		}
	})
}

func targetByAddress(t *testing.T, cfg config.Config, address string) config.Target {
	t.Helper()
	for _, target := range cfg.Targets {
		if target.Address == address {
			return target
		}
	}
	t.Fatalf("missing %s in %+v", address, cfg.Targets)
	return config.Target{}
}
