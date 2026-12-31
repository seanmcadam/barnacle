// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package probe_test

import (
	"strings"
	"testing"

	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/probe"
)

func TestMergeThresholdsAndNames(t *testing.T) {
	httpCheck := config.Check{
		Name: "gw-http", Kind: config.KindHTTP, URL: "https://192.0.2.8/",
		Display: config.DisplayStatus,
	}
	ping := probe.Suggestion{
		ID: "ping", Kind: "ping",
		Target:    config.Target{Name: "gw", Address: "192.0.2.8"},
		Threshold: &probe.ThresholdOffer{ID: "ping-threshold"},
	}
	next, err := probe.Merge(config.Default(), []probe.Suggestion{
		ping,
		{ID: "http-https", Kind: "http", Check: &httpCheck, Threshold: &probe.ThresholdOffer{ID: "http-https-threshold"}},
	}, []string{"ping", "http-https"}, []string{"ping-threshold", "http-https-threshold"}, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(next.Targets) != 1 || next.Targets[0].Latency == nil || next.Targets[0].Loss == nil {
		t.Fatalf("ping threshold %+v", next.Targets)
	}
	if len(next.Targets[0].Checks) != 1 || next.Targets[0].Checks[0].Slow == nil || next.Targets[0].Checks[0].CertDays == nil {
		t.Fatalf("http threshold %+v", next.Targets[0].Checks)
	}

	blocked := probe.Suggestion{ID: "ssh", Kind: "ssh", Blocked: "confirm host key", Target: config.Target{Address: "192.0.2.8"}}
	if _, err := probe.Merge(config.Default(), []probe.Suggestion{blocked}, []string{"ssh"}, nil, false); err == nil {
		t.Fatal("blocked suggestion merged")
	}

	if got := probe.FilterHost([]probe.Suggestion{ping}, ""); got != nil {
		t.Fatalf("empty host filter %+v", got)
	}
	kept := probe.FilterHost([]probe.Suggestion{
		ping,
		{ID: "http-https", Check: &httpCheck},
		{ID: "dns", Check: &config.Check{Kind: config.KindDNS, Server: "192.0.2.8:53"}},
		{ID: "bad", Check: &config.Check{Kind: config.KindHTTP, URL: "://bad"}},
	}, "192.0.2.8")
	if len(kept) != 3 {
		t.Fatalf("filtered %+v", kept)
	}

	cfg := config.Default()
	cfg.Host.Enabled = true
	cfg.Starlink = []config.StarlinkDish{{Name: "dish", Address: "192.168.100.1:9200"}}
	cfg.Targets = []config.Target{{
		Name: "taken", Address: "192.0.2.9",
		Checks: []config.Check{{Name: "taken-http", Kind: config.KindHTTP, URL: "http://192.0.2.9/"}},
	}}
	collide := probe.Suggestion{
		ID: "ping", Kind: "ping",
		Target: config.Target{Name: "taken", Address: "192.0.2.10"},
	}
	merged, err := probe.Merge(cfg, []probe.Suggestion{collide}, []string{"ping"}, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(merged.Targets) != 2 {
		t.Fatalf("targets %+v", merged.Targets)
	}

	emptyName := probe.Suggestion{
		ID: "ping", Kind: "ping",
		Target: config.Target{Address: "192.0.2.11"},
	}
	named, err := probe.Merge(config.Default(), []probe.Suggestion{emptyName}, []string{"ping"}, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(named.Targets) != 1 {
		t.Fatalf("empty name %+v", named.Targets)
	}

	long := strings.Repeat("n", 130)
	longSug := probe.Suggestion{
		ID: "http-http", Kind: "http",
		Check: &config.Check{Name: long, Kind: config.KindHTTP, URL: "http://192.0.2.12/"},
	}
	cfgLong := config.Default()
	cfgLong.Targets = []config.Target{{
		Name: "other", Address: "192.0.2.99",
		Checks: []config.Check{{Name: long[:128], Kind: config.KindHTTP, URL: "http://192.0.2.99/"}},
	}}
	longNext, err := probe.Merge(cfgLong, []probe.Suggestion{longSug}, []string{"http-http"}, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(longNext.Checks()) == 0 {
		t.Fatal("long check missing")
	}

	exist := config.Default()
	exist.Targets = []config.Target{{
		Address: "192.0.2.20",
		Latency: &config.Threshold{Warn: 9, Critical: 19},
		SNMP: &config.SNMP{
			Version: config.SNMPV2c, Community: "public",
			Interfaces: []config.Interface{{Name: "eth0"}},
		},
	}}
	snmp := probe.Suggestion{
		ID: "snmp", Kind: "snmp",
		Target: config.Target{
			Name: "edge", Address: "192.0.2.20", Display: config.DisplayGraph,
			UplinkMetrics: []string{config.UplinkAvg},
			SNMP: &config.SNMP{
				Version: config.SNMPV2c, Community: "public",
				Interfaces: []config.Interface{{Name: "eth0"}},
			},
		},
		Threshold: &probe.ThresholdOffer{ID: "snmp-threshold"},
	}
	filled, err := probe.Merge(exist, []probe.Suggestion{snmp}, []string{"snmp"}, []string{"snmp-threshold"}, false)
	if err != nil {
		t.Fatal(err)
	}
	got := filled.Targets[0]
	if got.Name != "edge" || got.Display != config.DisplayGraph || got.SNMP.Interfaces[0].Bandwidth == nil {
		t.Fatalf("filled %+v", got)
	}

	sshExist := config.Default()
	sshExist.KeyStore.Keys = []config.KeyRef{{ID: "pi"}}
	sshExist.Targets = []config.Target{{
		Name: "box", Address: "192.0.2.21",
		SSH: &config.SSH{User: "kept", Port: 22, KeyID: "pi", Profile: config.ProfileLinux},
	}}
	sshSug := probe.Suggestion{
		ID: "ssh", Kind: "ssh",
		Target: config.Target{
			Name: "box", Address: "192.0.2.21",
			SSH: &config.SSH{User: "barnacle", Port: 2222, KeyID: "pi", Profile: config.ProfileMacOS, HostKey: "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"},
		},
	}
	sshNext, err := probe.Merge(sshExist, []probe.Suggestion{sshSug}, []string{"ssh"}, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	ssh := sshNext.Targets[0].SSH
	if ssh == nil || ssh.User != "kept" || ssh.Port != 22 || ssh.KeyID != "pi" || ssh.Profile != config.ProfileLinux || ssh.HostKey == "" {
		t.Fatalf("ssh %+v", ssh)
	}

	pingOff := false
	wake := config.Default()
	wake.Targets = []config.Target{{
		Name: "idle", Address: "192.0.2.22", Ping: &pingOff,
		Checks: []config.Check{{Name: "idle-http", Kind: config.KindHTTP, URL: "http://192.0.2.22/"}},
	}}
	woke, err := probe.Merge(wake, []probe.Suggestion{{
		ID: "ping", Kind: "ping", Target: config.Target{Name: "idle", Address: "192.0.2.22"},
	}}, []string{"ping"}, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if !woke.Targets[0].Pinged() {
		t.Fatalf("ping stayed off %+v", woke.Targets[0])
	}

	byName := config.Default()
	byName.Targets = []config.Target{{Name: "core", Address: "core.example"}}
	namedMerge, err := probe.Merge(byName, []probe.Suggestion{{
		ID: "ping", Kind: "ping", Target: config.Target{Name: "core", Address: "core.example"},
	}}, []string{"ping"}, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(namedMerge.Targets) != 1 {
		t.Fatalf("hostname merge %+v", namedMerge.Targets)
	}
}
