// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package config

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func TestValidHost(t *testing.T) {
	valid := []string{
		"192.0.2.1",
		"2001:db8::10",
		"::ffff:192.0.2.1",
		"fe80::1%eth0",
		"switch250",
		"router.local",
		"dns.invalid",
		"web",
		"answer",
	}
	for _, host := range valid {
		if err := ValidHost(host); err != nil {
			t.Errorf("ValidHost(%q): %v", host, err)
		}
	}
	invalid := []string{
		"",
		"999.1.1.1",
		"1.2.3.4.5",
		"1.2.3",
		"::gggg",
		"192.0.2.1:22",
		"192.0.2.0/24",
		"has space",
		"-bad.example",
		"bad-.example",
		"example.123",
		strings.Repeat("a", 64) + ".example",
		"under_score.example",
	}
	for _, host := range invalid {
		if err := ValidHost(host); err == nil {
			t.Errorf("ValidHost(%q) succeeded", host)
		}
	}
}

func TestListenAndAddressSanity(t *testing.T) {
	ok := Default()
	ok.Listen = ":8080"
	ok.Syslog.UDP = "127.0.0.1:514"
	ok.Syslog.TCP = "[::1]:514"
	ok.Traps.Listen = "localhost:162"
	ok.Targets = []Target{{Name: "gw", Address: "router.local"}}
	if err := ok.Validate(); err != nil {
		t.Fatal(err)
	}

	rejects := []Config{
		func() Config { c := Default(); c.Listen = "127.0.0.1:0"; return c }(),
		func() Config { c := Default(); c.Listen = "999.1.1.1:8080"; return c }(),
		func() Config { c := Default(); c.Listen = "127.0.0.1:8080/tcp"; return c }(),
		func() Config { c := Default(); c.Syslog.UDP = ":0"; return c }(),
		func() Config { c := Default(); c.Traps.Listen = "has space:162"; return c }(),
		func() Config {
			c := Default()
			c.Targets = []Target{{Name: "gw", Address: "999.1.1.1"}}
			return c
		}(),
		func() Config {
			c := Default()
			c.Targets = []Target{{Name: "gw", Address: "192.0.2.1:22"}}
			return c
		}(),
	}
	for i, cfg := range rejects {
		if err := cfg.Validate(); err == nil {
			t.Errorf("reject %d succeeded", i)
		}
	}
}

func TestNumericBounds(t *testing.T) {
	base := func() Config {
		cfg := Default()
		cfg.Targets = []Target{{
			Name: "gw", Address: "192.0.2.1",
			Latency:     &Threshold{Warn: 0, Critical: 60000},
			Loss:        &Threshold{Warn: 0, Critical: 100},
			Unreachable: &Threshold{Warn: 0, Critical: 1},
			SNMP: &SNMP{
				Community: "public",
				Interfaces: []Interface{{
					Name:      "eth0",
					Bandwidth: &Threshold{Warn: 0, Critical: 1.25e10},
					Errors:    &Threshold{Warn: 0, Critical: 1e6},
				}},
			},
		}}
		return cfg
	}
	if err := base().Validate(); err != nil {
		t.Fatal(err)
	}

	cfg := base()
	cfg.Targets[0].DownAfter = 100
	cfg.Targets[0].UpAfter = 100
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}

	rejects := []func(Config) Config{
		func(c Config) Config { c.Targets[0].DownAfter = 101; return c },
		func(c Config) Config { c.Targets[0].UpAfter = -1; return c },
		func(c Config) Config { c.Targets[0].Latency = &Threshold{Warn: 1, Critical: 60001}; return c },
		func(c Config) Config { c.Targets[0].Loss = &Threshold{Warn: 1, Critical: 101}; return c },
		func(c Config) Config { c.Targets[0].Unreachable = &Threshold{Warn: 0, Critical: 1.1}; return c },
		func(c Config) Config {
			c.Targets[0].SNMP.Interfaces[0].Bandwidth = &Threshold{Warn: 1, Critical: 1.25e10 + 1}
			return c
		},
		func(c Config) Config {
			c.Targets[0].SNMP.Interfaces[0].Errors = &Threshold{Warn: 1, Critical: 1e6 + 1}
			return c
		},
	}
	for i, mutate := range rejects {
		if err := mutate(base()).Validate(); err == nil {
			t.Errorf("bound reject %d succeeded", i)
		}
	}
}

func TestStoragePathAndHomeGraphs(t *testing.T) {
	cfg := Default()
	cfg.StoragePath = "/var/lib/barnacle"
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"data", "/var/../etc", "/var/lib/barnacle/../../etc", " /data", "/data\x00"} {
		bad := Default()
		bad.StoragePath = path
		if err := bad.Validate(); err == nil {
			t.Errorf("storagePath %q accepted", path)
		}
	}

	cfg = Default()
	cfg.Targets = []Target{{Name: "gw", Address: "192.0.2.1"}}
	cfg.HomeGraphs = &HomeGraphs{Groups: []HomeGraphGroup{{
		ID: "uplinks", Title: "Uplink latency", Order: -1000,
		Graphs: []HomeGraph{{Title: "Gateway latency", Series: []HomeSeries{{Target: "gw", Metric: "ping_rtt_avg_ms"}}}},
	}}}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	cfg.HomeGraphs.Groups[0].Order = 1001
	if err := cfg.Validate(); err == nil {
		t.Fatal("order 1001 accepted")
	}
	cfg.HomeGraphs.Groups[0].Order = 1
	cfg.HomeGraphs.Groups[0].Title = ""
	if err := cfg.Validate(); err == nil {
		t.Fatal("empty title accepted")
	}
	cfg.HomeGraphs.Groups[0].Title = "ok"
	cfg.HomeGraphs.Groups[0].Graphs[0].Title = "bad\ntitle"
	if err := cfg.Validate(); err == nil {
		t.Fatal("title with newline accepted")
	}
}

func TestFromAndRuleHostAndServers(t *testing.T) {
	cfg := Default()
	cfg.KeyStore.Keys = []KeyRef{{ID: "edge", From: "192.0.2.10,192.0.2.0/24,*.example.com"}}
	cfg.Rules = []Rule{{Name: "nas", Host: "nas.local", Message: "disk"}}
	cfg.Grafana.URL = "https://grafana.local:3000"
	cfg.Targets = []Target{{Name: "gw", Address: "192.0.2.1"}}
	cfg.SetCheck(Check{Name: "resolver", Kind: KindDNS, Server: "192.0.2.53:53", Query: "example.com"})
	cfg.SetCheck(Check{Name: "site", Kind: KindHTTP, URL: "https://switch250/"})
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}

	badFrom := cfg
	badFrom.KeyStore.Keys = []KeyRef{{ID: "edge", From: "999.1.1.1"}}
	if err := badFrom.Validate(); err == nil {
		t.Fatal("from 999.1.1.1 accepted")
	}
	badCIDR := cfg
	badCIDR.KeyStore.Keys = []KeyRef{{ID: "edge", From: "192.0.2.0/99"}}
	if err := badCIDR.Validate(); err == nil {
		t.Fatal("from /99 accepted")
	}
	badRule := cfg
	badRule.Rules = []Rule{{Name: "nas", Host: "999.1.1.1", Message: "disk"}}
	if err := badRule.Validate(); err == nil {
		t.Fatal("rule host 999.1.1.1 accepted")
	}
	badURL := Default()
	badURL.Grafana.URL = "http://999.1.1.1"
	if err := badURL.Validate(); err == nil {
		t.Fatal("grafana url host accepted")
	}
}

func TestInlinePrivateKey(t *testing.T) {
	pemBytes := mustTestPEM(t)
	cfg := Default()
	cfg.KeyStore = KeyStoreConfig{
		Mode: ModeInline, InlineAck: true,
		Keys: []KeyRef{{ID: "edge", PrivateKey: pemBytes}},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}

	cfg.KeyStore.Keys[0].PrivateKey = "not-a-key"
	if err := cfg.Validate(); err == nil {
		t.Fatal("invalid inline key accepted")
	}

	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKeyWithPassphrase(priv, "edge", []byte("passphrase"))
	if err != nil {
		t.Fatal(err)
	}
	cfg.KeyStore.Keys[0].PrivateKey = string(pem.EncodeToMemory(block))
	if err := cfg.Validate(); err != nil {
		t.Fatalf("encrypted PEM: %v", err)
	}
}

func TestStarlinkAndCheckBounds(t *testing.T) {
	cfg := Default()
	cfg.Starlink = []StarlinkDish{{Name: "dish", Address: "dish.local:9200", DownAfter: 100, UpAfter: 1}}
	cfg.Targets = []Target{{Name: "gw", Address: "192.0.2.1"}}
	cfg.SetCheck(Check{
		Name: "site", Kind: KindHTTP, URL: "https://192.0.2.1/",
		Slow:      &Threshold{Warn: 0, Critical: 60000},
		CertDays:  &CertDays{Warn: 3650, Critical: 0},
		DownAfter: 1, UpAfter: 100,
	})
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}

	badDish := cfg
	badDish.Starlink = []StarlinkDish{{Name: "dish", Address: "999.1.1.1:9200"}}
	if err := badDish.Validate(); err == nil {
		t.Fatal("starlink invalid IP accepted")
	}
	badDish.Starlink = []StarlinkDish{{Name: "dish", Address: "192.168.100.1:0"}}
	if err := badDish.Validate(); err == nil {
		t.Fatal("starlink port 0 accepted")
	}
	badCheck := cfg
	badCheck.Targets[0].Checks[0].Slow = &Threshold{Warn: 1, Critical: 60001}
	if err := badCheck.Validate(); err == nil {
		t.Fatal("slow 60001 accepted")
	}
	badCheck = cfg
	badCheck.Targets[0].Checks[0].CertDays = &CertDays{Warn: 3651, Critical: 1}
	if err := badCheck.Validate(); err == nil {
		t.Fatal("certDays 3651 accepted")
	}
	badCheck = cfg
	badCheck.Targets[0].Checks[0].URL = "http://999.1.1.1/"
	if err := badCheck.Validate(); err == nil {
		t.Fatal("http url invalid IP accepted")
	}
}

func TestValidTargetNameAndSSHUser(t *testing.T) {
	if err := ValidTargetName("gw-1.example"); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"", "has space", "slash/name", strings.Repeat("a", 129)} {
		if err := ValidTargetName(name); err == nil {
			t.Errorf("ValidTargetName(%q) succeeded", name)
		}
	}
	if err := ValidSSHUser("barnacle"); err != nil {
		t.Fatal(err)
	}
	if err := ValidSSHUser(`DOMAIN\user`); err != nil {
		t.Fatal(err)
	}
	for _, user := range []string{"", "has space", "bad..user", strings.Repeat("a", 65)} {
		if err := ValidSSHUser(user); err == nil {
			t.Errorf("ValidSSHUser(%q) succeeded", user)
		}
	}
}

func TestPollIntervalBurstAndReceivers(t *testing.T) {
	cfg := Default()
	d, err := cfg.PollInterval()
	if err != nil || d != 30*time.Second {
		t.Fatalf("PollInterval = %s %v", d, err)
	}
	cfg.Interval = "nope"
	if _, err := cfg.PollInterval(); err == nil {
		t.Fatal("bad interval accepted")
	}
	count, period, timeout, err := cfg.Ping.Burst()
	if err != nil || count != DefaultPingCount || period != 200*time.Millisecond || timeout != 500*time.Millisecond {
		t.Fatalf("Burst = %d %s %s %v", count, period, timeout, err)
	}
	cfg.Ping.Period = "nope"
	if _, _, _, err := cfg.Ping.Burst(); err == nil {
		t.Fatal("bad ping period accepted")
	}
	cfg.Ping.Period = DefaultPingPeriod
	cfg.Ping.Timeout = "nope"
	if _, _, _, err := cfg.Ping.Burst(); err == nil {
		t.Fatal("bad ping timeout accepted")
	}
	on := Default()
	if !on.Syslog.On() {
		t.Fatal("default syslog should be on")
	}
	if on.Traps.On() {
		t.Fatal("default traps should be off")
	}
	off := Syslog{}
	if off.On() {
		t.Fatal("nil enabled counted as on")
	}
	if Default().HasInlinePrivateKey() {
		t.Fatal("default config reported an inline key")
	}
	inline := Default()
	inline.KeyStore.Keys = []KeyRef{{ID: "pi", PrivateKey: "pem"}}
	if !inline.HasInlinePrivateKey() {
		t.Fatal("inline key was missed")
	}
	if err := Default().Validate(); err != nil {
		t.Fatal(err)
	}
}

func mustTestPEM(t *testing.T) string {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "test")
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(block))
}
