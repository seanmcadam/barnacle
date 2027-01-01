// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package main

import (
	"bytes"
	"context"
	"errors"
	"log"
	"strings"
	"testing"
	"time"

	"os"

	"github.com/seanmcadam/barnacle/internal/clock"
	"github.com/seanmcadam/barnacle/internal/collect"
	"github.com/seanmcadam/barnacle/internal/collect/ssh"
	sshfake "github.com/seanmcadam/barnacle/internal/collect/ssh/fake"
	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/keystore"
	"github.com/seanmcadam/barnacle/internal/storage/mem"
	"golang.org/x/crypto/bcrypt"
	gossh "golang.org/x/crypto/ssh"
)

func TestPlanCollectorsBuildsConfiguredUnits(t *testing.T) {
	store, err := mem.Open()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	mat, err := keystore.Generate("pi")
	if err != nil {
		t.Fatal(err)
	}
	signer, err := gossh.ParsePrivateKey(mat.PrivatePEM)
	if err != nil {
		t.Fatal(err)
	}
	slots := ssh.NewSlots()
	slots.Put(ssh.Slot{Target: "nas", KeyID: "pi", Signer: signer, Pinned: "pin"})
	off := false
	cfg := config.Default()
	cfg.Interval = "30s"
	cfg.Ping.Count = 1
	cfg.Ping.Period = "50ms"
	cfg.Ping.Timeout = "200ms"
	cfg.Host.Enabled = true
	cfg.Targets = []config.Target{
		{
			Name: "gw", Address: "192.0.2.1", DownAfter: 1, UpAfter: 1,
			Latency:     &config.Threshold{Warn: 10, Critical: 20},
			Loss:        &config.Threshold{Warn: 1, Critical: 5},
			Unreachable: &config.Threshold{Warn: 1, Critical: 1},
			SNMP: &config.SNMP{
				Port: 161, Version: config.SNMPV2c, Community: "public", Timeout: "1s", Retries: 1,
				Interfaces: []config.Interface{{
					Name: "eth0", Index: 1,
					Bandwidth: &config.Threshold{Warn: 1, Critical: 2},
					Errors:    &config.Threshold{Warn: 1, Critical: 2},
				}},
			},
			Checks: []config.Check{
				{Name: "wan-dns", Kind: config.KindDNS, Server: "192.0.2.53", Query: "example.com", Timeout: "1s", DownAfter: 1, UpAfter: 1},
				{
					Name: "admin", Kind: config.KindHTTP, URL: "http://192.0.2.1/admin", Timeout: "1s",
					DownAfter: 1, UpAfter: 1, Slow: &config.Threshold{Warn: 1, Critical: 2},
					CertDays: &config.CertDays{Warn: 14, Critical: 7},
					Match:    &config.Match{Kind: "substring", Expr: "ok"},
				},
				{Name: "live", Kind: config.KindHTTP, URL: "http://192.0.2.1/", Timeout: "1s", Liveness: true, DownAfter: 1, UpAfter: 1},
			},
		},
		{
			Name: "nas", Address: "192.0.2.2", DownAfter: 1, UpAfter: 1,
			SSH: &config.SSH{
				User: "ops", Port: 22, KeyID: "pi", Profile: config.ProfileLinux, Timeout: "1s",
				SMART: &config.SMART{Enabled: true, Interval: "1h", Temperature: &config.Threshold{Warn: 40, Critical: 50}},
			},
		},
		{Name: "off", Address: "192.0.2.9", Disabled: true, DownAfter: 1, UpAfter: 1},
		{Name: "silent", Address: "192.0.2.8", Ping: &off, DownAfter: 1, UpAfter: 1},
	}
	cfg.Starlink = []config.StarlinkDish{{
		Name: "dish", Address: "192.168.100.1:9200", Display: config.DisplayStatus,
		DownAfter: 1, UpAfter: 1, Timeout: "1s",
		StatusInterval: "15s", HistoryInterval: "5m", MapInterval: "1h",
	}}
	clk := clock.NewFake(time.Date(2026, 12, 21, 1, 0, 0, 0, time.UTC))
	interval, cols, policies, n, err := planCollectors(cfg, store, clk, log.New(&bytes.Buffer{}, "", 0), nil, nil, slots, &sshfake.Runner{})
	if err != nil {
		t.Fatal(err)
	}
	if interval != 30*time.Second {
		t.Fatalf("interval %s", interval)
	}
	if n == nil {
		t.Fatal("missing notifier")
	}
	got := map[string]bool{}
	for _, col := range cols {
		got[col.Name()] = true
	}
	for _, name := range []string{"gw", "nas", "wan-dns", "admin", "live", "dish", config.HostName} {
		if !got[name] {
			t.Fatalf("missing collector %s in %v", name, got)
		}
	}
	if got["off"] || got["silent"] {
		t.Fatalf("disabled or silent target was planned: %v", got)
	}
	if len(policies["gw"].Metrics) == 0 {
		t.Fatal("gateway policy has no metrics")
	}
	if policies["admin"].Metrics[0].Name == "" {
		t.Fatal("http check policy missing")
	}
	if _, ok := policies["live"]; !ok {
		t.Fatal("liveness check was not planned")
	}
}

func TestPlanCollectorsRejectsInvalidConfig(t *testing.T) {
	store, err := mem.Open()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	clk := clock.Real{}
	base := func() config.Config {
		cfg := config.Default()
		cfg.Interval = "30s"
		cfg.Ping.Count = 1
		cfg.Ping.Period = "50ms"
		cfg.Ping.Timeout = "200ms"
		return cfg
	}
	cases := []struct {
		name   string
		mut    func(*config.Config)
		slots  *ssh.Slots
		runner ssh.Runner
	}{
		{name: "notifier", mut: func(cfg *config.Config) { cfg.Notifier = "pager" }},
		{name: "interval", mut: func(cfg *config.Config) { cfg.Interval = "nope" }},
		{name: "ping period", mut: func(cfg *config.Config) { cfg.Ping.Period = "nope" }},
		{name: "ping count", mut: func(cfg *config.Config) {
			cfg.Ping.Count = 0
			cfg.Targets = []config.Target{{Name: "gw", Address: "192.0.2.1"}}
		}},
		{name: "snmp timeout", mut: func(cfg *config.Config) {
			cfg.Targets = []config.Target{{
				Name: "sw", Address: "192.0.2.2",
				SNMP: &config.SNMP{Timeout: "nope", Interfaces: []config.Interface{{Name: "eth0"}}},
			}}
		}},
		{name: "snmp interfaces", mut: func(cfg *config.Config) {
			cfg.Targets = []config.Target{{
				Name: "sw", Address: "192.0.2.2",
				SNMP: &config.SNMP{Timeout: "1s"},
			}}
		}},
		{name: "ssh timeout", mut: func(cfg *config.Config) {
			cfg.Targets = []config.Target{{
				Name: "nas", Address: "192.0.2.3",
				SSH: &config.SSH{User: "ops", Timeout: "nope", Profile: config.ProfileLinux},
			}}
		}, slots: ssh.NewSlots(), runner: &sshfake.Runner{}},
		{name: "ssh banner timeout", mut: func(cfg *config.Config) {
			cfg.Targets = []config.Target{{
				Name: "nas", Address: "192.0.2.3",
				SSH: &config.SSH{User: "ops", Timeout: "1s", Profile: config.ProfileLinux, BannerTimeout: "nope"},
			}}
		}, slots: ssh.NewSlots(), runner: &sshfake.Runner{}},
		{name: "ssh slots", mut: func(cfg *config.Config) {
			cfg.Targets = []config.Target{{
				Name: "nas", Address: "192.0.2.3",
				SSH: &config.SSH{User: "ops", Timeout: "1s", Profile: config.ProfileLinux},
			}}
		}},
		{name: "smart interval", mut: func(cfg *config.Config) {
			cfg.Targets = []config.Target{{
				Name: "nas", Address: "192.0.2.3",
				SSH: &config.SSH{
					User: "ops", Timeout: "1s", Profile: config.ProfileLinux,
					SMART: &config.SMART{Enabled: true, Interval: "nope"},
				},
			}}
		}, slots: ssh.NewSlots(), runner: &sshfake.Runner{}},
		{name: "check timeout", mut: func(cfg *config.Config) {
			cfg.Targets = []config.Target{{
				Name: "gw", Address: "192.0.2.1",
				Checks: []config.Check{{Name: "wan", Kind: config.KindDNS, Server: "192.0.2.53", Query: "example.com", Timeout: "nope"}},
			}}
		}},
		{name: "check kind", mut: func(cfg *config.Config) {
			cfg.Targets = []config.Target{{
				Name: "gw", Address: "192.0.2.1",
				Checks: []config.Check{{Name: "odd", Kind: "ftp", Timeout: "1s"}},
			}}
		}},
		{name: "starlink timeout", mut: func(cfg *config.Config) {
			cfg.Starlink = []config.StarlinkDish{{Name: "dish", Timeout: "nope", StatusInterval: "15s", HistoryInterval: "5m", MapInterval: "1h"}}
		}},
		{name: "starlink status", mut: func(cfg *config.Config) {
			cfg.Starlink = []config.StarlinkDish{{Name: "dish", Timeout: "1s", StatusInterval: "nope", HistoryInterval: "5m", MapInterval: "1h"}}
		}},
		{name: "starlink history", mut: func(cfg *config.Config) {
			cfg.Starlink = []config.StarlinkDish{{Name: "dish", Timeout: "1s", StatusInterval: "15s", HistoryInterval: "nope", MapInterval: "1h"}}
		}},
		{name: "starlink map", mut: func(cfg *config.Config) {
			cfg.Starlink = []config.StarlinkDish{{Name: "dish", Timeout: "1s", StatusInterval: "15s", HistoryInterval: "5m", MapInterval: "nope"}}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := base()
			tc.mut(&cfg)
			_, _, _, _, err := planCollectors(cfg, store, clk, nil, nil, nil, tc.slots, tc.runner)
			if err == nil {
				t.Fatal("expected a plan error")
			}
		})
	}
}

func TestBuildSchedulerWithPlanError(t *testing.T) {
	store, err := mem.Open()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	cfg := config.Default()
	cfg.Interval = "nope"
	if _, err := buildSchedulerWith(cfg, store, clock.Real{}, nil, nil, nil, nil, nil); err == nil {
		t.Fatal("expected scheduler plan error")
	}
}

func TestJoinedIdentityAndRecheckLog(t *testing.T) {
	empty := joinCollectors("pc")
	if empty.Identity() != "" {
		t.Fatalf("empty identity %q", empty.Identity())
	}
	ok := collect.Result{Success: true}
	col := joinCollectors("pc", partCollector{name: "ping", result: ok})
	if col.Identity() != "ping" && col.Name() != "pc" {
		t.Fatalf("single part identity %q name %q", col.Identity(), col.Name())
	}
	joinedCol := joinCollectors("pc",
		partCollector{name: "ping", result: ok},
		partCollector{name: "ssh", result: ok},
	)
	if joinedCol.Identity() != "ping" {
		t.Fatalf("joined identity %q", joinedCol.Identity())
	}

	var buf bytes.Buffer
	ran := 0
	re := &recheck{
		name:  "pc",
		inner: partCollector{name: "ssh", result: collect.Result{Success: true, Problem: errors.New("Permission Denied")}},
		log:   log.New(&buf, "", 0),
		run:   func(context.Context) { ran++ },
	}
	if _, err := re.Collect(context.Background()); err != nil {
		t.Fatal(err)
	}
	if ran != 1 {
		t.Fatalf("preflight runs %d", ran)
	}
	if !strings.Contains(buf.String(), "running preflight") {
		t.Fatalf("log %q", buf.String())
	}
}

func TestRunPreflightLogsMissingKeyAndReport(t *testing.T) {
	var buf bytes.Buffer
	logger := log.New(&buf, "", 0)
	target := config.Target{
		Name: "nas", Address: "192.0.2.2",
		SSH: &config.SSH{User: "ops", Port: 22, Profile: config.ProfileLinux, KeyID: "pi"},
	}
	runPreflight(context.Background(), nil, target, ssh.NewSlots(), &sshfake.Runner{})
	runPreflight(context.Background(), logger, config.Target{Name: "plain", Address: "192.0.2.1"}, ssh.NewSlots(), &sshfake.Runner{})
	slots := ssh.NewSlots()
	runPreflight(context.Background(), logger, target, slots, &sshfake.Runner{})
	if !strings.Contains(buf.String(), "key is not loaded") {
		t.Fatalf("log %q", buf.String())
	}

	mat, err := keystore.Generate("pi")
	if err != nil {
		t.Fatal(err)
	}
	signer, err := gossh.ParsePrivateKey(mat.PrivatePEM)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := sshPublic(signer)
	if err != nil || !strings.Contains(pub, "ssh-ed25519") {
		t.Fatalf("public %q %v", pub, err)
	}
	slots.Put(ssh.Slot{Target: "nas", KeyID: "pi", Signer: signer})
	runner := linuxPreflightRunner(t, signer)
	buf.Reset()
	runPreflight(context.Background(), logger, target, slots, runner)
	if strings.Contains(buf.String(), "key is not loaded") {
		t.Fatalf("loaded key still missing: %q", buf.String())
	}

	buf.Reset()
	runPreflight(context.Background(), logger, target, slots, &sshfake.Runner{DialErr: errors.New("dial failed")})
	if buf.Len() == 0 {
		t.Fatal("dial failure was not logged")
	}
}

func TestBuildAuthLocalAndWebErrors(t *testing.T) {
	hash, err := bcrypt.GenerateFromPassword([]byte("secret"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.Auth.Mode = config.AuthLocal
	cfg.Auth.Users = []config.User{{Name: "ada", PasswordHash: string(hash)}}
	authn, login, err := buildAuth(cfg, clock.Real{})
	if err != nil || authn == nil || login == nil {
		t.Fatalf("local auth login %v err %v", login, err)
	}
	cfg.Auth.Users = nil
	if _, _, err := buildAuth(cfg, clock.Real{}); err == nil {
		t.Fatal("local auth accepted no users")
	}

	store, err := mem.Open()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	bad := config.Default()
	bad.Timezone = "Not/AZone"
	if _, err := buildWeb(bad, "", store, clock.Real{}, false, nil, nil, nil); err == nil {
		t.Fatal("buildWeb accepted a bad timezone")
	}
	bad = config.Default()
	bad.Auth.Mode = "oidc"
	if _, err := buildWeb(bad, "", store, clock.Real{}, false, nil, nil, nil); err == nil {
		t.Fatal("buildWeb accepted unknown auth")
	}
}

func TestNamedConfigDirDebugAndReceivers(t *testing.T) {
	t.Setenv("BARNACLE_CONFIGS", "/tmp/named-configs")
	if got := namedConfigDir("/unused/config.json"); got != "/tmp/named-configs" {
		t.Fatalf("named dir %q", got)
	}
	t.Setenv("BARNACLE_CONFIGS", "")
	if got := namedConfigDir("/var/lib/barnacle/config.json"); got == "" {
		t.Fatal("empty named dir")
	}

	t.Setenv("BARNACLE_DEBUG", "1")
	if !debugEnabled() {
		t.Fatal("debug 1")
	}
	t.Setenv("BARNACLE_DEBUG", "true")
	if !debugEnabled() {
		t.Fatal("debug true")
	}
	t.Setenv("BARNACLE_DEBUG", "TRUE")
	if !debugEnabled() {
		t.Fatal("debug TRUE")
	}
	t.Setenv("BARNACLE_DEBUG", "")
	if debugEnabled() {
		t.Fatal("debug off")
	}

	store, err := mem.Open()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	cfg := config.Default()
	on := true
	cfg.Traps.Enabled = &on
	cfg.Traps.Community = "public"
	cfg.Rules = []config.Rule{{Name: "bad", Message: "["}}
	if _, err := buildReceivers(cfg, store, clock.Real{}, nil, nil); err == nil {
		t.Fatal("invalid rule compiled")
	}
	cfg.Rules = nil
	recs, err := buildReceivers(cfg, store, clock.Real{}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 2 {
		t.Fatalf("receivers %d", len(recs))
	}

	cfg.Targets = []config.Target{
		{Name: "off", Address: "192.0.2.9", Disabled: true, SNMP: &config.SNMP{Interfaces: []config.Interface{{Name: "eth0", Index: 1}}}},
		{Name: "plain", Address: "192.0.2.8"},
		{Name: "sw", Address: "192.0.2.2", SNMP: &config.SNMP{Interfaces: []config.Interface{{Name: "eth0", Index: 1}}}},
		{Name: "empty", Address: "192.0.2.3", SNMP: &config.SNMP{}},
	}
	devs := trapDevices(cfg)
	if len(devs) != 1 || devs[0].Name != "sw" || len(devs[0].Ifaces) != 1 {
		t.Fatalf("devices %+v", devs)
	}
}

func TestOpenRuntimeKeysErrors(t *testing.T) {
	dir := t.TempDir()
	path := dir + "/config.json"
	cfg := config.Default()
	if err := os.WriteFile(dir+"/keys", []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := openRuntimeKeys(cfg, path, nil); err == nil {
		t.Fatal("keys file opened as a directory")
	}

	cfg.KeyStore.Mode = config.ModeInline
	cfg.KeyStore.InlineAck = true
	cfg.KeyStore.Keys = []config.KeyRef{{ID: "pi", PrivateKey: "not-a-key"}}
	cfg.Targets = []config.Target{{
		Name: "nas", Address: "192.0.2.2",
		SSH: &config.SSH{User: "ops", KeyID: "pi", Profile: config.ProfileLinux, Timeout: "1s"},
	}}
	if _, _, err := openRuntimeKeys(cfg, path, nil); err == nil {
		t.Fatal("bad inline key was accepted")
	}
}

func linuxPreflightRunner(t *testing.T, signer gossh.Signer) *sshfake.Runner {
	t.Helper()
	sections, err := ssh.PollSections(ssh.ProfileLinux)
	if err != nil {
		t.Fatal(err)
	}
	osCmd, err := ssh.OSCommand(ssh.ProfileLinux)
	if err != nil {
		t.Fatal(err)
	}
	root, err := ssh.RootCommand(ssh.ProfileLinux)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string][]byte{
		osCmd: []byte("Linux\n"),
		root:  []byte("1000\n"),
	}
	bodies := map[string][]byte{
		"loadavg": []byte("0.1 0.2 0.3 1/2 3\n"),
		"stat":    []byte("cpu  1 0 1 10 0 0 0 0\n"),
		"meminfo": []byte("MemTotal: 1000 kB\nMemAvailable: 400 kB\n"),
		"netdev":  []byte("eth0: 1 0 0 0 0 0 0 0 1 0 0 0 0 0 0 0\n"),
		"df":      []byte("Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/sda1 100 40 50 45% /\n"),
	}
	for _, section := range sections {
		out[section.Command] = bodies[section.Name]
	}
	return &sshfake.Runner{Key: signer.PublicKey(), Out: out}
}
