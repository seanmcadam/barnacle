// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package probe_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/seanmcadam/barnacle/internal/clock"
	"github.com/seanmcadam/barnacle/internal/collect/ssh"
	"github.com/seanmcadam/barnacle/internal/collect/ssh/fake"
	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/parse"
	"github.com/seanmcadam/barnacle/internal/probe"
	pfake "github.com/seanmcadam/barnacle/internal/probe/fake"
	gossh "golang.org/x/crypto/ssh"
)

func TestProbe(t *testing.T) {
	t.Run("probe: an open alternate web port is reported", func(t *testing.T) {
		tr := &pfake.Transport{
			TCP: map[int]bool{8000: true, 8006: true},
			Pages: map[string]probe.HTTPFacts{
				"http://192.0.2.10:8000/":  {Status: 200, Server: "lab", Title: "Admin"},
				"https://192.0.2.10:8006/": {Status: 200, Server: "pve", Title: "Proxmox", CertOK: true, CertDays: 20},
			},
			HTTPFail: map[string]error{
				"https://192.0.2.10:8000/": errors.New("http: server gave HTTP response to HTTPS client"),
				"http://192.0.2.10:8006/":  errors.New("malformed HTTP response"),
			},
		}
		report := run(t, tr)
		if !tcpLists(report, "8000") || !tcpLists(report, "8006") {
			t.Fatalf("tcp step %+v", report.Steps)
		}
		alt := find(t, report, "http-http-8000")
		if alt.Check == nil || alt.Check.URL != "http://192.0.2.10:8000/" {
			t.Fatalf("alternate %+v", alt)
		}
		tls := find(t, report, "http-https-8006")
		if tls.Check == nil || tls.Check.URL != "https://192.0.2.10:8006/" {
			t.Fatalf("tls alternate %+v", tls)
		}
		if !strings.Contains(tls.Detail, "certificate") {
			t.Fatalf("tls detail %q", tls.Detail)
		}
		if !stepHas(report, "http/http-8000", "status 200") || !stepHas(report, "http/http-8000", "server lab") || !stepHas(report, "http/http-8000", "title Admin") {
			t.Fatalf("http 8000 step %+v", report.Steps)
		}
		if !stepHas(report, "http/https-8006", "cert 20 days") {
			t.Fatalf("https 8006 step %+v", report.Steps)
		}
		if !stepHas(report, "http", "http-8000") || !stepHas(report, "http", "https-8006") {
			t.Fatalf("http summary %+v", report.Steps)
		}
	})

	t.Run("probe: a saved SNMP port is walked when UDP 161 is closed", func(t *testing.T) {
		tr := &pfake.Transport{
			Agent: probe.SNMPFacts{
				SysDescr: "lab switch", Interfaces: []string{"lo"}, Indexes: []int{1},
				Version: config.SNMPV2c, Community: "public",
			},
		}
		cfg := config.Config{Targets: []config.Target{{
			Name: "switch", Address: "192.0.2.10",
			SNMP: &config.SNMP{Port: 1161, Version: config.SNMPV2c, Community: "public"},
		}}}
		report, err := probe.Run(context.Background(), probe.Options{
			Host: "192.0.2.10", Config: cfg, Transport: tr,
		})
		if err != nil {
			t.Fatal(err)
		}
		if stepHas(report, "snmp", "port closed") {
			t.Fatalf("saved port 1161 was skipped because UDP 161 was closed: %+v", report.Steps)
		}
		if !stepHas(report, "snmp", "1 interfaces") || !stepHas(report, "snmp", "lo") {
			t.Fatalf("snmp step %+v", report.Steps)
		}
		if len(tr.SNMPPorts) == 0 || tr.SNMPPorts[0] != 1161 {
			t.Fatalf("snmp ports %v, want 1161", tr.SNMPPorts)
		}
	})

	t.Run("probe: SNMP ifTable walk lists discovered interfaces", func(t *testing.T) {
		report := runLive(t, "192.0.2.9", config.Config{}, &agentDialer{
			acceptCommunity: "public",
			ifName:          []string{"GigabitEthernet1/0/1", "GigabitEthernet1/0/2"},
			sysObjectID:     "1.3.6.1.4.1.9.1.516",
		})
		if !stepHas(report, "snmp", "2 interfaces") || !stepHas(report, "snmp", "GigabitEthernet1/0/1") || !stepHas(report, "snmp", "GigabitEthernet1/0/2") {
			t.Fatalf("snmp step %+v", report.Steps)
		}
		if !stepHas(report, "snmp", "1.3.6.1.4.1.9.1.516") {
			t.Fatalf("sysObjectID missing %+v", report.Steps)
		}
		sug := find(t, report, "snmp")
		if sug.Target.SNMP == nil || len(sug.Target.SNMP.Interfaces) != 2 || sug.Target.SNMP.Interfaces[0].Name != "GigabitEthernet1/0/1" {
			t.Fatalf("interfaces %+v", sug.Target.SNMP)
		}
	})

	t.Run("probe: SSH banner step runs when port 22 answers", func(t *testing.T) {
		tr := &pfake.Transport{TCP: map[int]bool{22: true}, Ident: "SSH-2.0-OpenSSH_9.6"}
		report := run(t, tr)
		if !stepHas(report, "ssh", "SSH-2.0-OpenSSH_9.6") {
			t.Fatalf("ssh step %+v", report.Steps)
		}
		sug := find(t, report, "ssh")
		if sug.Detail != "SSH-2.0-OpenSSH_9.6" {
			t.Fatalf("banner %+v", sug)
		}
		if sug.Blocked == "" {
			t.Fatal("missing key should still record the banner and block save")
		}

		_, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		signer, err := gossh.NewSignerFromKey(priv)
		if err != nil {
			t.Fatal(err)
		}
		failed, err := probe.Run(context.Background(), probe.Options{
			Host: "192.0.2.10", Transport: tr,
			Runner: &fake.Runner{DialErr: errors.New("auth failed")},
			Signer: signer, KeyID: "pi",
		})
		if err != nil {
			t.Fatal(err)
		}
		if !stepHas(failed, "ssh", "SSH-2.0-OpenSSH_9.6") {
			t.Fatalf("failed auth dropped the banner %+v", failed.Steps)
		}
	})

	t.Run("probe: closed ports do not suggest SSH or SNMP", func(t *testing.T) {
		report := run(t, &pfake.Transport{})
		for _, sug := range report.Suggestions {
			if sug.Kind == "ssh" || sug.Kind == "snmp" {
				t.Fatalf("suggestion %+v", sug)
			}
		}
	})

	t.Run("probe: an open 161 suggests SNMP and a starting threshold checkbox", func(t *testing.T) {
		tr := &pfake.Transport{
			UDP: map[int]bool{161: true},
			Agent: probe.SNMPFacts{
				SysDescr: "test agent", Interfaces: []string{"eth0"},
				Port: 161, Version: config.SNMPV2c, Community: "public",
			},
		}
		report := run(t, tr)
		sug := find(t, report, "snmp")
		if sug.Threshold == nil || sug.Threshold.ID == "" {
			t.Fatalf("threshold %+v", sug.Threshold)
		}
	})

	t.Run("probe: checked suggestions merge into config", func(t *testing.T) {
		tr := &pfake.Transport{
			Burst: parse.Burst{Reachable: true, Avg: 12},
			UDP:   map[int]bool{161: true},
			Agent: probe.SNMPFacts{
				Interfaces: []string{"eth0"}, Port: 161, Version: config.SNMPV2c, Community: "public",
			},
		}
		report := run(t, tr)
		next, err := probe.Merge(config.Default(), report.Suggestions, []string{"ping", "snmp"}, []string{"snmp-threshold"}, false)
		if err != nil {
			t.Fatal(err)
		}
		if len(next.Targets) != 1 || next.Targets[0].SNMP == nil {
			t.Fatalf("%+v", next.Targets)
		}
		bw := next.Targets[0].SNMP.Interfaces[0].Bandwidth
		if bw == nil || bw.Warn == 0 {
			t.Fatal("threshold was not applied")
		}
	})

	t.Run("probe: SNMP names that fail config validation still merge with other checked suggestions", func(t *testing.T) {
		tr := &pfake.Transport{
			Burst: parse.Burst{Reachable: true, Avg: 12},
			UDP:   map[int]bool{161: true},
			Agent: probe.SNMPFacts{
				Interfaces: []string{"GigabitEthernet0/1", "Intel(R) I210", "GigabitEthernet0/1"},
				Port:       161, Version: config.SNMPV2c, Community: "public",
			},
		}
		report := run(t, tr)
		next, err := probe.Merge(config.Default(), report.Suggestions, []string{"ping", "snmp"}, nil, false)
		if err != nil {
			t.Fatal(err)
		}
		if len(next.Targets) != 1 || next.Targets[0].SNMP == nil {
			t.Fatalf("%+v", next.Targets)
		}
		ifaces := next.Targets[0].SNMP.Interfaces
		if len(ifaces) != 3 {
			t.Fatalf("interfaces %+v", ifaces)
		}
		if ifaces[0].Name != "GigabitEthernet0/1" {
			t.Fatalf("real ifName rewritten %+v", ifaces)
		}
		seen := map[string]bool{}
		for _, iface := range ifaces {
			if err := validSavedIface(iface.Name); err != nil {
				t.Fatalf("name %q: %v", iface.Name, err)
			}
			if seen[iface.Name] {
				t.Fatalf("duplicate %q in %+v", iface.Name, ifaces)
			}
			seen[iface.Name] = true
		}
		if ifaces[1].Name == "Intel(R) I210" {
			t.Fatalf("disallowed ifDescr kept %+v", ifaces)
		}
	})

	t.Run("probe: real ifName values are preserved", func(t *testing.T) {
		tr := &pfake.Transport{
			Burst: parse.Burst{Reachable: true, Avg: 12},
			UDP:   map[int]bool{161: true},
			Agent: probe.SNMPFacts{
				Interfaces: []string{"GigabitEthernet1/0/1", "ge-0/0/0.0", "vlan:10"},
				Port:       161, Version: config.SNMPV2c, Community: "public",
			},
		}
		report := run(t, tr)
		next, err := probe.Merge(config.Default(), report.Suggestions, []string{"ping", "snmp"}, nil, false)
		if err != nil {
			t.Fatal(err)
		}
		ifaces := next.Targets[0].SNMP.Interfaces
		want := []string{"GigabitEthernet1/0/1", "ge-0/0/0.0", "vlan:10"}
		if len(ifaces) != len(want) {
			t.Fatalf("interfaces %+v", ifaces)
		}
		for i, name := range want {
			if ifaces[i].Name != name {
				t.Fatalf("interfaces %+v", ifaces)
			}
		}
	})

	t.Run("probe: an SSH suggestion includes the 5.5.2 preflight result", func(t *testing.T) {
		report := sshProbe(t, false)
		sug := find(t, report, "ssh")
		if sug.Preflight == nil || len(sug.Preflight.Checks) == 0 {
			t.Fatalf("%+v", sug)
		}
		if sug.Target.SSH == nil || sug.Target.SSH.User != "barnacle" || sug.Target.SSH.Port != config.DefaultSSHPort || sug.Target.SSH.KeyID != "pi" {
			t.Fatalf("login %+v", sug.Target.SSH)
		}
		if sug.Blocked != "" {
			t.Fatal(sug.Blocked)
		}
		next, err := probe.Merge(keyed(t), report.Suggestions, []string{"ssh"}, nil, false)
		if err != nil {
			t.Fatal(err)
		}
		if next.Targets[0].SSH == nil || next.Targets[0].SSH.HostKey == "" {
			t.Fatalf("%+v", next.Targets[0].SSH)
		}
	})

	t.Run("probe: a preflight fail is not saved", func(t *testing.T) {
		report := sshProbe(t, true)
		sug := find(t, report, "ssh")
		if sug.Preflight == nil || sug.Blocked == "" {
			t.Fatalf("%+v", sug)
		}
		if _, err := probe.Merge(keyed(t), report.Suggestions, []string{"ssh"}, nil, true); err == nil {
			t.Fatal("failed preflight was saved")
		}
	})

	t.Run("probe: a second probe inside the rate-limit window is refused", func(t *testing.T) {
		clk := clock.NewFake(time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC))
		lim := probe.NewLimiter(probe.RateWindow, clk)
		if err := lim.Allow("192.0.2.1"); err != nil {
			t.Fatal(err)
		}
		if err := lim.Allow("192.0.2.1"); !errors.Is(err, probe.ErrLimited) {
			t.Fatalf("second %v", err)
		}
		if err := lim.Allow("192.0.2.2"); err != nil {
			t.Fatal(err)
		}
		clk.Advance(probe.RateWindow)
		if err := lim.Allow("192.0.2.1"); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("probe: the Starlink step against a stub gRPC server finishes and records that a dish answered", func(t *testing.T) {
		addr := stubGRPC(t)
		ok, err := probe.DialStarlink(context.Background(), addr)
		if err != nil || !ok {
			t.Fatalf("stub ok=%v err=%v", ok, err)
		}
		tr := &pfake.Transport{Dish: true}
		report, err := probe.Run(context.Background(), probe.Options{
			Host: "192.0.2.10", Transport: tr, StarlinkAddr: addr,
		})
		if err != nil {
			t.Fatal(err)
		}
		sug := find(t, report, "starlink")
		if sug.Title != "Starlink device present" {
			t.Fatalf("%+v", sug)
		}
	})

	t.Run("probe: graph on a ping or starlink suggestion saves avg and loss", func(t *testing.T) {
		tr := &pfake.Transport{
			Burst: parse.Burst{Reachable: true, Avg: 12},
			Dish:  true,
			UDP:   map[int]bool{161: true},
			Agent: probe.SNMPFacts{
				Interfaces: []string{"eth0"}, Port: 161, Version: config.SNMPV2c, Community: "public",
			},
		}
		report, err := probe.Run(context.Background(), probe.Options{Host: "192.0.2.10", Transport: tr})
		if err != nil {
			t.Fatal(err)
		}
		graph := probe.ApplyDisplay(report.Suggestions, map[string]string{
			"ping": config.DisplayGraph, "snmp": config.DisplayGraph, "starlink": config.DisplayGraph,
		})
		for _, sug := range report.Suggestions {
			if sug.Target.Display != "" || len(sug.Target.UplinkMetrics) != 0 {
				t.Fatalf("original mutated %+v", sug.Target)
			}
		}
		next, err := probe.Merge(config.Default(), graph, []string{"ping", "snmp", "starlink"}, nil, false)
		if err != nil {
			t.Fatal(err)
		}
		host := targetNamed(t, next, "192.0.2.10")
		if host.Display != config.DisplayGraph || strings.Join(host.UplinkMetrics, ",") != "avg,loss" || host.SNMP == nil {
			t.Fatalf("host %+v", host)
		}
		dish := targetNamed(t, next, "starlink")
		if dish.Address != "192.168.100.1" || dish.Display != config.DisplayGraph || strings.Join(dish.UplinkMetrics, ",") != "avg,loss" {
			t.Fatalf("dish %+v", dish)
		}
		status := probe.ApplyDisplay(report.Suggestions, map[string]string{
			"ping": config.DisplayStatus, "starlink": config.DisplayStatus,
		})
		held, err := probe.Merge(config.Default(), status, []string{"ping", "starlink"}, nil, false)
		if err != nil {
			t.Fatal(err)
		}
		plain := targetNamed(t, held, "192.0.2.10")
		if plain.Display == config.DisplayGraph || len(plain.UplinkMetrics) != 0 {
			t.Fatalf("status invented metrics %+v", plain)
		}
	})

	t.Run("probe: the Starlink step times out cleanly when nothing listens", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = ln.Close() }()
		go func() {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			_, _ = io.Copy(io.Discard, conn)
			_ = conn.Close()
		}()
		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		defer cancel()
		ok, err := probe.DialStarlink(ctx, ln.Addr().String())
		if ok || err == nil {
			t.Fatalf("ok=%v err=%v", ok, err)
		}
		tr := &pfake.Transport{DishErr: err}
		report, runErr := probe.Run(context.Background(), probe.Options{
			Host: "192.0.2.10", Transport: tr,
		})
		if runErr != nil {
			t.Fatal(runErr)
		}
		for _, sug := range report.Suggestions {
			if sug.Kind == "starlink" {
				t.Fatal("timed out dish was suggested")
			}
		}
		saw := false
		for _, step := range report.Steps {
			if step.Name == "starlink" && step.Err != "" {
				saw = true
			}
		}
		if !saw {
			t.Fatalf("steps %+v", report.Steps)
		}
	})
}

func run(t *testing.T, tr probe.Transport) probe.Report {
	t.Helper()
	report, err := probe.Run(context.Background(), probe.Options{Host: "192.0.2.10", Transport: tr})
	if err != nil {
		t.Fatal(err)
	}
	return report
}

func validSavedIface(name string) error {
	cfg := config.Default()
	cfg.Targets = []config.Target{{
		Name: "sw", Address: "192.0.2.10",
		SNMP: &config.SNMP{
			Version: config.SNMPV2c, Community: "public",
			Interfaces: []config.Interface{{Name: name}},
		},
	}}
	_, err := config.Marshal(cfg)
	return err
}

func targetNamed(t *testing.T, cfg config.Config, name string) config.Target {
	t.Helper()
	for _, target := range cfg.Targets {
		if target.Name == name {
			return target
		}
	}
	t.Fatalf("missing target %s in %+v", name, cfg.Targets)
	return config.Target{}
}

func tcpLists(report probe.Report, port string) bool {
	for _, step := range report.Steps {
		if step.Name != "tcp" {
			continue
		}
		for _, item := range strings.Split(step.Detail, ",") {
			if item == port {
				return true
			}
		}
	}
	return false
}

func stepHas(report probe.Report, name, want string) bool {
	for _, step := range report.Steps {
		if step.Name == name && strings.Contains(step.Detail, want) {
			return true
		}
	}
	return false
}

func find(t *testing.T, report probe.Report, id string) probe.Suggestion {
	t.Helper()
	for _, sug := range report.Suggestions {
		if sug.ID == id {
			return sug
		}
	}
	t.Fatalf("missing %s in %+v", id, report.Suggestions)
	return probe.Suggestion{}
}

func keyed(t *testing.T) config.Config {
	t.Helper()
	cfg := config.Default()
	cfg.KeyStore.Keys = []config.KeyRef{{ID: "pi"}}
	return cfg
}

func sshProbe(t *testing.T, failDF bool) probe.Report {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := gossh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	_, hostPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	host, err := gossh.NewSignerFromKey(hostPriv)
	if err != nil {
		t.Fatal(err)
	}
	out := linuxOut(t)
	if failDF {
		sections, err := ssh.PollSections(ssh.ProfileLinux)
		if err != nil {
			t.Fatal(err)
		}
		for _, section := range sections {
			if section.Name == "df" {
				out[section.Command] = []byte("not df\n")
			}
		}
	}
	tr := &pfake.Transport{TCP: map[int]bool{22: true}, Ident: "SSH-2.0-OpenSSH_9.0"}
	report, err := probe.Run(context.Background(), probe.Options{
		Host: "192.0.2.20", Transport: tr, Runner: &fake.Runner{Key: host.PublicKey(), Out: out},
		Signer: signer, KeyID: "pi", HostKey: gossh.FingerprintSHA256(host.PublicKey()),
	})
	if err != nil {
		t.Fatal(err)
	}
	return report
}

func linuxOut(t *testing.T) map[string][]byte {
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
	bodies := map[string][]byte{
		"loadavg": []byte("0.1 0.2 0.3 1/2 3\n"),
		"stat":    []byte("cpu  1 0 1 10 0 0 0 0\n"),
		"meminfo": []byte("MemTotal: 1000 kB\nMemAvailable: 400 kB\n"),
		"netdev":  []byte("eth0: 1 0 0 0 0 0 0 0 1 0 0 0 0 0 0 0\n"),
		"df":      []byte("Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/sda1 100 40 50 45% /\n"),
	}
	out := map[string][]byte{osCmd: []byte("Linux\n"), root: []byte("1000\n")}
	for _, section := range sections {
		out[section.Command] = bodies[section.Name]
	}
	return out
}

func stubGRPC(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				buf := make([]byte, 24)
				_, _ = io.ReadFull(conn, buf)
				// HTTP/2 SETTINGS, length 0, type 4. A gRPC server sends this
				// immediately after the connection preface.
				_, _ = conn.Write([]byte{0, 0, 0, 4, 0, 0, 0, 0, 0})
			}(conn)
		}
	}()
	return ln.Addr().String()
}
