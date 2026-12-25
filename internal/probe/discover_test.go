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
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/seanmcadam/barnacle/internal/collect/snmp"
	"github.com/seanmcadam/barnacle/internal/collect/ssh/fake"
	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/parse"
	"github.com/seanmcadam/barnacle/internal/probe"
	pfake "github.com/seanmcadam/barnacle/internal/probe/fake"
	gossh "golang.org/x/crypto/ssh"
)

func TestProbeKeepsSavedSSHLogin(t *testing.T) {
	cfg := config.Default()
	cfg.KeyStore.Keys = []config.KeyRef{{ID: "nas-key"}, {ID: "pi"}}
	cfg.Targets = []config.Target{{
		Name:    "nas",
		Address: "192.0.2.40",
		SSH: &config.SSH{
			User:    "admin",
			Port:    2222,
			KeyID:   "nas-key",
			Profile: config.ProfileLinux,
			Timeout: "30s",
			SMART:   &config.SMART{Enabled: true},
		},
	}}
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
	tr := &pfake.Transport{PTR: "nas", TCP: map[int]bool{22: true}, Ident: "SSH-2.0-OpenSSH_9.0"}
	report, err := probe.Run(context.Background(), probe.Options{
		Host: "192.0.2.40", Config: cfg, Transport: tr,
		Runner: &fake.Runner{Key: host.PublicKey(), Out: linuxOut(t)},
		Signer: signer, KeyID: "pi", HostKey: gossh.FingerprintSHA256(host.PublicKey()),
	})
	if err != nil {
		t.Fatal(err)
	}
	sug := find(t, report, "ssh")
	if sug.Target.SSH == nil || sug.Target.SSH.User != "admin" || sug.Target.SSH.Port != 2222 || sug.Target.SSH.KeyID != "nas-key" {
		t.Fatalf("suggestion login %+v", sug.Target.SSH)
	}
	next, err := probe.Merge(cfg, report.Suggestions, []string{"ssh"}, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	assertSSHLogin(t, next)

	bad := sug
	bad.Target.SSH = &config.SSH{
		User: "barnacle", Port: 22, KeyID: "pi", Profile: config.ProfileLinux,
		HostKey: sug.Target.SSH.HostKey,
	}
	held, err := probe.Merge(cfg, []probe.Suggestion{bad}, []string{"ssh"}, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	assertSSHLogin(t, held)
}

func assertSSHLogin(t *testing.T, cfg config.Config) {
	t.Helper()
	if len(cfg.Targets) != 1 || cfg.Targets[0].Name != "nas" || cfg.Targets[0].Address != "192.0.2.40" {
		t.Fatalf("targets %+v", cfg.Targets)
	}
	ssh := cfg.Targets[0].SSH
	if ssh == nil || ssh.User != "admin" || ssh.Port != 2222 || ssh.KeyID != "nas-key" {
		t.Fatalf("login %+v", ssh)
	}
	if ssh.Timeout != "30s" || ssh.SMART == nil || !ssh.SMART.Enabled {
		t.Fatalf("saved ssh fields %+v", ssh)
	}
}

func TestProbeSNMPKeepsIfIndex(t *testing.T) {
	report := runLive(t, "192.0.2.9", config.Config{}, &agentDialer{
		acceptCommunity: "public",
		ifName:          []string{"GigabitEthernet0/1", "Intel(R) I210"},
	})
	sug := find(t, report, "snmp")
	if sug.Target.SNMP == nil || len(sug.Target.SNMP.Interfaces) != 2 {
		t.Fatalf("interfaces %+v", sug.Target.SNMP)
	}
	first, second := sug.Target.SNMP.Interfaces[0], sug.Target.SNMP.Interfaces[1]
	if first.Index != 1 || second.Index != 2 {
		t.Fatalf("indexes %+v", sug.Target.SNMP.Interfaces)
	}
	if first.Name != "GigabitEthernet0/1" {
		t.Fatalf("real ifName rewritten %+v", sug.Target.SNMP.Interfaces)
	}
	if second.Name == "Intel(R) I210" {
		t.Fatalf("unsanitized names %+v", sug.Target.SNMP.Interfaces)
	}
	if second.Label != "Intel(R) I210" {
		t.Fatalf("missing display label %+v", sug.Target.SNMP.Interfaces)
	}
	next, err := probe.Merge(config.Default(), report.Suggestions, []string{"snmp"}, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if next.Targets[0].SNMP.Interfaces[0].Index != 1 || next.Targets[0].SNMP.Interfaces[1].Index != 2 {
		t.Fatalf("saved %+v", next.Targets[0].SNMP.Interfaces)
	}
}

func TestProbeIfDescrFallback(t *testing.T) {
	cases := []struct {
		name      string
		ifNameErr error
		ifName    []string
		want      string
	}{
		{name: "ifName error", ifNameErr: errors.New("ifName unsupported"), want: "wan0"},
		{name: "ifName empty", want: "wan0"},
		{name: "ifName present", ifName: []string{"eth1"}, want: "eth1"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			report := runLive(t, "192.0.2.9", config.Config{}, &agentDialer{
				acceptCommunity: "public",
				ifNameErr:       tc.ifNameErr,
				ifName:          tc.ifName,
				ifDescr:         []string{"wan0"},
			})
			sug := find(t, report, "snmp")
			if sug.Target.SNMP == nil || len(sug.Target.SNMP.Interfaces) != 1 || sug.Target.SNMP.Interfaces[0].Name != tc.want {
				t.Fatalf("interfaces %+v", sug.Target.SNMP)
			}
		})
	}
}

func TestProbeConfiguredCommunityOnNewHost(t *testing.T) {
	cfg := config.Config{Targets: []config.Target{
		{Name: "v3", Address: "192.0.2.8", SNMP: &config.SNMP{Version: config.SNMPV3, User: "alice"}},
		{Name: "switch", Address: "192.0.2.8", SNMP: &config.SNMP{Version: config.SNMPV2c, Community: "s3cret"}},
	}}
	report := runLive(t, "192.0.2.77", cfg, &agentDialer{acceptCommunity: "s3cret", ifName: []string{"eth0"}})
	if !udpLists(report, "161") {
		t.Fatalf("steps %+v", report.Steps)
	}
	sug := find(t, report, "snmp")
	if sug.Target.SNMP == nil || sug.Target.SNMP.Community != "s3cret" {
		t.Fatalf("snmp %+v", sug.Target.SNMP)
	}

	closed := runLive(t, "192.0.2.77", config.Config{}, &agentDialer{acceptCommunity: "s3cret"})
	for _, sug := range closed.Suggestions {
		if sug.Kind == "snmp" {
			t.Fatal("empty config suggested SNMP for a host that rejects public")
		}
	}
	if udpLists(closed, "161") {
		t.Fatal("empty config marked udp 161 open")
	}
}

func TestSNMPCredsPreferMatchingTarget(t *testing.T) {
	d := &agentDialer{}
	cfg := config.Config{
		Targets: []config.Target{
			{Name: "other", Address: "192.0.2.8", SNMP: &config.SNMP{Version: config.SNMPV2c, Community: "warehouse"}},
			{Name: "switch", Address: "192.0.2.77", SNMP: &config.SNMP{Version: config.SNMPV2c, Community: "s3cret"}},
			{Name: "v3", Address: "192.0.2.77", SNMP: &config.SNMP{Version: config.SNMPV3, User: "alice"}},
		},
	}
	_, err := probe.Live{Dialer: d}.SNMP(context.Background(), "192.0.2.77", 161, cfg)
	if err == nil {
		t.Fatal("expected every credential to be rejected")
	}
	got := credLabels(d.snapshot())
	want := []string{"2c/s3cret", "2c/warehouse", "3/alice"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("order %v", got)
	}
}

func TestProbeSSHLoginMatchesAddress(t *testing.T) {
	cfg := config.Default()
	cfg.Targets = []config.Target{{
		Name: "gw", Address: "192.0.2.40",
		SSH: &config.SSH{User: "admin", Port: 2222, KeyID: "edge"},
	}}
	tr := &pfake.Transport{PTR: "unrelated", TCP: map[int]bool{2222: true}, Ident: "SSH-2.0-OpenSSH_9.0"}
	report, err := probe.Run(context.Background(), probe.Options{
		Host: "192.0.2.40", Config: cfg, Transport: tr,
	})
	if err != nil {
		t.Fatal(err)
	}
	sug := find(t, report, "ssh")
	if sug.Target.SSH == nil || sug.Target.SSH.User != "admin" || sug.Target.SSH.Port != 2222 || sug.Target.SSH.KeyID != "edge" {
		t.Fatalf("suggestion login %+v", sug.Target.SSH)
	}
}

func TestSNMPCredsTryV2cBeforeV3(t *testing.T) {
	d := &agentDialer{}
	cfg := config.Config{
		Targets: []config.Target{
			{Name: "a", SNMP: &config.SNMP{Version: config.SNMPV3, User: "alice"}},
			{Name: "b", SNMP: &config.SNMP{Version: config.SNMPV2c, Community: "s3cret"}},
			{Name: "c", SNMP: &config.SNMP{Version: config.SNMPV3, User: "bob"}},
			{Name: "d", SNMP: &config.SNMP{Version: config.SNMPV2c, Community: "warehouse"}},
		},
		Traps: config.Traps{User: "trapper"},
	}
	_, err := probe.Live{Dialer: d}.SNMP(context.Background(), "192.0.2.77", 161, cfg)
	if err == nil {
		t.Fatal("expected every credential to be rejected")
	}
	got := credLabels(d.snapshot())
	want := []string{"2c/s3cret", "2c/warehouse", "3/alice", "3/bob", "3/trapper"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("order %v", got)
	}
}

func TestSNMPV2cIsNotStuckBehindV3(t *testing.T) {
	d := &agentDialer{acceptCommunity: "s3cret", blockV3: true}
	cfg := config.Config{Targets: []config.Target{
		{Name: "a", SNMP: &config.SNMP{Version: config.SNMPV3, User: "alice"}},
		{Name: "b", SNMP: &config.SNMP{Version: config.SNMPV3, User: "bob"}},
		{Name: "c", SNMP: &config.SNMP{Version: config.SNMPV2c, Community: "s3cret"}},
	}}
	ctx, cancel := context.WithTimeout(context.Background(), 350*time.Millisecond)
	defer cancel()
	facts, err := probe.Live{Dialer: d}.SNMP(ctx, "192.0.2.77", 161, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if facts.Community != "s3cret" {
		t.Fatalf("community %q", facts.Community)
	}
	got := d.snapshot()
	if len(got) != 1 || got[0].Version != config.SNMPV2c || got[0].Community != "s3cret" {
		t.Fatalf("attempts %+v", got)
	}
}

func TestProbeIPv6HTTPURL(t *testing.T) {
	tr := &pfake.Transport{TCP: map[int]bool{80: true, 8080: true}}
	report, err := probe.Run(context.Background(), probe.Options{Host: "2001:db8::1", Transport: tr})
	if err != nil {
		t.Fatal(err)
	}
	home := find(t, report, "http-http")
	alt := find(t, report, "http-http-8080")
	if home.Check == nil || home.Check.URL != "http://[2001:db8::1]/" {
		t.Fatalf("url %+v", home.Check)
	}
	if alt.Check == nil || alt.Check.URL != "http://[2001:db8::1]:8080/" {
		t.Fatalf("url %+v", alt.Check)
	}
	next, err := probe.Merge(config.Default(), report.Suggestions, []string{home.ID, alt.ID}, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(next.Checks()) != 2 || next.Checks()[0].URL != "http://[2001:db8::1]/" || next.Checks()[1].URL != "http://[2001:db8::1]:8080/" {
		t.Fatalf("checks %+v", next.Checks())
	}
}

func TestProbeDNSErrorSkipsSuggestion(t *testing.T) {
	tr := &pfake.Transport{TCP: map[int]bool{53: true}, AnswerErr: errors.New("lookup failed")}
	report, err := probe.Run(context.Background(), probe.Options{Host: "192.0.2.53", Transport: tr})
	if err != nil {
		t.Fatal(err)
	}
	for _, sug := range report.Suggestions {
		if sug.Kind == "dns" {
			t.Fatalf("suggestion %+v", sug)
		}
	}
	saw := false
	for _, step := range report.Steps {
		if step.Name == "dns" && step.Err != "" {
			saw = true
		}
	}
	if !saw {
		t.Fatalf("steps %+v", report.Steps)
	}

	ok, err := probe.Run(context.Background(), probe.Options{
		Host: "192.0.2.53", Transport: &pfake.Transport{TCP: map[int]bool{53: true}, Answer: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	find(t, ok, "dns")
}

func runLive(t *testing.T, host string, cfg config.Config, d *agentDialer) probe.Report {
	t.Helper()
	report, err := probe.Run(context.Background(), probe.Options{
		Host: host, Config: cfg, Transport: quietLive{live: probe.Live{Dialer: d}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return report
}

func udpLists(report probe.Report, port string) bool {
	for _, step := range report.Steps {
		if step.Name != "udp" {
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

// quietLive runs SNMP discovery through Live and stubs every other probe step.
type quietLive struct {
	live probe.Live
}

var _ probe.Transport = quietLive{}

func (quietLive) Ping(context.Context, string) (parse.Burst, error) {
	return parse.Burst{}, nil
}

func (quietLive) Reverse(_ context.Context, host string) (string, error) {
	return host, nil
}

func (quietLive) TCPOpen(context.Context, string, int) (bool, error) {
	return false, nil
}

func (q quietLive) UDPOpen(ctx context.Context, host string, port int, cfg config.Config) (bool, error) {
	if port != 161 {
		return false, nil
	}
	return q.live.UDPOpen(ctx, host, port, cfg)
}

func (q quietLive) SNMP(ctx context.Context, host string, port int, cfg config.Config) (probe.SNMPFacts, error) {
	return q.live.SNMP(ctx, host, port, cfg)
}

func (quietLive) Banner(context.Context, string, int) (string, error) {
	return "", nil
}

func (quietLive) HTTP(context.Context, string) (probe.HTTPFacts, error) {
	return probe.HTTPFacts{}, nil
}

func (quietLive) DNS(context.Context, string) (bool, error) {
	return false, nil
}

func (quietLive) Starlink(context.Context, string) (bool, error) {
	return false, nil
}

func (q quietLive) SNMPGet(ctx context.Context, host string, port int, facts probe.SNMPFacts, oids []string) ([]probe.SNMPValue, error) {
	return q.live.SNMPGet(ctx, host, port, facts, oids)
}

func (q quietLive) SNMPCounters(ctx context.Context, host string, port int, facts probe.SNMPFacts, ifaces []snmp.Iface) ([]snmp.IfaceCounters, error) {
	return q.live.SNMPCounters(ctx, host, port, facts, ifaces)
}

func (quietLive) StarlinkStatus(context.Context, string) (probe.StarlinkStatus, error) {
	return probe.StarlinkStatus{}, errors.New("starlink: no dish")
}

// agentDialer is an SNMP agent with one community and scripted interface tables.
type agentDialer struct {
	mu              sync.Mutex
	attempts        []snmp.Target
	acceptCommunity string
	ifNameErr       error
	ifName          []string
	ifDescr         []string
	sysObjectID     string
	blockV3         bool
}

var _ snmp.Dialer = (*agentDialer)(nil)

func (d *agentDialer) Dial(ctx context.Context, target snmp.Target) (snmp.Client, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	d.mu.Lock()
	d.attempts = append(d.attempts, target)
	block := d.blockV3 && target.Version == config.SNMPV3
	accept := target.Version != config.SNMPV3 && target.Community == d.acceptCommunity
	d.mu.Unlock()
	if block {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	if !accept {
		return nil, errors.New("snmp: rejected")
	}
	return &agentClient{d: d}, nil
}

func (d *agentDialer) snapshot() []snmp.Target {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := make([]snmp.Target, len(d.attempts))
	copy(out, d.attempts)
	return out
}

type agentClient struct {
	d *agentDialer
}

func (c *agentClient) Get(ctx context.Context, oids []string) ([]snmp.Var, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	out := make([]snmp.Var, len(oids))
	for i, oid := range oids {
		text := "agent"
		if oid == "1.3.6.1.2.1.1.2.0" && c.d.sysObjectID != "" {
			text = c.d.sysObjectID
		}
		out[i] = snmp.Var{OID: oid, Text: text, OK: true, IsText: true}
	}
	return out, nil
}

func (c *agentClient) Walk(ctx context.Context, oid string) ([]snmp.Var, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	switch oid {
	case snmp.OIDIfName:
		if c.d.ifNameErr != nil {
			return nil, c.d.ifNameErr
		}
		return textVars(oid, c.d.ifName), nil
	case snmp.OIDIfDescr:
		return textVars(oid, c.d.ifDescr), nil
	default:
		return nil, nil
	}
}

func (c *agentClient) Close() error { return nil }

func textVars(base string, names []string) []snmp.Var {
	out := make([]snmp.Var, len(names))
	for i, name := range names {
		out[i] = snmp.Var{
			OID: base + "." + strconv.Itoa(i+1), Text: name, OK: true, IsText: true,
		}
	}
	return out
}

func credLabels(targets []snmp.Target) []string {
	out := make([]string, len(targets))
	for i, target := range targets {
		if target.Version == config.SNMPV3 {
			out[i] = target.Version + "/" + target.User
			continue
		}
		out[i] = target.Version + "/" + target.Community
	}
	return out
}
