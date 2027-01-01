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
	"testing"
	"time"

	"github.com/seanmcadam/barnacle/internal/collect/snmp"
	"github.com/seanmcadam/barnacle/internal/collect/ssh"
	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/preflight"
	"github.com/seanmcadam/barnacle/internal/probe"
	pfake "github.com/seanmcadam/barnacle/internal/probe/fake"
	gossh "golang.org/x/crypto/ssh"
)

func TestLiveDefaultDialerDNSAndSNMPLeftovers(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()

	if _, err := (probe.Live{}).SNMP(ctx, "127.0.0.1", 161, config.Config{}); err == nil {
		t.Fatal("default SNMP dialer succeeded against a closed agent")
	}
	if _, err := (probe.Live{}).SNMPGet(ctx, "127.0.0.1", 161, probe.SNMPFacts{Community: "public"}, []string{"1.3.6.1.2.1.1.1.0"}); err == nil {
		t.Fatal("default SNMPGet dialer succeeded")
	}
	if _, err := (probe.Live{}).SNMPCounters(ctx, "127.0.0.1", 161, probe.SNMPFacts{Community: "public"}, []snmp.Iface{{Name: "eth0", Index: 1}}); err == nil {
		t.Fatal("default SNMPCounters dialer succeeded")
	}

	dnsCtx, dnsCancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer dnsCancel()
	if ok, err := (probe.Live{}).DNS(dnsCtx, "127.0.0.1"); err == nil && ok {
		t.Log("default DNS port answered")
	}

	if name, err := (probe.Live{}).Reverse(context.Background(), "gw.example"); err != nil || name != "gw.example" {
		t.Fatalf("non-ip reverse %q %v", name, err)
	}
	if name, err := (probe.Live{}).Reverse(context.Background(), "127.0.0.1"); err != nil {
		t.Logf("loopback PTR: %v", err)
	} else if name == "" {
		t.Fatal("loopback PTR was empty")
	}

	if _, err := (probe.Live{}).SNMPCounters(context.Background(), "127.0.0.1", 161, probe.SNMPFacts{Community: "public"}, []snmp.Iface{{Name: "eth0", Index: 1}}); err == nil {
		t.Fatal("default SNMPCounters dialer succeeded")
	}
	canceled, cancelLive := context.WithCancel(context.Background())
	cancelLive()
	if _, err := (probe.Live{}).Starlink(canceled, "127.0.0.1:1"); err == nil {
		t.Fatal("canceled starlink dial succeeded")
	}

	getErr := probe.Live{Dialer: failGetDialer{}}
	if _, err := getErr.SNMP(context.Background(), "192.0.2.1", 161, config.Config{}); err == nil {
		t.Fatal("SNMP Get error was ignored")
	}
	if _, err := getErr.SNMPGet(context.Background(), "192.0.2.1", 161, probe.SNMPFacts{Community: "public"}, []string{"1.3.6.1.2.1.1.3.0"}); err == nil {
		t.Fatal("SNMPGet Get error was ignored")
	}

	missing := probe.Live{Dialer: missingVarDialer{}}
	facts, err := missing.SNMP(context.Background(), "192.0.2.1", 161, config.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if facts.SysDescr != "" || facts.HostResources {
		t.Fatalf("missing vars filled facts %+v", facts)
	}

	odd := probe.Live{Dialer: oddWalkDialer{}}
	walked, err := odd.SNMP(context.Background(), "192.0.2.1", 161, config.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if len(walked.Interfaces) == 0 {
		t.Fatal("walk leftovers dropped every name")
	}
}

func TestMergeUniqueNamesAndEmptyAddress(t *testing.T) {
	cfg := config.Default()
	cfg.Targets = []config.Target{{Name: "taken", Address: "192.0.2.9"}}
	emptyCheck := probe.Suggestion{
		ID: "http-http", Kind: "http",
		Check: &config.Check{Kind: config.KindHTTP, URL: "http://192.0.2.10/"},
	}
	cfg.Targets = append(cfg.Targets, config.Target{Name: "web", Address: "192.0.2.10"})
	next, err := probe.Merge(cfg, []probe.Suggestion{emptyCheck}, []string{"http-http"}, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(next.Targets[1].Checks) == 0 || next.Targets[1].Checks[0].Name == "" {
		t.Fatalf("empty check name %+v", next.Targets)
	}

	badName := probe.Suggestion{
		ID: "http-http", Kind: "http",
		Check: &config.Check{Name: "bad name", Kind: config.KindHTTP, URL: "http://192.0.2.11/"},
	}
	badCfg := config.Default()
	badCfg.Targets = []config.Target{{Name: "web", Address: "192.0.2.11"}}
	named, err := probe.Merge(badCfg, []probe.Suggestion{badName}, []string{"http-http"}, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if named.Targets[0].Checks[0].Name == "bad name" {
		t.Fatal("invalid check name was kept")
	}

	dots := strings.Repeat(".", 128)
	cfgDots := config.Default()
	cfgDots.Targets = []config.Target{{
		Name: "other", Address: "192.0.2.99",
		Checks: []config.Check{{Name: dots, Kind: config.KindHTTP, URL: "http://192.0.2.99/"}},
	}}
	stem, err := probe.Merge(cfgDots, []probe.Suggestion{{
		ID: "http-http", Kind: "http",
		Check: &config.Check{Name: dots, Kind: config.KindHTTP, URL: "http://192.0.2.12/"},
	}}, []string{"http-http"}, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, target := range stem.Targets {
		for _, check := range target.Checks {
			if check.URL == "http://192.0.2.12/" && check.Name != "" {
				found = true
			}
		}
	}
	if !found {
		t.Fatalf("trimmed stem missing %+v", stem.Checks())
	}

	dnsTh := probe.Suggestion{
		ID: "dns", Kind: "dns",
		Check:     &config.Check{Name: "resolver", Kind: config.KindDNS, Server: "192.0.2.8", Query: "example.com"},
		Threshold: &probe.ThresholdOffer{ID: "dns-threshold"},
	}
	if _, err := probe.Merge(config.Default(), []probe.Suggestion{dnsTh}, []string{"dns"}, []string{"dns-threshold"}, false); err != nil {
		t.Fatal(err)
	}

	failPF := probe.Suggestion{
		ID: "ssh", Kind: "ssh",
		Target:    config.Target{Name: "box", Address: "192.0.2.15", SSH: &config.SSH{User: "barnacle", Port: 22, Profile: config.ProfileLinux}},
		Preflight: &preflight.Report{Checks: []preflight.Check{{Name: "login", Status: preflight.StatusFail, Detail: "denied"}}},
	}
	if _, err := probe.Merge(config.Default(), []probe.Suggestion{failPF}, []string{"ssh"}, nil, false); err == nil {
		t.Fatal("failed preflight merged")
	}

	byName := config.Default()
	byName.Targets = []config.Target{{Name: "core", Address: "192.0.2.16"}}
	merged, err := probe.Merge(byName, []probe.Suggestion{{
		ID: "ping", Kind: "ping", Target: config.Target{Name: "core", Address: "192.0.2.17"},
	}}, []string{"ping"}, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(merged.Targets) != 2 {
		t.Fatalf("literal IP name mismatch should add a target: %+v", merged.Targets)
	}

	kept := probe.FilterHost([]probe.Suggestion{{
		ID: "dns", Check: &config.Check{Kind: config.KindDNS, Server: ""},
	}}, "192.0.2.8")
	if len(kept) != 0 {
		t.Fatalf("empty dns host kept %+v", kept)
	}
	kept = probe.FilterHost([]probe.Suggestion{{
		ID: "other", Check: &config.Check{Kind: "ping"},
	}}, "192.0.2.8")
	if len(kept) != 0 {
		t.Fatalf("unknown check kind kept %+v", kept)
	}
}

func TestScanTimeoutHTTPSAndHTTPErrors(t *testing.T) {
	tr := &pfake.Transport{
		TCP: map[int]bool{22: true, 8443: true, 80: true},
		UDP: map[int]bool{161: true},
		Agent: probe.SNMPFacts{
			SysDescr: "linux", Interfaces: []string{"eth0", "eth1", "eth2", "eth3", "eth4", "eth5", "eth6", "eth7", "eth8"},
			Indexes: []int{1, 2, 3, 4, 5, 6, 7, 8, 9},
		},
		Pages: map[string]probe.HTTPFacts{
			"https://192.0.2.10:8443/": {Status: 200, Title: "alt-tls"},
			"http://192.0.2.10/":       {Err: "truncated", Status: 200},
		},
		HTTPFail: map[string]error{
			"https://192.0.2.10/": errors.New("no tls"),
		},
		Ident: "SSH-2.0-OpenSSH_9.6",
	}
	report, err := probe.Run(context.Background(), probe.Options{
		Host: "192.0.2.10", Transport: tr, Timeout: 1500 * time.Millisecond,
		Signer: testSigner(t), Runner: failRunner{}, Public: "ssh-ed25519 AAAA",
	})
	if err != nil {
		t.Fatal(err)
	}
	found8443 := false
	foundSSH := false
	for _, sug := range report.Suggestions {
		if sug.ID == "http-https-8443" {
			found8443 = true
		}
		if sug.Kind == "ssh" {
			foundSSH = true
			if sug.Blocked == "" {
				t.Fatal("preflight error was not recorded")
			}
		}
	}
	if !found8443 {
		t.Fatalf("https-8443 missing %+v", report.Suggestions)
	}
	if !foundSSH {
		t.Fatal("ssh suggestion missing")
	}

	openPort := &openSNMPTransport{Transport: pfake.Transport{UDP: map[int]bool{161: true}}}
	openReport, err := probe.Run(context.Background(), probe.Options{Host: "192.0.2.10", Transport: openPort})
	if err != nil {
		t.Fatal(err)
	}
	foundSNMP := false
	for _, sug := range openReport.Suggestions {
		if sug.Kind == "snmp" {
			foundSNMP = true
			if sug.Target.SNMP == nil || sug.Target.SNMP.Port != 161 {
				t.Fatalf("open snmp fallback %+v", sug.Target.SNMP)
			}
		}
	}
	if !foundSNMP {
		t.Fatal("open snmp suggestion missing")
	}

	hostScan, err := probe.Run(context.Background(), probe.Options{
		Host: "dish.example", Transport: &pfake.Transport{Dish: true}, StarlinkAddr: "192.168.100.1:9200",
	})
	if err != nil {
		t.Fatal(err)
	}
	if hostScan.Identity.Vendor == "SpaceX" {
		t.Fatalf("hostname dish scan identified as the dish: %+v", hostScan.Identity)
	}

	if _, err := probe.Run(context.Background(), probe.Options{
		Host: "192.0.2.10", Transport: &starStatusTransport{Transport: pfake.Transport{Dish: true}},
	}); err != nil {
		t.Fatal(err)
	}
}

func TestSNMPSuggestionPortAndIfaceCap(t *testing.T) {
	tr := &pfake.Transport{
		UDP: map[int]bool{161: true},
		Agent: probe.SNMPFacts{
			Interfaces: []string{"a", "b", "c", "d", "e", "f", "g", "h", "i"},
			Indexes:    []int{1, 2, 3, 4, 5, 6, 7, 8, 9},
		},
	}
	report, err := probe.Run(context.Background(), probe.Options{Host: "192.0.2.10", Transport: tr})
	if err != nil {
		t.Fatal(err)
	}
	for _, sug := range report.Suggestions {
		if sug.Kind != "snmp" || sug.Target.SNMP == nil {
			continue
		}
		if sug.Target.SNMP.Port != config.DefaultSNMPPort {
			t.Fatalf("port %d", sug.Target.SNMP.Port)
		}
		if len(sug.Target.SNMP.Interfaces) != 8 {
			t.Fatalf("ifaces %d", len(sug.Target.SNMP.Interfaces))
		}
		return
	}
	t.Fatal("snmp suggestion missing")
}

func TestLiveWalkCapFallbackAndBadOID(t *testing.T) {
	names := make([]string, 70)
	for i := range names {
		names[i] = "eth" + strconv.Itoa(i+1)
	}
	facts, err := probe.Live{Dialer: &descrOnlyDialer{names: names}}.SNMP(context.Background(), "192.0.2.1", 161, config.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if len(facts.Interfaces) != 64 {
		t.Fatalf("descr cap %d", len(facts.Interfaces))
	}
}

type failGetDialer struct{}

func (failGetDialer) Dial(context.Context, snmp.Target) (snmp.Client, error) {
	return failGetClient{}, nil
}

type failGetClient struct{}

func (failGetClient) Close() error { return nil }
func (failGetClient) Walk(context.Context, string) ([]snmp.Var, error) {
	return nil, errors.New("walk failed")
}
func (failGetClient) Get(context.Context, []string) ([]snmp.Var, error) {
	return nil, errors.New("get failed")
}

type missingVarDialer struct{}

func (missingVarDialer) Dial(context.Context, snmp.Target) (snmp.Client, error) {
	return missingVarClient{}, nil
}

type missingVarClient struct{}

func (missingVarClient) Close() error { return nil }
func (missingVarClient) Walk(context.Context, string) ([]snmp.Var, error) {
	return nil, nil
}
func (missingVarClient) Get(_ context.Context, oids []string) ([]snmp.Var, error) {
	out := make([]snmp.Var, len(oids))
	for i, oid := range oids {
		out[i] = snmp.Var{OID: oid}
	}
	return out, nil
}

type oddWalkDialer struct{}

func (oddWalkDialer) Dial(context.Context, snmp.Target) (snmp.Client, error) {
	return oddWalkClient{}, nil
}

type oddWalkClient struct{}

func (oddWalkClient) Close() error { return nil }
func (oddWalkClient) Get(_ context.Context, oids []string) ([]snmp.Var, error) {
	out := make([]snmp.Var, len(oids))
	for i, oid := range oids {
		out[i] = snmp.Var{OID: oid, Text: "agent", OK: true, IsText: true}
	}
	return out, nil
}
func (oddWalkClient) Walk(_ context.Context, oid string) ([]snmp.Var, error) {
	return []snmp.Var{
		{OID: oid + ".1", Text: "", OK: true, IsText: true},
		{OID: "1.2.3.4.1", Text: "skip", OK: true, IsText: true},
		{OID: oid + ".", Text: "empty", OK: true, IsText: true},
		{OID: oid + ".1.2", Text: "nested", OK: true, IsText: true},
		{OID: oid + ".x", Text: "nan", OK: true, IsText: true},
		{OID: oid + ".0", Text: "zero", OK: true, IsText: true},
		{OID: oid + ".2", Text: "eth2", OK: true, IsText: true},
		{OID: oid + ".2", Text: "dup", OK: true, IsText: true},
	}, nil
}

type descrOnlyDialer struct{ names []string }

func (d *descrOnlyDialer) Dial(context.Context, snmp.Target) (snmp.Client, error) {
	return &descrOnlyClient{names: d.names}, nil
}

type descrOnlyClient struct{ names []string }

func (c *descrOnlyClient) Close() error { return nil }
func (c *descrOnlyClient) Get(_ context.Context, oids []string) ([]snmp.Var, error) {
	out := make([]snmp.Var, len(oids))
	for i, oid := range oids {
		out[i] = snmp.Var{OID: oid, Text: "agent", OK: true, IsText: true}
	}
	return out, nil
}
func (c *descrOnlyClient) Walk(_ context.Context, oid string) ([]snmp.Var, error) {
	if oid == snmp.OIDIfName {
		return nil, errors.New("ifName missing")
	}
	out := make([]snmp.Var, len(c.names))
	for i, name := range c.names {
		out[i] = snmp.Var{OID: oid + "." + strconv.Itoa(i+1), Text: name, OK: true, IsText: true}
	}
	return out, nil
}

type openSNMPTransport struct{ pfake.Transport }

func (t *openSNMPTransport) SNMP(context.Context, string, int, config.Config) (probe.SNMPFacts, error) {
	return probe.SNMPFacts{}, errors.New("no creds")
}

type starStatusTransport struct{ pfake.Transport }

func (t *starStatusTransport) StarlinkStatus(context.Context, string) (probe.StarlinkStatus, error) {
	return probe.StarlinkStatus{}, nil
}

type failRunner struct{}

func (failRunner) Run(context.Context, ssh.Dial, []string) (ssh.Result, error) {
	return ssh.Result{}, errors.New("preflight down")
}

func testSigner(t *testing.T) gossh.Signer {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := gossh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return signer
}
