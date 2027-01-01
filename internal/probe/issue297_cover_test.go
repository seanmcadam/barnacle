// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package probe

import (
	"context"
	"errors"
	"io"
	"testing"
	"time"

	"github.com/seanmcadam/barnacle/internal/collect/snmp"
	"github.com/seanmcadam/barnacle/internal/collect/ssh"
	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/parse"
	gossh "golang.org/x/crypto/ssh"
)

func TestIssue297ProbeLeftovers(t *testing.T) {
	ctx := context.Background()
	tr := stubTransport{
		oids: map[string]SNMPValue{
			"1.3.6.1.2.1.1.1.0": {OK: true, IsText: true},
		},
		httpErr: errors.New("http down"),
		pages: map[string]HTTPFacts{
			"https://192.0.2.1:8006/api2/json/version": {Err: "closed"},
			"http://192.0.2.1:80/":                     {Err: "bad page"},
			"https://192.0.2.1:80/":                    {Err: "bad page"},
		},
	}

	snmpCheck := snmpFamilyCheck(ctx, Options{Host: "192.0.2.1", Transport: tr}, SNMPFacts{Port: 161}, "linux", []snmpOID{{name: "descr", oid: "1.3.6.1.2.1.1.1.0", kind: "text"}})
	if snmpCheck.OK {
		t.Fatalf("empty snmp value accepted: %+v", snmpCheck)
	}

	canceled, cancel := context.WithCancel(ctx)
	cancel()
	web := webFamilyCheck(canceled, Options{Host: "192.0.2.1", Transport: tr}, "web", []httpHit{{
		name: "http", facts: HTTPFacts{Status: 200},
	}}, []string{"http://192.0.2.1/extra"})
	if !web.OK {
		t.Fatalf("canceled extra http dropped observed facts: %+v", web)
	}

	failing := webFamilyCheck(ctx, Options{Host: "192.0.2.1", Transport: tr}, "web", nil, []string{"http://192.0.2.1/extra"})
	if failing.OK {
		t.Fatalf("failed extra http: %+v", failing)
	}

	pve := proxmoxCheck(ctx, Options{Host: "192.0.2.1", Transport: tr}, nil)
	if pve.OK {
		t.Fatalf("proxmox err facts: %+v", pve)
	}

	if facts := observedHTTPFacts([]httpHit{{name: "http", err: errors.New("dial")}}); len(facts) != 0 {
		t.Fatalf("failed hit kept: %+v", facts)
	}

	if _, _, _, err := (Live{}).snmpClient(ctx, "256.0.0.1", 161, SNMPFacts{}); err == nil {
		t.Fatal("invalid snmp host dialed")
	}

	cfg := config.Default()
	cfg.Targets = []config.Target{{Name: "gw", Address: "gw.example", DownAfter: 1, UpAfter: 1}}
	if idx, ok := findTarget(&cfg, config.Target{Name: "gw", Address: "gw.example"}); !ok || idx != 0 {
		t.Fatalf("name match %d %v", idx, ok)
	}

	if _, err := Merge(config.Config{Clock: "nope"}, nil, nil, nil, false); err == nil {
		t.Fatal("invalid config merged")
	}

	report := Report{}
	facts, ok := report.snmp(ctx, Options{Host: "192.0.2.1", Transport: tr, Config: config.Default()}, true)
	if !ok || facts.Port == 0 {
		t.Fatalf("snmp port fallback: %+v ok=%v", facts, ok)
	}

	deadline, stop := context.WithTimeout(ctx, time.Millisecond)
	defer stop()
	time.Sleep(2 * time.Millisecond)
	_ = report.ssh(deadline, Options{
		Host:      "192.0.2.1",
		Transport: tr,
		Signer:    unusedSigner{},
		Runner:    unusedRunner{},
	}, true)

	httpReport := Report{}
	if hits := httpReport.http(ctx, Options{Host: "192.0.2.1", Transport: tr}, map[int]bool{80: true}); len(hits) == 0 {
		t.Fatal("http hits empty")
	}

	if port := snmpSuggestion("dev", "192.0.2.1", SNMPFacts{}).Target.SNMP.Port; port != config.DefaultSNMPPort {
		t.Fatalf("snmp default port %d", port)
	}
	if port := sshSuggestion("dev", "192.0.2.1", "", "barnacle", 0, "edge").Target.SSH.Port; port != config.DefaultSSHPort {
		t.Fatalf("ssh default port %d", port)
	}

	if _, err := DialStarlink(ctx, "127.0.0.1:1"); err == nil {
		t.Fatal("closed starlink port accepted")
	}
}

type stubTransport struct {
	oids    map[string]SNMPValue
	httpErr error
	pages   map[string]HTTPFacts
}

func (stubTransport) Ping(context.Context, string) (parse.Burst, error) {
	return parse.Burst{}, nil
}
func (stubTransport) Reverse(_ context.Context, host string) (string, error) { return host, nil }
func (stubTransport) TCPOpen(context.Context, string, int) (bool, error)     { return true, nil }
func (stubTransport) UDPOpen(context.Context, string, int, config.Config) (bool, error) {
	return true, nil
}
func (stubTransport) SNMP(context.Context, string, int, config.Config) (SNMPFacts, error) {
	return SNMPFacts{SysDescr: "linux"}, nil
}
func (stubTransport) Banner(context.Context, string, int) (string, error) {
	return "SSH-2.0-OpenSSH", nil
}
func (t stubTransport) HTTP(_ context.Context, rawURL string) (HTTPFacts, error) {
	if t.httpErr != nil {
		return HTTPFacts{}, t.httpErr
	}
	if facts, ok := t.pages[rawURL]; ok {
		return facts, nil
	}
	return HTTPFacts{Status: 200}, nil
}
func (stubTransport) DNS(context.Context, string) (bool, error) { return false, nil }
func (stubTransport) Starlink(context.Context, string) (bool, error) {
	return false, nil
}
func (t stubTransport) SNMPGet(_ context.Context, _ string, _ int, _ SNMPFacts, oids []string) ([]SNMPValue, error) {
	out := make([]SNMPValue, len(oids))
	for i, oid := range oids {
		if v, ok := t.oids[oid]; ok {
			v.OID = oid
			out[i] = v
			continue
		}
		out[i] = SNMPValue{OID: oid}
	}
	return out, nil
}
func (stubTransport) SNMPCounters(context.Context, string, int, SNMPFacts, []snmp.Iface) ([]snmp.IfaceCounters, error) {
	return nil, nil
}
func (stubTransport) StarlinkStatus(context.Context, string) (StarlinkStatus, error) {
	return StarlinkStatus{}, nil
}

type unusedSigner struct{}

func (unusedSigner) PublicKey() gossh.PublicKey { return nil }
func (unusedSigner) Sign(io.Reader, []byte) (*gossh.Signature, error) {
	return nil, errors.New("unused")
}

type unusedRunner struct{}

func (unusedRunner) Run(context.Context, ssh.Dial, []string) (ssh.Result, error) {
	return ssh.Result{}, errors.New("preflight failed")
}
