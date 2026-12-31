// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package probe_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/parse"
	"github.com/seanmcadam/barnacle/internal/probe"
	pfake "github.com/seanmcadam/barnacle/internal/probe/fake"
)

func TestRunRejectsBadOptions(t *testing.T) {
	if _, err := probe.Run(context.Background(), probe.Options{Host: "192.0.2.10"}); err == nil {
		t.Fatal("nil transport succeeded")
	}
	if _, err := probe.Run(context.Background(), probe.Options{Transport: &pfake.Transport{}}); err == nil {
		t.Fatal("empty host succeeded")
	}
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := probe.Run(canceled, probe.Options{Host: "192.0.2.10", Transport: &pfake.Transport{}}); err == nil {
		t.Fatal("canceled run succeeded")
	}
}

func TestScanStepErrorsAndDNS(t *testing.T) {
	tr := &stepTransport{
		Transport: pfake.Transport{
			TCP:    map[int]bool{22: true, 80: true, 9100: true, 8080: true},
			UDP:    map[int]bool{53: true, 161: true},
			Answer: false,
			Pages: map[string]probe.HTTPFacts{
				"http://192.0.2.10/":             {Status: 200, Err: "truncated"},
				"https://192.0.2.10/":            {Status: 0},
				"http://192.0.2.10:8080/":        {Status: 200, Title: "alt"},
				"http://192.0.2.10:9100/metrics": {Status: 200, Body: "up 1"},
			},
			HTTPFail: map[string]error{
				"https://192.0.2.10:8080/": errors.New("no tls"),
			},
		},
		reverseErr: errors.New("no ptr"),
		pingErr:    errors.New("fping"),
		tcpErr:     map[int]error{443: errors.New("tcp boom")},
		udpErr:     map[int]error{161: errors.New("udp boom")},
		bannerErr:  errors.New("banner eof"),
		snmpErr:    errors.New("snmp down"),
	}
	report, err := probe.Run(context.Background(), probe.Options{Host: "192.0.2.10", Transport: tr})
	if err != nil {
		t.Fatal(err)
	}
	if !stepErr(report, "reverse") || !stepErr(report, "ping") || !stepErr(report, "tcp/443") || !stepErr(report, "udp/161") {
		t.Fatalf("steps %+v", report.Steps)
	}
	if !stepHas(report, "ssh", "port open") || !stepErr(report, "ssh") {
		t.Fatalf("ssh %+v", report.Steps)
	}
	if !stepHas(report, "dns", "no answer") {
		t.Fatalf("dns %+v", report.Steps)
	}
	if !stepHas(report, "http/metrics", "status 200") {
		t.Fatalf("metrics %+v", report.Steps)
	}

	named, err := probe.Run(context.Background(), probe.Options{
		Host: "192.0.2.10",
		Transport: &pfake.Transport{
			PTR:   "bad name!",
			Burst: parse.Burst{Reachable: false},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if named.Device != "bad-name" {
		t.Fatalf("device %q", named.Device)
	}

	longPTR := strings.Repeat("a", 80)
	long, err := probe.Run(context.Background(), probe.Options{
		Host:      "192.0.2.10",
		Transport: &pfake.Transport{PTR: longPTR},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(long.Device) != 64 {
		t.Fatalf("long device %q", long.Device)
	}

	hostName, err := probe.Run(context.Background(), probe.Options{
		Host:      "192.0.2.10",
		Transport: &pfake.Transport{PTR: "host"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if hostName.Device != "device" {
		t.Fatalf("host device %q", hostName.Device)
	}

	windows := run(t, &pfake.Transport{TCP: map[int]bool{22: true}, Ident: "SSH-2.0-OpenSSH_for_Windows_8.1"})
	sug := find(t, windows, "ssh")
	if sug.Target.SSH == nil || sug.Target.SSH.Profile != config.ProfileWindows {
		t.Fatalf("windows %+v", sug.Target.SSH)
	}
	mac := run(t, &pfake.Transport{TCP: map[int]bool{22: true}, Ident: "SSH-2.0-OpenSSH_Darwin"})
	macSug := find(t, mac, "ssh")
	if macSug.Target.SSH == nil || macSug.Target.SSH.Profile != config.ProfileMacOS {
		t.Fatalf("darwin %+v", macSug.Target.SSH)
	}

	closedSNMP := &pfake.Transport{
		AgentErr: errors.New("no agent"),
	}
	cfg := config.Config{Targets: []config.Target{{
		Name: "switch", Address: "192.0.2.10",
		SNMP: &config.SNMP{Port: 1161, Version: config.SNMPV2c, Community: "public"},
	}}}
	closedReport, err := probe.Run(context.Background(), probe.Options{Host: "192.0.2.10", Config: cfg, Transport: closedSNMP})
	if err != nil {
		t.Fatal(err)
	}
	if !stepErr(closedReport, "snmp") {
		t.Fatalf("closed snmp %+v", closedReport.Steps)
	}

	savedSSH := config.Config{Targets: []config.Target{{
		Name: "nas", Address: "192.0.2.10",
		SSH: &config.SSH{User: "admin", Port: 2222, KeyID: "nas"},
	}}}
	sshErr := &stepTransport{
		Transport: pfake.Transport{TCP: map[int]bool{22: false}},
		tcpErr:    map[int]error{2222: errors.New("ssh port")},
	}
	sshReport, err := probe.Run(context.Background(), probe.Options{Host: "192.0.2.10", Config: savedSSH, Transport: sshErr})
	if err != nil {
		t.Fatal(err)
	}
	if !stepErr(sshReport, "ssh") {
		t.Fatalf("ssh port %+v", sshReport.Steps)
	}

	noDish := run(t, &pfake.Transport{Dish: false})
	if !stepHas(noDish, "starlink", "no dish") {
		t.Fatalf("starlink %+v", noDish.Steps)
	}

	fallback := run(t, &pfake.Transport{
		TCP: map[int]bool{80: true},
		Pages: map[string]probe.HTTPFacts{
			"https://192.0.2.10/": {Status: 200, Title: "tls-on-80"},
		},
		HTTPFail: map[string]error{
			"http://192.0.2.10/": errors.New("plain failed"),
		},
	})
	find(t, fallback, "http-https-80")
}

func TestStarlinkScanHostCanonical(t *testing.T) {
	tr := &pfake.Transport{Dish: true, Burst: parse.Burst{Reachable: true, Avg: 1}}
	report, err := probe.Run(context.Background(), probe.Options{
		Host: "192.168.100.1", Transport: tr, StarlinkAddr: "192.168.100.1",
	})
	if err != nil {
		t.Fatal(err)
	}
	if report.Identity.Vendor != "SpaceX" {
		t.Fatalf("identity %+v", report.Identity)
	}
}

type stepTransport struct {
	pfake.Transport
	reverseErr error
	pingErr    error
	tcpErr     map[int]error
	udpErr     map[int]error
	bannerErr  error
	snmpErr    error
}

func (s *stepTransport) Reverse(ctx context.Context, host string) (string, error) {
	if s.reverseErr != nil {
		return "", s.reverseErr
	}
	return s.Transport.Reverse(ctx, host)
}

func (s *stepTransport) Ping(ctx context.Context, host string) (parse.Burst, error) {
	if s.pingErr != nil {
		return parse.Burst{}, s.pingErr
	}
	return s.Transport.Ping(ctx, host)
}

func (s *stepTransport) TCPOpen(ctx context.Context, host string, port int) (bool, error) {
	if err := s.tcpErr[port]; err != nil {
		return false, err
	}
	return s.Transport.TCPOpen(ctx, host, port)
}

func (s *stepTransport) UDPOpen(ctx context.Context, host string, port int, cfg config.Config) (bool, error) {
	if err := s.udpErr[port]; err != nil {
		return false, err
	}
	return s.Transport.UDPOpen(ctx, host, port, cfg)
}

func (s *stepTransport) Banner(ctx context.Context, host string, port int) (string, error) {
	if s.bannerErr != nil {
		return "", s.bannerErr
	}
	return s.Transport.Banner(ctx, host, port)
}

func (s *stepTransport) SNMP(ctx context.Context, host string, port int, cfg config.Config) (probe.SNMPFacts, error) {
	if s.snmpErr != nil {
		return probe.SNMPFacts{}, s.snmpErr
	}
	return s.Transport.SNMP(ctx, host, port, cfg)
}

func stepErr(report probe.Report, name string) bool {
	for _, step := range report.Steps {
		if step.Name == name && step.Err != "" {
			return true
		}
	}
	return false
}
