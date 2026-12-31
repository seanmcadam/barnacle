// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package probe

import (
	"context"
	"testing"
	"time"

	"github.com/seanmcadam/barnacle/internal/collect/snmp"
	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/parse"
)

func TestCheckFamiliesAndFormat(t *testing.T) {
	if got := checkFamilies(parse.DeviceIdentity{}, false); got != nil {
		t.Fatalf("unidentified %v", got)
	}
	if got := checkFamilies(parse.DeviceIdentity{Vendor: "SpaceX"}, false); len(got) != 1 || got[0] != "starlink" {
		t.Fatalf("spacex %v", got)
	}
	if got := checkFamilies(parse.DeviceIdentity{Vendor: "Ubuntu"}, false); len(got) != 1 || got[0] != "linux" {
		t.Fatalf("ubuntu %v", got)
	}
	if got := checkFamilies(parse.DeviceIdentity{Vendor: "Debian"}, false); len(got) != 1 || got[0] != "linux" {
		t.Fatalf("debian %v", got)
	}

	if got := formatSNMP(snmpOID{kind: "text"}, SNMPValue{OK: true, Uint: 7}); got != "7" {
		t.Fatalf("text uint %q", got)
	}
	if got := formatSNMP(snmpOID{kind: "text"}, SNMPValue{}); got != "" {
		t.Fatalf("empty text %q", got)
	}
	if got := formatSNMP(snmpOID{kind: "load"}, SNMPValue{IsText: true, Text: "0.2"}); got != "0.2" {
		t.Fatalf("load text %q", got)
	}
	if got := formatSNMP(snmpOID{kind: "syno-status"}, SNMPValue{Uint: 7}); got != "7" {
		t.Fatalf("syno %q", got)
	}
	if got := replaceURLPath("not-a-url", "/x"); got != "not-a-url" {
		t.Fatalf("replace %q", got)
	}
	if got := proxmoxVersion("not-json"); got != "" {
		t.Fatalf("bad json %q", got)
	}
	if got := proxmoxVersion(`{"data":{"version":"8.2"}}`); got != "8.2" {
		t.Fatalf("version %q", got)
	}
	if got := piholeSummary("nope"); got != "" {
		t.Fatalf("pihole %q", got)
	}
	if got := jsonSummary(""); got != "" {
		t.Fatalf("empty summary %q", got)
	}
	if got := jsonSummary("plain"); got != "" {
		t.Fatalf("plain %q", got)
	}
	if got := jsonSummary("{"); got != "" {
		t.Fatalf("broken %q", got)
	}
	if got := jsonSummary(`{"ok":true}`); got != "" {
		t.Fatalf("no success %q", got)
	}
	if snmpCheckPort(SNMPFacts{}) != 161 {
		t.Fatal("default snmp port")
	}

	ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	cctx, stop := checkContext(ctx)
	defer stop()
	if cctx.Err() == nil {
		deadline, ok := cctx.Deadline()
		if !ok || time.Until(deadline) > time.Second {
			t.Fatalf("expired parent still open %v", cctx.Err())
		}
	}
	timed := timedCheck(DeviceCheck{Name: "snmp"}, nil)
	if timed.Status != "timeout" || timed.Err != "" {
		t.Fatalf("timed %+v", timed)
	}
	failed := failCheck(DeviceCheck{Name: "snmp"}, context.Canceled)
	if failed.Status != "timeout" {
		t.Fatalf("cancel %+v", failed)
	}

	report := Report{Identity: parse.DeviceIdentity{Vendor: "SpaceX", Model: "Starlink", Type: "satellite"}}
	tr := &statusTransport{status: StarlinkStatus{State: "CONNECTED"}}
	cache := starlinkCache{}
	opt := Options{Host: "192.168.100.1", Transport: tr}
	first := report.starlinkCheck(context.Background(), opt, &cache)
	second := report.starlinkCheck(context.Background(), opt, &cache)
	if !first.OK || !second.OK || tr.calls != 1 {
		t.Fatalf("cache first=%+v second=%+v calls=%d", first, second, tr.calls)
	}
	if starlinkCheckAddr(Options{Host: "192.0.2.10"}) != "192.0.2.10:9200" {
		t.Fatalf("lan addr %s", starlinkCheckAddr(Options{Host: "192.0.2.10"}))
	}
	if starlinkCheckAddr(Options{Host: "192.168.100.1"}) != StarlinkAddr {
		t.Fatalf("dish addr %s", starlinkCheckAddr(Options{Host: "192.168.100.1"}))
	}

	canceled, stop2 := context.WithCancel(context.Background())
	stop2()
	check := report.starlinkCheck(canceled, opt, &starlinkCache{})
	if check.Status != "timeout" {
		t.Fatalf("canceled starlink %+v", check)
	}

	pi := piholeCheck(canceled, Options{Host: "192.0.2.10", Transport: tr}, nil)
	if pi.Status != "timeout" {
		t.Fatalf("canceled pihole %+v", pi)
	}
	unsupported := piholeCheck(context.Background(), Options{Host: "192.0.2.10", Transport: tr}, nil)
	if unsupported.Status != "unsupported" {
		t.Fatalf("empty pihole %+v", unsupported)
	}
	pve := proxmoxCheck(canceled, Options{Host: "192.0.2.10", Transport: tr}, nil)
	if pve.Status != "timeout" {
		t.Fatalf("canceled proxmox %+v", pve)
	}
	web := webFamilyCheck(canceled, Options{Host: "192.0.2.10", Transport: tr}, "synology", nil, []string{"http://192.0.2.10:5000/"})
	if web.Status != "timeout" {
		t.Fatalf("canceled web %+v", web)
	}
	snmp := snmpFamilyCheck(canceled, Options{Host: "192.0.2.10", Transport: tr}, SNMPFacts{}, "linux", linuxOIDs())
	if snmp.Status != "timeout" {
		t.Fatalf("canceled snmp %+v", snmp)
	}

	compact := compactChecks([]DeviceCheck{{}, {Name: "web", Family: "synology"}})
	if len(compact) != 1 || compact[0].Name != "web" {
		t.Fatalf("compact %+v", compact)
	}

	hits := []httpHit{{url: "http://192.0.2.10/", port: 80, facts: HTTPFacts{Status: 200}}}
	if got := firstHTTPURL(hits, 8006, "/api"); got != "http://192.0.2.10/api" {
		t.Fatalf("fallback url %q", got)
	}
	if got := synologyPaths("192.0.2.10", nil); len(got) != 1 || got[0] == "" {
		t.Fatalf("synology paths %v", got)
	}

	dst := config.Target{}
	mergeSSH(&dst, &config.SSH{User: "barnacle", Port: 22, KeyID: "pi", Profile: config.ProfileLinux, HostKey: "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"})
	if dst.SSH == nil || dst.SSH.User != "barnacle" {
		t.Fatalf("new ssh %+v", dst.SSH)
	}
	kept := config.Target{SSH: &config.SSH{}}
	mergeSSH(&kept, &config.SSH{User: "barnacle", Port: 22, KeyID: "pi", Profile: config.ProfileLinux, HostKey: "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"})
	if kept.SSH.User != "barnacle" || kept.SSH.Port != 22 || kept.SSH.KeyID != "pi" || kept.SSH.Profile != config.ProfileLinux {
		t.Fatalf("filled ssh %+v", kept.SSH)
	}
}

type statusTransport struct {
	status StarlinkStatus
	calls  int
}

func (s *statusTransport) Ping(context.Context, string) (parse.Burst, error) {
	return parse.Burst{}, nil
}
func (s *statusTransport) Reverse(_ context.Context, host string) (string, error) {
	return host, nil
}
func (s *statusTransport) TCPOpen(context.Context, string, int) (bool, error) {
	return false, nil
}
func (s *statusTransport) UDPOpen(context.Context, string, int, config.Config) (bool, error) {
	return false, nil
}
func (s *statusTransport) SNMP(context.Context, string, int, config.Config) (SNMPFacts, error) {
	return SNMPFacts{}, nil
}
func (s *statusTransport) Banner(context.Context, string, int) (string, error) {
	return "", nil
}
func (s *statusTransport) HTTP(context.Context, string) (HTTPFacts, error) {
	return HTTPFacts{}, nil
}
func (s *statusTransport) DNS(context.Context, string) (bool, error) { return false, nil }
func (s *statusTransport) Starlink(context.Context, string) (bool, error) {
	return false, nil
}
func (s *statusTransport) SNMPGet(context.Context, string, int, SNMPFacts, []string) ([]SNMPValue, error) {
	return nil, nil
}
func (s *statusTransport) SNMPCounters(context.Context, string, int, SNMPFacts, []snmp.Iface) ([]snmp.IfaceCounters, error) {
	return nil, nil
}
func (s *statusTransport) StarlinkStatus(context.Context, string) (StarlinkStatus, error) {
	s.calls++
	return s.status, nil
}
