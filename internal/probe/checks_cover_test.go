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
	"time"

	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/parse"
	"github.com/seanmcadam/barnacle/internal/probe"
	pfake "github.com/seanmcadam/barnacle/internal/probe/fake"
)

func TestDeviceFamilyChecks(t *testing.T) {
	linuxOIDs := map[string]probe.SNMPValue{
		"1.3.6.1.2.1.25.1.1.0":     {Uint: 100, OK: true},
		"1.3.6.1.2.1.1.3.0":        {Text: "up 3 days", OK: true, IsText: true},
		"1.3.6.1.2.1.25.3.3.1.2.1": {Uint: 4, OK: true},
	}
	genericOIDs := map[string]probe.SNMPValue{
		"1.3.6.1.2.1.1.3.0":           {Uint: 200, OK: true},
		"1.3.6.1.2.1.47.1.1.1.1.13.1": {Uint: 42, OK: true},
		"1.3.6.1.2.1.47.1.1.1.1.11.1": {Text: "SER123", OK: true, IsText: true},
	}

	cases := []struct {
		name    string
		agent   probe.SNMPFacts
		oids    map[string]probe.SNMPValue
		tcp     map[int]bool
		pages   map[string]probe.HTTPFacts
		vendor  string
		family  string
		fact    string
		value   string
		ident   string
		wantWeb bool
	}{
		{
			name: "mikrotik",
			agent: probe.SNMPFacts{
				SysDescr: "RouterOS RB750Gr3", SysObjectID: "1.3.6.1.4.1.14988.1",
				Port: 161, Version: config.SNMPV2c, Community: "public",
			},
			oids: map[string]probe.SNMPValue{
				"1.3.6.1.4.1.14988.1.1.4.4.0":  {Text: "7.16", OK: true, IsText: true},
				"1.3.6.1.4.1.14988.1.1.7.3.0":  {Text: "HF123", OK: true, IsText: true},
				"1.3.6.1.4.1.14988.1.1.3.10.0": {Uint: 41, OK: true},
			},
			vendor: "MikroTik", family: "mikrotik", fact: "firmware", value: "7.16",
		},
		{
			name: "ubiquiti",
			agent: probe.SNMPFacts{
				SysDescr: "Ubiquiti EdgeRouter", SysObjectID: "1.3.6.1.4.1.41112.1",
				Port: 161, Version: config.SNMPV2c, Community: "public",
			},
			oids: map[string]probe.SNMPValue{
				"1.3.6.1.2.1.47.1.1.1.1.13.1": {Text: "ER-X", OK: true, IsText: true},
			},
			tcp: map[int]bool{80: true},
			pages: map[string]probe.HTTPFacts{
				"http://192.0.2.10/": {Status: 200, Server: "lighttpd", Title: "EdgeOS"},
			},
			vendor: "Ubiquiti", family: "ubiquiti", fact: "model", value: "ER-X", wantWeb: true,
		},
		{
			name: "qnap",
			agent: probe.SNMPFacts{
				SysDescr: "QNAP TS-251", SysObjectID: "1.3.6.1.4.1.24681.1",
				Port: 161, Version: config.SNMPV2c, Community: "public",
			},
			oids: genericOIDs, vendor: "QNAP", family: "snmp", fact: "serial", value: "SER123",
		},
		{
			name: "aruba",
			agent: probe.SNMPFacts{
				SysDescr: "Aruba ArubaOS-Switch", SysObjectID: "1.3.6.1.4.1.14823.1",
				Port: 161, Version: config.SNMPV2c, Community: "public",
			},
			oids: genericOIDs, vendor: "Aruba", family: "snmp", fact: "model", value: "42",
		},
		{
			name: "hp",
			agent: probe.SNMPFacts{
				SysDescr: "HP ProCurve Switch", SysObjectID: "1.3.6.1.4.1.11.2.3.7.11",
				Port: 161, Version: config.SNMPV2c, Community: "public",
			},
			oids: genericOIDs, vendor: "HP", family: "snmp", fact: "serial", value: "SER123",
		},
		{
			name: "netgear",
			agent: probe.SNMPFacts{
				SysDescr: "Netgear GS308 switch", SysObjectID: "1.3.6.1.4.1.4526.1",
				Port: 161, Version: config.SNMPV2c, Community: "public",
			},
			oids: genericOIDs, vendor: "Netgear", family: "snmp", fact: "serial", value: "SER123",
		},
		{
			name: "fortinet",
			agent: probe.SNMPFacts{
				SysDescr: "FortiGate-60F", SysObjectID: "1.3.6.1.4.1.12356.1",
				Port: 161, Version: config.SNMPV2c, Community: "public",
			},
			oids: genericOIDs, vendor: "Fortinet", family: "snmp", fact: "serial", value: "SER123",
		},
		{
			name: "palo alto",
			agent: probe.SNMPFacts{
				SysDescr: "Palo Alto Networks PA-220", SysObjectID: "1.3.6.1.4.1.25461.1",
				Port: 161, Version: config.SNMPV2c, Community: "public",
			},
			oids: genericOIDs, vendor: "Palo Alto", family: "snmp", fact: "serial", value: "SER123",
		},
		{
			name: "pfsense",
			agent: probe.SNMPFacts{
				SysDescr: "pfSense 2.7.2", Port: 161, Version: config.SNMPV2c, Community: "public",
			},
			oids: linuxOIDs,
			tcp:  map[int]bool{443: true},
			pages: map[string]probe.HTTPFacts{
				"https://192.0.2.10/": {Status: 200, Title: "pfSense", CertOK: true, CertDays: 12},
			},
			vendor: "Netgate", family: "pfsense", fact: "hrProcessorLoad", value: "4", wantWeb: true,
		},
		{
			name: "opnsense",
			agent: probe.SNMPFacts{
				SysDescr: "OPNsense 24.7", Port: 161, Version: config.SNMPV2c, Community: "public",
			},
			oids: linuxOIDs, vendor: "OPNsense", family: "opnsense", fact: "sysUpTime", value: "up 3 days",
		},
		{
			name: "openwrt",
			agent: probe.SNMPFacts{
				SysDescr: "OpenWrt 23.05", Port: 161, Version: config.SNMPV2c, Community: "public",
			},
			oids: genericOIDs, vendor: "OpenWrt", family: "snmp", fact: "serial", value: "SER123",
		},
		{
			name: "freebsd",
			agent: probe.SNMPFacts{
				SysDescr: "FreeBSD nas 14.1", SysObjectID: "1.3.6.1.4.1.2238.1",
				Port: 161, Version: config.SNMPV2c, Community: "public",
			},
			oids: linuxOIDs, vendor: "FreeBSD", family: "freebsd", fact: "hrProcessorLoad", value: "4",
		},
		{
			name: "tplink generic snmp",
			agent: probe.SNMPFacts{
				SysDescr: "TP-Link JetStream", SysObjectID: "1.3.6.1.4.1.11863.1",
				Port: 161, Version: config.SNMPV2c, Community: "public",
			},
			oids: genericOIDs, vendor: "TP-Link", family: "snmp", fact: "serial", value: "SER123",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tr := &pfake.Transport{
				Burst: parse.Burst{Reachable: true, Avg: 3},
				UDP:   map[int]bool{161: true},
				TCP:   tc.tcp,
				Agent: tc.agent,
				OIDs:  tc.oids,
				Pages: tc.pages,
			}
			report := run(t, tr)
			if tc.vendor != "" && report.Identity.Vendor != tc.vendor {
				t.Fatalf("identity %+v", report.Identity)
			}
			if tc.vendor == "" && !report.Identity.Identified() && tc.family != "snmp" {
				t.Fatalf("unidentified %+v", report.Identity)
			}
			check := findCheck(t, report, tc.family)
			if !check.OK || !factHas(check, tc.fact, tc.value) {
				t.Fatalf("%s check %+v", tc.family, check)
			}
			if tc.wantWeb {
				web := findNamedCheck(t, report, "web")
				if !web.OK {
					t.Fatalf("web %+v", web)
				}
			}
		})
	}
}

func TestPiHoleProxmoxAndWebChecks(t *testing.T) {
	t.Run("pihole api summary", func(t *testing.T) {
		tr := &pfake.Transport{
			TCP: map[int]bool{80: true},
			Pages: map[string]probe.HTTPFacts{
				"http://192.0.2.10/":              {Status: 200, Title: "Pi-hole", Server: "lighttpd"},
				"http://192.0.2.10/admin/api.php": {Status: 200, Body: `{"status":"enabled","domains_being_blocked":12,"dns_queries_today":40,"ads_blocked_today":3}`},
			},
		}
		report := run(t, tr)
		if report.Identity.Vendor != "Pi-hole" {
			t.Fatalf("identity %+v", report.Identity)
		}
		check := findCheck(t, report, "pihole")
		if !check.OK || !strings.Contains(check.Detail, "status enabled") {
			t.Fatalf("pihole %+v", check)
		}
	})

	t.Run("pihole keeps observed http facts when the api fails", func(t *testing.T) {
		tr := &pfake.Transport{
			TCP: map[int]bool{80: true},
			Pages: map[string]probe.HTTPFacts{
				"http://192.0.2.10/": {Status: 500, Title: "Pi-hole"},
			},
			HTTPFail: map[string]error{
				"http://192.0.2.10/admin/api.php": errors.New("no api"),
			},
		}
		report := run(t, tr)
		check := findCheck(t, report, "pihole")
		if !check.OK || !factHas(check, "httpTitle", "Pi-hole") {
			t.Fatalf("pihole %+v", check)
		}
	})

	t.Run("proxmox auth and missing version", func(t *testing.T) {
		auth := &pfake.Transport{
			TCP: map[int]bool{8006: true},
			Pages: map[string]probe.HTTPFacts{
				"https://192.0.2.10:8006/":                  {Status: 200, Server: "pve-api-daemon/3.0", Title: "Proxmox VE"},
				"https://192.0.2.10:8006/api2/json/version": {Status: 401},
			},
			HTTPFail: map[string]error{"http://192.0.2.10:8006/": errors.New("http only")},
		}
		report := run(t, auth)
		check := findCheck(t, report, "proxmox")
		if !check.OK || !factHas(check, "api", "auth required") {
			t.Fatalf("auth %+v", check)
		}

		plain := &pfake.Transport{
			TCP: map[int]bool{8006: true},
			Pages: map[string]probe.HTTPFacts{
				"https://192.0.2.10:8006/":                  {Status: 200, Server: "pve-api-daemon/3.0", Title: "Proxmox VE"},
				"https://192.0.2.10:8006/api2/json/version": {Status: 200, Body: `{"data":{}}`},
			},
			HTTPFail: map[string]error{"http://192.0.2.10:8006/": errors.New("http only")},
		}
		plainReport := run(t, plain)
		plainCheck := findCheck(t, plainReport, "proxmox")
		if !plainCheck.OK || !factHas(plainCheck, "api", "status 200") {
			t.Fatalf("plain %+v", plainCheck)
		}
	})

	t.Run("proxmox http failure without observed pages", func(t *testing.T) {
		tr := &pfake.Transport{
			UDP: map[int]bool{161: true},
			Agent: probe.SNMPFacts{
				SysDescr: "Proxmox VE", Port: 161, Version: config.SNMPV2c, Community: "public",
			},
			PageErr: errors.New("dial failed"),
		}
		report := run(t, tr)
		if report.Identity.Vendor != "Proxmox" {
			t.Fatalf("identity %+v", report.Identity)
		}
		check := findCheck(t, report, "proxmox")
		if check.OK || check.Status != "error" {
			t.Fatalf("proxmox %+v", check)
		}
	})

	t.Run("synology web api and auth", func(t *testing.T) {
		ok := &pfake.Transport{
			UDP: map[int]bool{161: true},
			TCP: map[int]bool{5000: true},
			Agent: probe.SNMPFacts{
				SysDescr: "Synology DiskStation DS220+", SysObjectID: "1.3.6.1.4.1.6574.1",
				Port: 161, Version: config.SNMPV2c, Community: "public",
			},
			OIDs: map[string]probe.SNMPValue{
				"1.3.6.1.4.1.6574.1.1.0":   {Uint: 2, OK: true},
				"1.3.6.1.4.1.6574.1.2.0":   {Uint: 38, OK: true},
				"1.3.6.1.4.1.6574.1.5.1.0": {Text: "DS220+", OK: true, IsText: true},
			},
			Pages: map[string]probe.HTTPFacts{
				"http://192.0.2.10:5000/": {Status: 200, Title: "Synology"},
				"http://192.0.2.10:5000/webapi/query.cgi?api=SYNO.API.Info&version=1&method=query&query=SYNO.DSM.Info": {Status: 200, Body: `{"success":true}`},
			},
		}
		report := run(t, ok)
		snmp := findCheck(t, report, "synology")
		if !factHas(snmp, "systemStatus", "failed") {
			t.Fatalf("synology snmp %+v", snmp)
		}
		web := findNamedCheck(t, report, "web")
		if !web.OK || !strings.Contains(web.Detail, "success true") {
			t.Fatalf("synology web %+v", web)
		}

		auth := &pfake.Transport{
			UDP: map[int]bool{161: true},
			Agent: probe.SNMPFacts{
				SysDescr: "Synology DiskStation DS220+",
				Port:     161, Version: config.SNMPV2c, Community: "public",
			},
			Pages: map[string]probe.HTTPFacts{
				"http://192.0.2.10:5000/webapi/query.cgi?api=SYNO.API.Info&version=1&method=query&query=SYNO.DSM.Info": {Status: 403},
			},
		}
		authReport := run(t, auth)
		authWeb := findNamedCheck(t, authReport, "web")
		if !factHas(authWeb, "api", "auth required") {
			t.Fatalf("auth web %+v", authWeb)
		}
	})

	t.Run("apc battery labels and snmp timeout", func(t *testing.T) {
		tr := &pfake.Transport{
			UDP: map[int]bool{161: true},
			Agent: probe.SNMPFacts{
				SysDescr: "APC Smart-UPS 1500", SysObjectID: "1.3.6.1.4.1.318.1.3.4.5",
				Port: 161, Version: config.SNMPV2c, Community: "public",
			},
			OIDs: map[string]probe.SNMPValue{
				"1.3.6.1.4.1.318.1.1.1.2.1.1.0": {Uint: 1, OK: true},
				"1.3.6.1.4.1.318.1.1.1.2.2.1.0": {Uint: 9, OK: true},
			},
		}
		report := run(t, tr)
		check := findCheck(t, report, "apc")
		if !factHas(check, "batteryStatus", "unknown") {
			t.Fatalf("apc %+v", check)
		}

		low := &pfake.Transport{
			UDP:   tr.UDP,
			Agent: tr.Agent,
			OIDs: map[string]probe.SNMPValue{
				"1.3.6.1.4.1.318.1.1.1.2.1.1.0": {Uint: 3, OK: true},
			},
		}
		lowCheck := findCheck(t, run(t, low), "apc")
		if !factHas(lowCheck, "batteryStatus", "low") {
			t.Fatalf("low %+v", lowCheck)
		}

		other := &pfake.Transport{
			UDP:   tr.UDP,
			Agent: tr.Agent,
			OIDs: map[string]probe.SNMPValue{
				"1.3.6.1.4.1.318.1.1.1.2.1.1.0": {Uint: 9, OK: true},
				"1.3.6.1.4.1.6574.1.1.0":        {Uint: 7, OK: true},
			},
		}
		otherCheck := findCheck(t, run(t, other), "apc")
		if !factHas(otherCheck, "batteryStatus", "9") {
			t.Fatalf("other %+v", otherCheck)
		}

		timed := &pfake.Transport{UDP: tr.UDP, Agent: tr.Agent, GetErr: context.DeadlineExceeded}
		timedCheck := findCheck(t, run(t, timed), "apc")
		if timedCheck.Status != "timeout" {
			t.Fatalf("timeout %+v", timedCheck)
		}
	})
}

func TestStarlinkCheckCacheAndEmptyStatus(t *testing.T) {
	tr := &pfake.Transport{
		Dish:  true,
		Burst: parse.Burst{Reachable: true, Avg: 2},
		DishStatus: probe.StarlinkStatus{
			SoftwareVersion: "2026.12.0", CurrentlyObstructed: true, PopPingDropRate: 0.2, UptimeS: 5,
		},
	}
	report, err := probe.Run(context.Background(), probe.Options{
		Host: "192.168.100.1", Transport: tr, StarlinkAddr: "192.168.100.1:9200",
	})
	if err != nil {
		t.Fatal(err)
	}
	check := findCheck(t, report, "starlink")
	if !check.OK || !strings.Contains(check.Detail, "obstructed") || !factHas(check, "popPingDrop", "0.2") {
		t.Fatalf("starlink %+v", check)
	}

	empty := &pfake.Transport{Dish: true, DishStatusErr: errors.New("no status")}
	failed, err := probe.Run(context.Background(), probe.Options{Host: "192.168.100.1", Transport: empty})
	if err != nil {
		t.Fatal(err)
	}
	failCheck := findCheck(t, failed, "starlink")
	if failCheck.OK || failCheck.Status != "error" {
		t.Fatalf("failed %+v", failCheck)
	}

	blank := &starlinkBlank{Transport: pfake.Transport{Dish: true}}
	blankReport, err := probe.Run(context.Background(), probe.Options{Host: "192.168.100.1", Transport: blank})
	if err != nil {
		t.Fatal(err)
	}
	blankCheck := findCheck(t, blankReport, "starlink")
	if !blankCheck.OK || !factHas(blankCheck, "obstructed", "false") {
		t.Fatalf("blank %+v", blankCheck)
	}
}

func TestDeviceCheckDeadline(t *testing.T) {
	tr := &pfake.Transport{
		UDP: map[int]bool{161: true},
		Agent: probe.SNMPFacts{
			SysDescr: "Linux host", SysObjectID: "1.3.6.1.4.1.8072.3.2.10",
			Port: 161, Version: config.SNMPV2c, Community: "public",
		},
		OIDs: map[string]probe.SNMPValue{
			"1.3.6.1.2.1.1.3.0": {Uint: 10, OK: true},
		},
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Nanosecond)
	defer cancel()
	<-ctx.Done()
	report, err := probe.Run(context.Background(), probe.Options{
		Host: "192.0.2.10", Transport: tr, Timeout: time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	if report.Identity.Vendor == "" {
		t.Fatalf("identity %+v", report.Identity)
	}
}

func TestAmbiguousAndUnknownIdentity(t *testing.T) {
	unknown := run(t, &pfake.Transport{
		Burst: parse.Burst{Reachable: true, Avg: 5},
		TCP:   map[int]bool{22: true, 80: true},
		Ident: "SSH-2.0-dropbear",
		Pages: map[string]probe.HTTPFacts{
			"http://192.0.2.10/": {Status: 200, Title: "Admin"},
		},
	})
	if unknown.Identity.Identified() {
		t.Fatalf("dropbear identified %+v", unknown.Identity)
	}

	mixed := run(t, &pfake.Transport{
		UDP: map[int]bool{161: true},
		TCP: map[int]bool{80: true},
		Agent: probe.SNMPFacts{
			SysDescr: "Linux raspberrypi", SysObjectID: "1.3.6.1.4.1.8072.3.2.10",
			Port: 161, Version: config.SNMPV2c, Community: "public",
		},
		Pages: map[string]probe.HTTPFacts{
			"http://192.0.2.10/": {Status: 200, Title: "Pi-hole"},
		},
		OIDs: map[string]probe.SNMPValue{
			"1.3.6.1.2.1.1.3.0": {Uint: 8, OK: true},
		},
	})
	if mixed.Identity.Vendor != "Pi-hole" && mixed.Identity.Vendor != "Linux" && mixed.Identity.Vendor != "Net-SNMP" {
		t.Fatalf("mixed %+v", mixed.Identity)
	}
	if mixed.Identity.Vendor == "Pi-hole" {
		findCheck(t, mixed, "pihole")
	}
}

type starlinkBlank struct {
	pfake.Transport
}

func (s *starlinkBlank) StarlinkStatus(context.Context, string) (probe.StarlinkStatus, error) {
	return probe.StarlinkStatus{}, nil
}

func findNamedCheck(t *testing.T, report probe.Report, name string) probe.DeviceCheck {
	t.Helper()
	for _, check := range report.DeviceChecks {
		if check.Name == name {
			return check
		}
	}
	t.Fatalf("missing check %s in %+v", name, report.DeviceChecks)
	return probe.DeviceCheck{}
}
