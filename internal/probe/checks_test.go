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

	"github.com/seanmcadam/barnacle/internal/collect/starlink"
	"github.com/seanmcadam/barnacle/internal/collect/starlink/devicepb"
	starfake "github.com/seanmcadam/barnacle/internal/collect/starlink/fake"
	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/parse"
	"github.com/seanmcadam/barnacle/internal/probe"
	pfake "github.com/seanmcadam/barnacle/internal/probe/fake"
)

func TestDeviceChecks(t *testing.T) {
	t.Run("probe: an identified fixture offers that device's checks", func(t *testing.T) {
		tr := &pfake.Transport{
			Burst: parse.Burst{Reachable: true, Avg: 4},
			UDP:   map[int]bool{161: true},
			Agent: probe.SNMPFacts{
				SysDescr:    "Linux raspberrypi 6.6.0",
				SysObjectID: "1.3.6.1.4.1.8072.3.2.10",
				Port:        161, Version: config.SNMPV2c, Community: "public",
			},
			OIDs: map[string]probe.SNMPValue{
				"1.3.6.1.2.1.25.1.1.0":      {OID: "1.3.6.1.2.1.25.1.1.0", Uint: 12345, OK: true},
				"1.3.6.1.2.1.1.3.0":         {OID: "1.3.6.1.2.1.1.3.0", Uint: 12345, OK: true},
				"1.3.6.1.2.1.25.3.3.1.2.1":  {OID: "1.3.6.1.2.1.25.3.3.1.2.1", Uint: 7, OK: true},
				"1.3.6.1.4.1.2021.10.1.3.1": {OID: "1.3.6.1.4.1.2021.10.1.3.1", Text: "0.15", OK: true, IsText: true},
			},
		}
		report := run(t, tr)
		if report.Identity.Vendor != "Net-SNMP" && report.Identity.Vendor != "Linux" {
			t.Fatalf("identity %+v", report.Identity)
		}
		check := findCheck(t, report, "linux")
		if !check.OK || check.Status != "ok" {
			t.Fatalf("linux check %+v", check)
		}
		if !factHas(check, "hrProcessorLoad", "7") || !factHas(check, "laLoad", "0.15") {
			t.Fatalf("linux facts %+v", check.Facts)
		}
		find(t, report, "ping")
		find(t, report, "snmp")
	})

	t.Run("probe: starlink identified dish records gRPC status facts", func(t *testing.T) {
		tr := &pfake.Transport{
			Dish:  true,
			Burst: parse.Burst{Reachable: true, Avg: 2},
			DishStatus: probe.StarlinkStatus{
				HardwareVersion: "rev3_proto2", SoftwareVersion: "2026.12.0",
				State: "CONNECTED", UptimeS: 99, CurrentlyObstructed: false, FractionObstructed: 0.02,
				PopPingLatencyMs: 32,
			},
		}
		report, err := probe.Run(context.Background(), probe.Options{Host: "192.168.100.1", Transport: tr})
		if err != nil {
			t.Fatal(err)
		}
		if report.Identity.Vendor != "SpaceX" {
			t.Fatalf("identity %+v", report.Identity)
		}
		check := findCheck(t, report, "starlink")
		if !check.OK || !factHas(check, "software", "2026.12.0") || !factHas(check, "hardware", "rev3_proto2") {
			t.Fatalf("starlink check %+v", check)
		}
		if !factHas(check, "state", "CONNECTED") || !strings.Contains(check.Detail, "not obstructed") {
			t.Fatalf("starlink detail %+v", check)
		}
		if tr.StatusCalls != 1 {
			t.Fatalf("status calls %d", tr.StatusCalls)
		}
		find(t, report, "starlink")
	})

	t.Run("probe: synology cisco and apc snmp checks use stub oids", func(t *testing.T) {
		cases := []struct {
			name   string
			agent  probe.SNMPFacts
			oids   map[string]probe.SNMPValue
			family string
			fact   string
			value  string
		}{
			{
				name: "synology",
				agent: probe.SNMPFacts{
					SysDescr: "Synology DiskStation DS220+", SysObjectID: "1.3.6.1.4.1.6574.1",
					Port: 161, Version: config.SNMPV2c, Community: "public",
				},
				oids: map[string]probe.SNMPValue{
					"1.3.6.1.4.1.6574.1.1.0":   {Uint: 1, OK: true},
					"1.3.6.1.4.1.6574.1.5.1.0": {Text: "DS220+", OK: true, IsText: true},
					"1.3.6.1.4.1.6574.1.5.3.0": {Text: "DSM 7.2", OK: true, IsText: true},
				},
				family: "synology", fact: "model", value: "DS220+",
			},
			{
				name: "cisco",
				agent: probe.SNMPFacts{
					SysDescr:    "Cisco IOS Software, C2960 Software (C2960-LANBASEK9-M), Version 15.0(2)SE11",
					SysObjectID: "1.3.6.1.4.1.9.1.516",
					Port:        161, Version: config.SNMPV2c, Community: "public",
				},
				oids: map[string]probe.SNMPValue{
					"1.3.6.1.2.1.1.3.0":               {Uint: 360000, OK: true},
					"1.3.6.1.4.1.9.9.109.1.1.1.1.8.1": {Uint: 11, OK: true},
					"1.3.6.1.2.1.47.1.1.1.1.13.1":     {Text: "C2960", OK: true, IsText: true},
				},
				family: "cisco", fact: "cpu5min", value: "11",
			},
			{
				name: "apc",
				agent: probe.SNMPFacts{
					SysDescr: "APC Smart-UPS 1500", SysObjectID: "1.3.6.1.4.1.318.1.3.4.5",
					Port: 161, Version: config.SNMPV2c, Community: "public",
				},
				oids: map[string]probe.SNMPValue{
					"1.3.6.1.4.1.318.1.1.1.1.1.1.0": {Text: "Smart-UPS 1500", OK: true, IsText: true},
					"1.3.6.1.4.1.318.1.1.1.2.1.1.0": {Uint: 2, OK: true},
					"1.3.6.1.4.1.318.1.1.1.2.2.1.0": {Uint: 100, OK: true},
				},
				family: "apc", fact: "batteryStatus", value: "normal",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				tr := &pfake.Transport{
					Burst: parse.Burst{Reachable: true, Avg: 3},
					UDP:   map[int]bool{161: true},
					Agent: tc.agent,
					OIDs:  tc.oids,
				}
				report := run(t, tr)
				check := findCheck(t, report, tc.family)
				if !check.OK || !factHas(check, tc.fact, tc.value) {
					t.Fatalf("%s check %+v", tc.family, check)
				}
				find(t, report, "snmp")
				find(t, report, "ping")
			})
		}
	})

	t.Run("probe: an unidentified device offers only the general checks", func(t *testing.T) {
		tr := &pfake.Transport{
			Burst: parse.Burst{Reachable: true, Avg: 8},
			TCP:   map[int]bool{80: true},
			Pages: map[string]probe.HTTPFacts{
				"http://192.0.2.10/": {Status: 200, Server: "lab", Title: "Admin"},
			},
			Ident: "SSH-2.0-OpenSSH_9.0",
		}
		report := run(t, tr)
		if report.Identity.Identified() {
			t.Fatalf("identified %+v", report.Identity)
		}
		if len(report.DeviceChecks) != 0 {
			t.Fatalf("device checks %+v", report.DeviceChecks)
		}
		if !stepHas(report, "ping", "reachable") || !stepHas(report, "http/http", "title Admin") {
			t.Fatalf("general steps %+v", report.Steps)
		}
		find(t, report, "ping")
		find(t, report, "http-http")
	})

	t.Run("probe: a failing device-specific check keeps general scan results", func(t *testing.T) {
		tr := &pfake.Transport{
			Burst: parse.Burst{Reachable: true, Avg: 4},
			UDP:   map[int]bool{161: true},
			Agent: probe.SNMPFacts{
				SysDescr:    "Cisco IOS Software, C2960 Software (C2960-LANBASEK9-M), Version 15.0(2)SE11",
				SysObjectID: "1.3.6.1.4.1.9.1.516",
				Interfaces:  []string{"GigabitEthernet0/1"},
				Port:        161, Version: config.SNMPV2c, Community: "public",
			},
			GetErr: errors.New("snmp: get: timeout"),
		}
		report := run(t, tr)
		check := findCheck(t, report, "cisco")
		if check.OK || check.Status != "error" || check.Err == "" {
			t.Fatalf("failed check %+v", check)
		}
		if !stepHas(report, "ping", "reachable") || !stepHas(report, "snmp", "C2960") {
			t.Fatalf("general steps %+v", report.Steps)
		}
		find(t, report, "ping")
		sug := find(t, report, "snmp")
		if sug.Target.SNMP == nil || len(sug.Target.SNMP.Interfaces) == 0 {
			t.Fatalf("snmp suggestion %+v", sug)
		}
	})

	t.Run("probe: unsupported oids record a clean status", func(t *testing.T) {
		tr := &pfake.Transport{
			Burst: parse.Burst{Reachable: true, Avg: 4},
			UDP:   map[int]bool{161: true},
			Agent: probe.SNMPFacts{
				SysDescr: "Linux host 6.1.0", SysObjectID: "1.3.6.1.4.1.8072.3.2.10",
				Port: 161, Version: config.SNMPV2c, Community: "public",
			},
		}
		report := run(t, tr)
		check := findCheck(t, report, "linux")
		if check.OK || check.Status != "unsupported" {
			t.Fatalf("unsupported %+v", check)
		}
		find(t, report, "snmp")
		find(t, report, "ping")
	})

	t.Run("probe: proxmox web check summarizes observed http and version", func(t *testing.T) {
		tr := &pfake.Transport{
			TCP: map[int]bool{8006: true},
			Pages: map[string]probe.HTTPFacts{
				"https://192.0.2.10:8006/":                  {Status: 200, Server: "pve-api-daemon/3.0", Title: "Proxmox VE"},
				"https://192.0.2.10:8006/api2/json/version": {Status: 200, Body: `{"data":{"version":"8.2.2","release":"1"}}`},
			},
			HTTPFail: map[string]error{
				"http://192.0.2.10:8006/": errors.New("malformed HTTP response"),
			},
		}
		report := run(t, tr)
		if report.Identity.Vendor != "Proxmox" {
			t.Fatalf("identity %+v", report.Identity)
		}
		check := findCheck(t, report, "proxmox")
		if !check.OK || !factHas(check, "version", "8.2.2-1") {
			t.Fatalf("proxmox %+v", check)
		}
		find(t, report, "http-https-8006")
	})
}

func TestLiveStarlinkStatus(t *testing.T) {
	srv := &starfake.Server{
		Status: &devicepb.DishGetStatusResponse{
			DeviceInfo:       &devicepb.DeviceInfo{HardwareVersion: "rev3", SoftwareVersion: "2026.12.0"},
			DeviceState:      &devicepb.DeviceState{UptimeS: 42},
			State:            devicepb.DishState_CONNECTED,
			PopPingLatencyMs: 18,
			ObstructionStats: &devicepb.DishObstructionStats{CurrentlyObstructed: true, FractionObstructed: 0.4},
		},
	}
	addr, gs, _, err := starfake.Start("127.0.0.1:0", srv)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(gs.Stop)
	got, err := probe.Live{}.StarlinkStatus(context.Background(), addr)
	if err != nil {
		t.Fatal(err)
	}
	if got.SoftwareVersion != "2026.12.0" || got.HardwareVersion != "rev3" || got.State != "CONNECTED" || !got.CurrentlyObstructed {
		t.Fatalf("status %+v", got)
	}
	direct, err := starlink.ReadDishStatus(context.Background(), addr)
	if err != nil || direct.UptimeS != 42 {
		t.Fatalf("read %+v %v", direct, err)
	}
}

func findCheck(t *testing.T, report probe.Report, family string) probe.DeviceCheck {
	t.Helper()
	for _, check := range report.DeviceChecks {
		if check.Family == family {
			return check
		}
	}
	t.Fatalf("missing family %s in %+v", family, report.DeviceChecks)
	return probe.DeviceCheck{}
}

func factHas(check probe.DeviceCheck, name, value string) bool {
	for _, fact := range check.Facts {
		if fact.Name == name && fact.Value == value {
			return true
		}
	}
	return false
}
