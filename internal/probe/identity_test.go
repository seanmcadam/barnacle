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
	"testing"

	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/parse"
	"github.com/seanmcadam/barnacle/internal/probe"
	pfake "github.com/seanmcadam/barnacle/internal/probe/fake"
)

func TestProbeIdentify(t *testing.T) {
	t.Run("probe: an unmatched device stays unidentified and still returns general results", func(t *testing.T) {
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
		if !stepHas(report, "identify", "unidentified") {
			t.Fatalf("identify step %+v", report.Steps)
		}
		if !stepHas(report, "ping", "reachable") {
			t.Fatalf("ping step %+v", report.Steps)
		}
		if !stepHas(report, "http/http", "title Admin") {
			t.Fatalf("http step %+v", report.Steps)
		}
		find(t, report, "ping")
		find(t, report, "http-http")
	})

	t.Run("probe: snmp sysDescr and sysObjectID identify vendor and model", func(t *testing.T) {
		tr := &pfake.Transport{
			Burst: parse.Burst{Reachable: true, Avg: 4},
			UDP:   map[int]bool{161: true},
			Agent: probe.SNMPFacts{
				SysDescr:    "Cisco IOS Software, C2960 Software (C2960-LANBASEK9-M), Version 15.0(2)SE11",
				SysObjectID: "1.3.6.1.4.1.9.1.516",
				Interfaces:  []string{"GigabitEthernet0/1"},
				Port:        161, Version: config.SNMPV2c, Community: "public",
			},
		}
		report := run(t, tr)
		if report.Identity.Vendor != "Cisco" || report.Identity.Model != "C2960" || report.Identity.Type != "switch" {
			t.Fatalf("identity %+v", report.Identity)
		}
		if !stepHas(report, "identify", "Cisco") || !stepHas(report, "identify", "C2960") {
			t.Fatalf("identify step %+v", report.Steps)
		}
		find(t, report, "snmp")
	})

	t.Run("probe: http title identifies proxmox when snmp is absent", func(t *testing.T) {
		tr := &pfake.Transport{
			TCP: map[int]bool{8006: true},
			Pages: map[string]probe.HTTPFacts{
				"https://192.0.2.10:8006/": {Status: 200, Server: "pve-api-daemon/3.0", Title: "Proxmox VE"},
			},
			HTTPFail: map[string]error{
				"http://192.0.2.10:8006/": errors.New("malformed HTTP response"),
			},
		}
		report := run(t, tr)
		if report.Identity.Vendor != "Proxmox" || report.Identity.Type != "server" {
			t.Fatalf("identity %+v", report.Identity)
		}
		find(t, report, "http-https-8006")
	})

	t.Run("probe: starlink identity applies only to the dish host", func(t *testing.T) {
		tr := &pfake.Transport{Dish: true, Burst: parse.Burst{Reachable: true, Avg: 2}}
		other, err := probe.Run(context.Background(), probe.Options{Host: "192.0.2.10", Transport: tr})
		if err != nil {
			t.Fatal(err)
		}
		if other.Identity.Identified() {
			t.Fatalf("lan host identified as starlink %+v", other.Identity)
		}
		find(t, other, "starlink")

		dish, err := probe.Run(context.Background(), probe.Options{Host: "192.168.100.1", Transport: tr})
		if err != nil {
			t.Fatal(err)
		}
		if dish.Identity.Vendor != "SpaceX" || dish.Identity.Type != "satellite" {
			t.Fatalf("dish %+v", dish.Identity)
		}
	})
}
