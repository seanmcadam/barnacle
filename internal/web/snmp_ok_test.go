// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package web

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/model"
)

func TestSNMPOKPages(t *testing.T) {
	now := time.Date(2026, 12, 10, 18, 0, 0, 0, time.UTC)

	t.Run("home: a reachable pinged target stays green when SNMP has no sample yet", func(t *testing.T) {
		f := snmpFixture(t, now)
		f.sample(t, "switch", now, 0)
		light := lightByName(mustOK(t, f.handler(t), "/"), "switch")
		if !strings.Contains(light, "light-green") {
			t.Fatalf("light %s", light)
		}
		page := mustOK(t, f.handler(t), "/device/192.0.2.20")
		if !strings.Contains(page, `class="state">green<`) {
			t.Fatalf("target light\n%s", page)
		}
	})

	t.Run("home: a failed SNMP poll on a reachable target is yellow on both pages", func(t *testing.T) {
		f := snmpFixture(t, now)
		f.sample(t, "switch", now, 0)
		appendSNMPOK(t, f, "192.0.2.20", "eth0", now, 0)
		h := f.handler(t)
		light := lightByName(mustOK(t, h, "/"), "switch")
		if !strings.Contains(light, "light-yellow") || !strings.Contains(light, "SNMP is not answering") {
			t.Fatalf("home light %s", light)
		}
		page := mustOK(t, h, "/device/192.0.2.20")
		if !strings.Contains(page, `class="state">yellow<`) || !strings.Contains(page, "SNMP is not answering") {
			t.Fatalf("target light\n%s", page)
		}
		if strings.Contains(page, `class="state">red<`) {
			t.Fatalf("SNMP failure turned the target red\n%s", page)
		}
	})

	t.Run("home: SNMP that never succeeded is not green after a failed poll", func(t *testing.T) {
		f := snmpFixture(t, now)
		f.sample(t, "switch", now, 0)
		appendSNMPOK(t, f, "192.0.2.20", "eth0", now, 0)
		light := lightByName(mustOK(t, f.handler(t), "/"), "switch")
		if strings.Contains(light, "light-green") || !strings.Contains(light, "light-yellow") {
			t.Fatalf("light %s", light)
		}
	})

	t.Run("home: one missing interface names that interface", func(t *testing.T) {
		f := snmpFixture(t, now)
		f.cfg.Targets[0].SNMP.Interfaces = []config.Interface{{Name: "eth0"}, {Name: "wan0"}}
		f.sample(t, "switch", now, 0)
		appendSNMPOK(t, f, "192.0.2.20", "eth0", now, 1)
		appendSNMPOK(t, f, "192.0.2.20", "wan0", now, 0)
		light := lightByName(mustOK(t, f.handler(t), "/"), "switch")
		if !strings.Contains(light, "light-yellow") || !strings.Contains(light, "wan0 not answering") {
			t.Fatalf("light %s", light)
		}
	})

	t.Run("home: skipped SNMP by ping does not change the light", func(t *testing.T) {
		f := snmpFixture(t, now)
		f.sample(t, "switch", now, 1)
		appendSNMPOK(t, f, "192.0.2.20", "eth0", now.Add(-time.Minute), 1)
		light := lightByName(mustOK(t, f.handler(t), "/"), "switch")
		if strings.Contains(light, "SNMP is not answering") || strings.Contains(light, "not answering") {
			t.Fatalf("skipped SNMP changed the light %s", light)
		}
	})

	t.Run("home: gated SNMP stays neutral", func(t *testing.T) {
		f := newFixture(t, now)
		f.cfg.Targets = []config.Target{
			{Name: "gateway", Address: "192.0.2.1", DownAfter: 1, UpAfter: 1},
			{Name: "switch", Address: "192.0.2.20", DownAfter: 1, UpAfter: 1, DependsOn: "192.0.2.1",
				SNMP: &config.SNMP{Interfaces: []config.Interface{{Name: "eth0"}}}},
		}
		f.sample(t, "gateway", now, 1)
		f.outage(t, model.Outage{Target: "192.0.2.1", Start: now.Add(-time.Minute)})
		appendSNMPOK(t, f, "192.0.2.20", "eth0", now, 0)
		light := lightByName(mustOK(t, f.handler(t), "/"), "switch")
		if !strings.Contains(light, "light-gated") || strings.Contains(light, "light-yellow") {
			t.Fatalf("light %s", light)
		}
	})

	t.Run("link: fresh snmp_ok 0 is not answering on every surface", func(t *testing.T) {
		f := snmpFixture(t, now)
		f.sample(t, "switch", now, 0)
		appendIfaceSamples(t, f, "192.0.2.20", "eth0", now)
		appendSNMPOK(t, f, "192.0.2.20", "eth0", now, 0)
		h := f.handler(t)
		page := mustOK(t, h, "/device/192.0.2.20")
		ifaces := between(page, "<h2>Interfaces</h2>", "<section")
		if !strings.Contains(ifaces, ">not answering<") || strings.Contains(ifaces, ">up<") {
			t.Fatalf("target\n%s", ifaces)
		}
		iface := mustOK(t, h, "/device/192.0.2.20/interface/eth0")
		if !strings.Contains(iface, `id="iface-state">not answering<`) {
			t.Fatalf("interface\n%s", iface)
		}
		logs := mustOK(t, h, "/logs")
		if !strings.Contains(logs, "not answering") {
			t.Fatalf("logs\n%s", logs)
		}
	})

	t.Run("link: a stale snmp_ok is no data even with old counters", func(t *testing.T) {
		f := snmpFixture(t, now)
		f.sample(t, "switch", now, 0)
		appendIfaceSamples(t, f, "192.0.2.20", "eth0", now.Add(-10*time.Minute))
		appendSNMPOK(t, f, "192.0.2.20", "eth0", now.Add(-10*time.Minute), 1)
		h := f.handler(t)
		page := mustOK(t, h, "/device/192.0.2.20")
		ifaces := between(page, "<h2>Interfaces</h2>", "<section")
		if !strings.Contains(ifaces, "no data") || strings.Contains(ifaces, ">up<") {
			t.Fatalf("target\n%s", ifaces)
		}
		iface := mustOK(t, h, "/device/192.0.2.20/interface/eth0")
		if !strings.Contains(iface, ">no data<") {
			t.Fatalf("interface\n%s", iface)
		}
		logs := mustOK(t, h, "/logs")
		if !strings.Contains(logs, "no data") {
			t.Fatalf("logs\n%s", logs)
		}
	})

	t.Run("link: an open outage is not shown as down while SNMP is failing", func(t *testing.T) {
		f := snmpFixture(t, now)
		f.sample(t, "switch", now, 0)
		appendSNMPOK(t, f, "192.0.2.20", "eth0", now, 0)
		f.outage(t, model.Outage{Target: model.LinkTarget("192.0.2.20", "eth0"), Start: now.Add(-time.Minute)})
		page := mustOK(t, f.handler(t), "/device/192.0.2.20")
		ifaces := between(page, "<h2>Interfaces</h2>", "<section")
		if !strings.Contains(ifaces, ">not answering<") || strings.Contains(ifaces, ">down<") {
			t.Fatalf("target\n%s", ifaces)
		}
	})

	t.Run("link: recovery shows up on the next successful poll", func(t *testing.T) {
		f := snmpFixture(t, now)
		f.sample(t, "switch", now, 0)
		appendSNMPOK(t, f, "192.0.2.20", "eth0", now.Add(-time.Second), 0)
		appendSNMPOK(t, f, "192.0.2.20", "eth0", now, 1)
		h := f.handler(t)
		light := lightByName(mustOK(t, h, "/"), "switch")
		if !strings.Contains(light, "light-green") {
			t.Fatalf("light %s", light)
		}
		page := mustOK(t, h, "/device/192.0.2.20")
		ifaces := between(page, "<h2>Interfaces</h2>", "<section")
		if !strings.Contains(ifaces, ">up<") || strings.Contains(ifaces, "not answering") {
			t.Fatalf("target\n%s", ifaces)
		}
	})
}

func snmpFixture(t *testing.T, now time.Time) *fixture {
	t.Helper()
	f := newFixture(t, now)
	f.cfg.Targets = []config.Target{{
		Name: "switch", Address: "192.0.2.20", DownAfter: 1, UpAfter: 1,
		SNMP: &config.SNMP{Interfaces: []config.Interface{{Name: "eth0"}}},
	}}
	return f
}

func appendSNMPOK(t *testing.T, f *fixture, key, iface string, at time.Time, value float64) {
	t.Helper()
	err := f.store.AppendSamples(context.Background(), []model.Sample{{
		Series: ifaceSeriesID(model.MetricSNMPOK, key, iface),
		Time:   at,
		Value:  value,
	}})
	if err != nil {
		t.Fatal(err)
	}
}
