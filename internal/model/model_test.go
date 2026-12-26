// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package model_test

import (
	"testing"
	"time"

	"github.com/seanmcadam/barnacle/internal/model"
)

func TestCanonicalLabels(t *testing.T) {
	series := model.Series{
		Name: "latency",
		Labels: []model.Label{
			{Name: "host", Value: "b"},
			{Name: "iface", Value: "eth0"},
			{Name: "host", Value: "a"},
		},
	}
	got := series.CanonicalLabels()
	want := []model.Label{
		{Name: "host", Value: "a"},
		{Name: "host", Value: "b"},
		{Name: "iface", Value: "eth0"},
	}
	if len(got) != len(want) {
		t.Fatalf("CanonicalLabels() = %v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("CanonicalLabels() = %v", got)
		}
	}
	if series.Labels[0].Value != "b" {
		t.Fatal("CanonicalLabels mutated the series")
	}
}

func TestSameSeries(t *testing.T) {
	a := model.Series{Name: "loss", Labels: []model.Label{{Name: "host", Value: "pi"}, {Name: "target", Value: "uplink"}}}
	b := model.Series{Name: "loss", Labels: []model.Label{{Name: "target", Value: "uplink"}, {Name: "host", Value: "pi"}}}
	if !model.SameSeries(a, b) {
		t.Fatal("reordered labels should be the same series")
	}
	c := model.Series{Name: "loss", Labels: []model.Label{{Name: "host", Value: "nas"}}}
	if model.SameSeries(a, c) {
		t.Fatal("different labels matched")
	}
	if model.SameSeries(a, model.Series{Name: "latency"}) {
		t.Fatal("different names matched")
	}
	empty := model.Series{Name: "up"}
	also := model.Series{Name: "up", Labels: []model.Label{}}
	if !model.SameSeries(empty, also) {
		t.Fatal("nil and empty labels should match")
	}
}

func TestLinkTarget(t *testing.T) {
	got := model.LinkTarget("192.0.2.1", "eth0")
	if got != "192.0.2.1/eth0" {
		t.Fatalf("LinkTarget = %q", got)
	}
	device, iface, ok := model.SplitLinkTarget(got)
	if !ok || device != "192.0.2.1" || iface != "eth0" {
		t.Fatalf("SplitLinkTarget(%q) = %q %q %v", got, device, iface, ok)
	}
	v6 := model.LinkTarget("2001:db8::1", "eth0")
	device, iface, ok = model.SplitLinkTarget(v6)
	if !ok || device != "2001:db8::1" || iface != "eth0" {
		t.Fatalf("SplitLinkTarget(%q) = %q %q %v", v6, device, iface, ok)
	}
	device, iface, ok = model.SplitLinkTarget("2001:db8::1")
	if ok || device != "2001:db8::1" || iface != "" {
		t.Fatalf("device key split = %q %q %v", device, iface, ok)
	}
	if model.LinkTarget("2001:db8::1", "eth0") == "2001:db8::1" {
		t.Fatal("interface key collided with the IPv6 device key")
	}
	for _, iface := range []string{"GigabitEthernet1/0/1", "ge-0/0/0.0", "vlan:10"} {
		got := model.LinkTarget("192.0.2.1", iface)
		device, name, ok := model.SplitLinkTarget(got)
		if !ok || device != "192.0.2.1" || name != iface {
			t.Fatalf("SplitLinkTarget(%q) = %q %q %v", got, device, name, ok)
		}
	}
}

func TestOutageDuration(t *testing.T) {
	start := time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)
	closed := model.Outage{Target: "pi", Start: start, End: start.Add(3 * time.Minute)}
	if closed.Duration() != 3*time.Minute {
		t.Fatalf("Duration() = %s", closed.Duration())
	}
	open := model.Outage{Target: "pi", Start: start}
	if open.Duration() != 0 {
		t.Fatalf("open Duration() = %s", open.Duration())
	}
	backward := model.Outage{Target: "pi", Start: start, End: start.Add(-time.Second)}
	if backward.Duration() != 0 {
		t.Fatalf("backward Duration() = %s", backward.Duration())
	}
}

func TestInterfaceState(t *testing.T) {
	if got := model.InterfaceState(false, true, 1); got != model.IfaceUp {
		t.Fatalf("up = %q", got)
	}
	if got := model.InterfaceState(false, true, 0); got != model.IfaceNotAnswering {
		t.Fatalf("fail = %q", got)
	}
	if got := model.InterfaceState(true, true, 0); got != model.IfaceNotAnswering {
		t.Fatalf("open outage while failing = %q", got)
	}
	if got := model.InterfaceState(true, true, 1); got != model.IfaceDown {
		t.Fatalf("open outage = %q", got)
	}
	if got := model.InterfaceState(false, false, 0); got != model.IfaceNoData {
		t.Fatalf("stale = %q", got)
	}
	if got := model.InterfaceState(true, false, 0); got != model.IfaceDown {
		t.Fatalf("open outage with stale SNMP = %q", got)
	}
}

func TestCheckTarget(t *testing.T) {
	got := model.CheckTarget("192.0.2.1", "admin")
	device, check, ok := model.SplitCheckTarget(got)
	if !ok || device != "192.0.2.1" || check != "admin" {
		t.Fatalf("SplitCheckTarget(%q) = %q %q %v", got, device, check, ok)
	}
	if model.DisplayTarget(got) != "192.0.2.1 admin" {
		t.Fatalf("DisplayTarget = %q", model.DisplayTarget(got))
	}
	if model.DisplayTarget("192.0.2.1") != "192.0.2.1" {
		t.Fatalf("device DisplayTarget = %q", model.DisplayTarget("192.0.2.1"))
	}
	if _, _, ok := model.SplitCheckTarget("192.0.2.1"); ok {
		t.Fatal("plain IP split as a check target")
	}
	if _, _, ok := model.SplitCheckTarget(model.LinkTarget("192.0.2.1", "eth0")); ok {
		t.Fatal("interface key split as a check target")
	}
	slash := model.CheckTarget("192.0.2.1", "docs/api")
	device, check, ok = model.SplitCheckTarget(slash)
	if !ok || device != "192.0.2.1" || check != "docs/api" {
		t.Fatalf("slash check = %q %q %v", device, check, ok)
	}
	if model.CheckOutageField("docs/api") == "docs/api" {
		t.Fatal("check outage field collided with an interface name")
	}
	if _, _, ok := model.SplitCheckTarget(model.CheckTarget("", "admin")); ok {
		t.Fatal("empty device was accepted")
	}
}
