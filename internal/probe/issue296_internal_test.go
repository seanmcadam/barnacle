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

	"github.com/seanmcadam/barnacle/internal/collect/snmp"
	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/parse"
)

func TestUniqueNamesAndOIDIndex(t *testing.T) {
	cfg := config.Default()
	if got := uniqueTargetName(&cfg, config.Target{}); got != "device" && got != "" {
		t.Fatalf("empty target name %q", got)
	}
	if got := uniqueCheckName(&cfg, ""); got == "" {
		t.Fatal("empty check name stayed empty")
	}
	if validCheckName("bad name") {
		t.Fatal("space accepted")
	}
	if _, ok := oidIndex("1.2.3", "1.2.3.4"); ok {
		t.Fatal("short oid accepted")
	}
	if _, ok := oidIndex("1.2.3.4.", "1.2.3.4"); ok {
		t.Fatal("empty index accepted")
	}
	if _, ok := oidIndex("1.2.3.4.1.2", "1.2.3.4"); ok {
		t.Fatal("nested index accepted")
	}
	if _, ok := oidIndex("1.2.3.4.x", "1.2.3.4"); ok {
		t.Fatal("non-numeric index accepted")
	}
	if n, ok := oidIndex(".1.2.3.4.7", "1.2.3.4"); !ok || n != 7 {
		t.Fatalf("index %d %v", n, ok)
	}

	names, indexes := capIfaces([]string{"a", "b"}, []int{1})
	if len(names) != 2 || len(indexes) != 1 {
		t.Fatalf("short indexes %v %v", names, indexes)
	}
	long := make([]string, maxIfaces+2)
	idx := make([]int, maxIfaces+2)
	for i := range long {
		long[i] = "eth"
		idx[i] = i + 1
	}
	capped, cappedIdx := capIfaces(long, idx)
	if len(capped) != maxIfaces || len(cappedIdx) != maxIfaces {
		t.Fatalf("cap %d %d", len(capped), len(cappedIdx))
	}

	dst := map[int]string{}
	mergeIface(dst, []string{"", "eth1"}, []int{1})
	if len(dst) != 0 {
		t.Fatalf("short walk merged %+v", dst)
	}

	if hostOnly("") != "" {
		t.Fatal("empty hostOnly")
	}
	if _, ok := findTarget(&cfg, config.Target{}); ok {
		t.Fatal("empty target matched")
	}
	if !nameMatchOK("host.example", "192.0.2.1") {
		t.Fatal("hostname/IP name match refused")
	}
	blank := config.Target{Name: "edge"}
	mergeTarget(&blank, config.Target{Name: "edge", Address: "192.0.2.14"}, "ping", false)
	if blank.Address != "192.0.2.14" {
		t.Fatalf("empty address fallback %+v", blank)
	}
	target := config.Target{}
	applyMissingSNMPThreshold(&target)
	check := config.Check{Kind: config.KindDNS}
	applyCheckThreshold(&check)
	if check.Slow != nil {
		t.Fatal("dns threshold applied")
	}

	if starlinkScanHost(Options{Host: "dish.example", StarlinkAddr: "192.168.100.1:9200"}) {
		t.Fatal("hostname matched dish IP")
	}
	if targetIdentity(context.Background(), "") != "" {
		t.Fatal("empty identity")
	}

	empty := starlinkCheckFrom(DeviceCheck{Name: "dish"}, StarlinkStatus{}, nil)
	if empty.Status != "ok" && empty.Status != "unsupported" {
		t.Fatalf("empty starlink check %+v", empty)
	}
	failed := starlinkCheckFrom(DeviceCheck{Name: "dish"}, StarlinkStatus{}, context.Canceled)
	if failed.Status == "ok" {
		t.Fatalf("failed starlink check %+v", failed)
	}

	pve := proxmoxCheck(context.Background(), Options{Host: "192.0.2.10", Transport: emptyHTTP{}}, nil)
	if pve.Status != "unsupported" && pve.Status != "fail" && pve.OK {
		t.Fatalf("empty proxmox %+v", pve)
	}
	if got := targetIdentity(context.Background(), "localhost"); got == "" {
		t.Log("localhost identity empty")
	}
	_ = targetIdentity(context.Background(), "no-such-barnacle-host.invalid")
}

type emptyHTTP struct{}

func (emptyHTTP) Ping(context.Context, string) (parse.Burst, error) { return parse.Burst{}, nil }
func (emptyHTTP) Reverse(context.Context, string) (string, error)   { return "", nil }
func (emptyHTTP) TCPOpen(context.Context, string, int) (bool, error) {
	return false, nil
}
func (emptyHTTP) UDPOpen(context.Context, string, int, config.Config) (bool, error) {
	return false, nil
}
func (emptyHTTP) SNMP(context.Context, string, int, config.Config) (SNMPFacts, error) {
	return SNMPFacts{}, nil
}
func (emptyHTTP) Banner(context.Context, string, int) (string, error) { return "", nil }
func (emptyHTTP) HTTP(context.Context, string) (HTTPFacts, error) {
	return HTTPFacts{Status: 404}, nil
}
func (emptyHTTP) DNS(context.Context, string) (bool, error) { return false, nil }
func (emptyHTTP) Starlink(context.Context, string) (bool, error) {
	return false, nil
}
func (emptyHTTP) SNMPGet(context.Context, string, int, SNMPFacts, []string) ([]SNMPValue, error) {
	return nil, nil
}
func (emptyHTTP) SNMPCounters(context.Context, string, int, SNMPFacts, []snmp.Iface) ([]snmp.IfaceCounters, error) {
	return nil, nil
}
func (emptyHTTP) StarlinkStatus(context.Context, string) (StarlinkStatus, error) {
	return StarlinkStatus{}, nil
}
