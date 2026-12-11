// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package trap

import (
	"context"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/gosnmp/gosnmp"

	"github.com/seanmcadam/barnacle/internal/clock"
	"github.com/seanmcadam/barnacle/internal/collect"
	"github.com/seanmcadam/barnacle/internal/collect/listen/fake"
	"github.com/seanmcadam/barnacle/internal/model"
	"github.com/seanmcadam/barnacle/internal/notify/recording"
	"github.com/seanmcadam/barnacle/internal/storage/mem"
)

func TestLinkDownUp(t *testing.T) {
	t.Run("linkDown for a known interface -> Down; linkUp -> recovery with duration", func(t *testing.T) {
		store, err := mem.Open()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := store.Close(); err != nil {
				t.Error(err)
			}
		})
		start := time.Date(2026, 12, 11, 16, 0, 0, 0, time.UTC)
		clk := clock.NewFake(start)
		note := &recording.Recording{}
		sched, err := collect.New(collect.Options{
			Store:    store,
			Notifier: note,
			Clock:    clk,
			Interval: time.Second,
		})
		if err != nil {
			t.Fatal(err)
		}
		devices := []Device{{
			Name:    "switch",
			Address: "192.0.2.9",
			Ifaces:  []Iface{{Name: "lo", Index: 1}},
		}}
		netw := fake.New()
		from := mustUDP(t, "192.0.2.9:161")
		netw.QueuePacket("udp", ":162", fake.Packet{Data: linkPacket(t, "1.3.6.1.6.3.1.1.5.3", 1), From: from})
		rec := &Receiver{
			Listen:  ":162",
			Store:   store,
			Clock:   clk,
			Net:     netw,
			Links:   sched,
			Devices: devices,
		}
		if err := rec.Bind(); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		errCh := make(chan error, 1)
		go func() { errCh <- rec.Serve(ctx) }()
		waitOutage(t, store, model.LinkTarget("switch", "lo"), false)
		cancel()
		if err := <-errCh; err != nil {
			t.Fatal(err)
		}

		clk.Advance(5 * time.Minute)
		netw = fake.New()
		netw.QueuePacket("udp", ":162", fake.Packet{Data: linkPacket(t, "1.3.6.1.6.3.1.1.5.4", 1), From: from})
		rec.Net = netw
		if err := rec.Bind(); err != nil {
			t.Fatal(err)
		}
		ctx, cancel = context.WithCancel(context.Background())
		defer cancel()
		go func() { errCh <- rec.Serve(ctx) }()
		waitOutage(t, store, model.LinkTarget("switch", "lo"), true)
		cancel()
		if err := <-errCh; err != nil {
			t.Fatal(err)
		}

		outages, err := store.ListOutages(context.Background(), model.LinkTarget("switch", "lo"))
		if err != nil {
			t.Fatal(err)
		}
		if len(outages) != 1 || outages[0].End.IsZero() || outages[0].Duration() != 5*time.Minute {
			t.Fatalf("%+v", outages)
		}
		alerts := note.Alerts()
		if len(alerts) != 2 || alerts[0].State != model.StateCritical || alerts[1].State != model.StateRecovered {
			t.Fatalf("%+v", alerts)
		}
		traps, err := store.QueryTraps(context.Background(), time.Time{}, time.Time{})
		if err != nil {
			t.Fatal(err)
		}
		if len(traps) != 2 || traps[0].Name != "linkDown" || traps[1].Name != "linkUp" || traps[0].OID != "1.3.6.1.6.3.1.1.5.3" {
			t.Fatalf("%+v", traps)
		}
	})
}

func TestMatchInterface(t *testing.T) {
	devices := []Device{{
		Name:    "switch",
		Address: "snmp",
		Ifaces:  []Iface{{Name: "lo", Index: 1}, {Name: "eth0", Index: 2}},
	}}
	resolved := map[string][]net.IP{"snmp": {net.ParseIP("192.0.2.9")}}
	got, ok := MatchInterface(devices, []net.IP{net.ParseIP("192.0.2.9")}, resolved, 2)
	if !ok || got != "switch/eth0" {
		t.Fatalf("%q %t", got, ok)
	}
	if _, ok := MatchInterface(devices, []net.IP{net.ParseIP("192.0.2.8")}, resolved, 2); ok {
		t.Fatal("wrong source matched")
	}
	if _, ok := MatchInterface(devices, []net.IP{net.ParseIP("192.0.2.9")}, resolved, 9); ok {
		t.Fatal("unknown index matched")
	}
}

type nameResolver map[string][]net.IP

func (n nameResolver) Lookup(ctx context.Context, host string) ([]net.IP, error) {
	return n[host], nil
}

func TestResolveMatch(t *testing.T) {
	store, err := mem.Open()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	netw := fake.New()
	netw.QueuePacket("udp", "127.0.0.1:0", fake.Packet{
		Data: linkPacket(t, "1.3.6.1.6.3.1.1.5.3", 2),
		From: mustUDP(t, "192.0.2.9:4000"),
	})
	rec := &Receiver{
		Listen: "127.0.0.1:0",
		Store:  store,
		Clock:  clock.NewFake(time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)),
		Net:    netw,
		Links:  recordingLink{store: store},
		Devices: []Device{{
			Name: "switch", Address: "snmp", Ifaces: []Iface{{Name: "eth0", Index: 2}},
		}},
		Resolver: nameResolver{"snmp": {net.ParseIP("192.0.2.9")}},
	}
	if err := rec.Bind(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = rec.Serve(ctx) }()
	waitOutage(t, store, "switch/eth0", false)
	cancel()
}

type recordingLink struct {
	store interface {
		PutOutage(context.Context, model.Outage) error
	}
}

func (r recordingLink) ApplyLink(ctx context.Context, target string, up bool, at time.Time) error {
	if up {
		return r.store.PutOutage(ctx, model.Outage{Target: target, Start: at.Add(-time.Minute), End: at})
	}
	return r.store.PutOutage(ctx, model.Outage{Target: target, Start: at})
}

func linkPacket(t *testing.T, oid string, index int) []byte {
	t.Helper()
	pkt := gosnmp.SnmpPacket{
		Version:   gosnmp.Version2c,
		Community: "public",
		PDUType:   gosnmp.SNMPv2Trap,
		RequestID: 1,
		Variables: []gosnmp.SnmpPDU{
			{Name: ".1.3.6.1.2.1.1.3.0", Type: gosnmp.TimeTicks, Value: uint32(1000)},
			{Name: ".1.3.6.1.6.3.1.1.4.1.0", Type: gosnmp.ObjectIdentifier, Value: "." + oid},
			{Name: ".1.3.6.1.2.1.2.2.1.1." + strconv.Itoa(index), Type: gosnmp.Integer, Value: index},
		},
	}
	raw, err := pkt.MarshalMsg()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func waitOutage(t *testing.T, store interface {
	ListOutages(context.Context, string) ([]model.Outage, error)
}, target string, closed bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		outages, err := store.ListOutages(context.Background(), target)
		if err != nil {
			t.Fatal(err)
		}
		if len(outages) == 1 && outages[0].End.IsZero() == !closed {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("outage %s closed=%t did not arrive", target, closed)
}

func mustUDP(t *testing.T, s string) *net.UDPAddr {
	t.Helper()
	addr, err := net.ResolveUDPAddr("udp", s)
	if err != nil {
		t.Fatal(err)
	}
	return addr
}
