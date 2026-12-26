// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package trap

import (
	"context"
	"errors"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gosnmp/gosnmp"

	"github.com/seanmcadam/barnacle/internal/alert"
	"github.com/seanmcadam/barnacle/internal/clock"
	"github.com/seanmcadam/barnacle/internal/collect"
	"github.com/seanmcadam/barnacle/internal/collect/listen"
	"github.com/seanmcadam/barnacle/internal/collect/listen/fake"
	"github.com/seanmcadam/barnacle/internal/model"
	"github.com/seanmcadam/barnacle/internal/notify/recording"
	"github.com/seanmcadam/barnacle/internal/parse"
	"github.com/seanmcadam/barnacle/internal/storage/mem"
)

var trapPublic = parse.Security{Community: "public"}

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
			Listen:   ":162",
			Store:    store,
			Clock:    clk,
			Net:      netw,
			Links:    sched,
			Devices:  devices,
			Security: trapPublic,
		}
		if err := rec.Bind(); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		errCh := make(chan error, 1)
		go func() { errCh <- rec.Serve(ctx) }()
		waitOutage(t, store, model.LinkTarget("192.0.2.9", "lo"), false)
		waitAlerts(t, note, 1)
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
		waitOutage(t, store, model.LinkTarget("192.0.2.9", "lo"), true)
		waitAlerts(t, note, 2)
		cancel()
		if err := <-errCh; err != nil {
			t.Fatal(err)
		}

		outages, err := store.ListOutages(context.Background(), model.LinkTarget("192.0.2.9", "lo"))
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

func TestSetRulesMatchTrap(t *testing.T) {
	store, err := mem.Open()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Error(err)
		}
	})
	note := &recording.Recording{}
	netw := fake.New()
	from := mustUDP(t, "192.0.2.9:161")
	netw.QueuePacket("udp", ":162", fake.Packet{Data: linkPacket(t, "1.3.6.1.6.3.1.1.5.3", 1), From: from})
	rec := &Receiver{
		Listen:   ":162",
		Store:    store,
		Clock:    clock.NewFake(time.Date(2026, 12, 11, 16, 0, 0, 0, time.UTC)),
		Net:      netw,
		Alerts:   trapEmit{store: store, note: note},
		Security: trapPublic,
	}
	rules, err := alert.Compile([]alert.RuleSpec{{
		Name: "link-down",
		OID:  "1.3.6.1.6.3.1.1.5.3",
	}})
	if err != nil {
		t.Fatal(err)
	}
	rec.SetRules(rules)
	rec.SetDevices([]Device{{Name: "switch", Address: "192.0.2.9", Ifaces: []Iface{{Name: "lo", Index: 1}}}})
	rec.SetSecurity(trapPublic)
	if err := rec.Bind(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	errCh := make(chan error, 1)
	go func() { errCh <- rec.Serve(ctx) }()
	waitAlerts(t, note, 1)
	cancel()
	if err := <-errCh; err != nil {
		t.Fatal(err)
	}
	got := note.Alerts()
	if len(got) != 1 || got[0].Name != "link-down" || got[0].Target != "192.0.2.9" {
		t.Fatalf("%+v", got)
	}
}

type trapEmit struct {
	store interface {
		AppendAlerts(context.Context, []model.Alert) error
	}
	note *recording.Recording
}

func (e trapEmit) Alert(ctx context.Context, al model.Alert) error {
	if err := e.store.AppendAlerts(ctx, []model.Alert{al}); err != nil {
		return err
	}
	return e.note.Notify(ctx, al)
}

func TestMatchInterface(t *testing.T) {
	devices := []Device{{
		Name:    "switch",
		Address: "snmp",
		Ifaces:  []Iface{{Name: "lo", Index: 1}, {Name: "eth0", Index: 2}},
	}}
	resolved := map[string][]net.IP{"snmp": {net.ParseIP("192.0.2.9")}}
	got, ok := MatchInterface(devices, []net.IP{net.ParseIP("192.0.2.9")}, resolved, 2)
	if !ok || got != "192.0.2.9/eth0" {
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
		Listen:   "127.0.0.1:0",
		Store:    store,
		Clock:    clock.NewFake(time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)),
		Net:      netw,
		Links:    recordingLink{store: store},
		Security: trapPublic,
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
	errCh := make(chan error, 1)
	go func() { errCh <- rec.Serve(ctx) }()
	waitOutage(t, store, "192.0.2.9/eth0", false)
	cancel()
	if err := <-errCh; err != nil {
		t.Fatal(err)
	}
}

// stallResolver blocks each lookup until release or for two seconds.
type stallResolver struct {
	release <-chan struct{}
	done    atomic.Bool
}

func (s *stallResolver) Lookup(ctx context.Context, host string) ([]net.IP, error) {
	timer := time.NewTimer(2 * time.Second)
	defer timer.Stop()
	select {
	case <-s.release:
	case <-ctx.Done():
		s.done.Store(true)
		return nil, ctx.Err()
	case <-timer.C:
	}
	s.done.Store(true)
	return []net.IP{net.ParseIP("192.0.2.9")}, nil
}

type countingConn struct {
	listen.PacketConn
	reads atomic.Int32
}

func (c *countingConn) ReadFrom(p []byte) (int, net.Addr, error) {
	n, addr, err := c.PacketConn.ReadFrom(p)
	if err == nil && n > 0 {
		c.reads.Add(1)
	}
	return n, addr, err
}

type countingNet struct {
	inner *fake.Network
	conn  *countingConn
}

func (n *countingNet) ListenPacket(network, address string) (listen.PacketConn, error) {
	c, err := n.inner.ListenPacket(network, address)
	if err != nil {
		return nil, err
	}
	n.conn = &countingConn{PacketConn: c}
	return n.conn, nil
}

func (n *countingNet) Listen(network, address string) (listen.Listener, error) {
	return nil, errors.New("trap test: no stream")
}

type delayResolver struct {
	delay   time.Duration
	ips     map[string][]net.IP
	lookups atomic.Int32
}

func (d *delayResolver) Lookup(ctx context.Context, host string) ([]net.IP, error) {
	d.lookups.Add(1)
	timer := time.NewTimer(d.delay)
	defer timer.Stop()
	select {
	case <-timer.C:
		return d.ips[host], nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func TestResolveCache(t *testing.T) {
	t.Run("a hostname is looked up once while the cached answer is fresh", func(t *testing.T) {
		clk := clock.NewFake(time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC))
		resolver := &delayResolver{
			ips: map[string][]net.IP{"switch.example": {net.ParseIP("192.0.2.9")}},
		}
		rec := &Receiver{
			Clock:    clk,
			Resolver: resolver,
			nameTTL:  30 * time.Second,
			Devices: []Device{{
				Name: "switch", Address: "switch.example", Ifaces: []Iface{{Name: "eth0", Index: 1}},
			}},
		}
		ctx := context.Background()
		first := rec.resolve(ctx, rec.devices())
		second := rec.resolve(ctx, rec.devices())
		if resolver.lookups.Load() != 1 {
			t.Fatalf("lookups=%d, want 1", resolver.lookups.Load())
		}
		if !first["switch.example"][0].Equal(net.ParseIP("192.0.2.9")) || !second["switch.example"][0].Equal(net.ParseIP("192.0.2.9")) {
			t.Fatalf("resolved %+v %+v", first, second)
		}
		clk.Advance(31 * time.Second)
		stale := rec.resolve(ctx, rec.devices())
		if !stale["switch.example"][0].Equal(net.ParseIP("192.0.2.9")) {
			t.Fatalf("stale %+v", stale)
		}
		deadline := time.Now().Add(time.Second)
		for resolver.lookups.Load() < 2 {
			if time.Now().After(deadline) {
				t.Fatalf("stale cache was not refreshed, lookups=%d", resolver.lookups.Load())
			}
			time.Sleep(5 * time.Millisecond)
		}
	})
}

func TestTrapBurstUsesCachedResolve(t *testing.T) {
	t.Run("a burst of link traps does not re-resolve the hostname or stall the socket", func(t *testing.T) {
		store, err := mem.Open()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = store.Close() })
		const burst = 300
		resolver := &delayResolver{
			delay: 40 * time.Millisecond,
			ips:   map[string][]net.IP{"switch.example": {net.ParseIP("192.0.2.9")}},
		}
		inner := fake.New()
		pkt := linkPacket(t, "1.3.6.1.6.3.1.1.5.3", 1)
		from := mustUDP(t, "192.0.2.9:4000")
		for i := 0; i < burst; i++ {
			inner.QueuePacket("udp", "127.0.0.1:0", fake.Packet{Data: append([]byte(nil), pkt...), From: from})
		}
		netw := &countingNet{inner: inner}
		rec := &Receiver{
			Listen:   "127.0.0.1:0",
			Store:    store,
			Clock:    clock.NewFake(time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)),
			Net:      netw,
			Links:    recordingLink{store: store},
			Security: trapPublic,
			Devices: []Device{{
				Name: "switch", Address: "switch.example", Ifaces: []Iface{{Name: "eth0", Index: 1}},
			}},
			Resolver: resolver,
		}
		if err := rec.Bind(); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		errCh := make(chan error, 1)
		go func() { errCh <- rec.Serve(ctx) }()
		deadline := time.Now().Add(3 * time.Second)
		for netw.conn == nil || netw.conn.reads.Load() < burst {
			if time.Now().After(deadline) {
				reads := int32(0)
				if netw.conn != nil {
					reads = netw.conn.reads.Load()
				}
				t.Fatalf("reads=%d lookups=%d, trap queue stalled on DNS", reads, resolver.lookups.Load())
			}
			time.Sleep(5 * time.Millisecond)
		}
		waitTraps(t, store, burst)
		waitOutage(t, store, "192.0.2.9/eth0", false)
		if got := resolver.lookups.Load(); got > 3 {
			t.Fatalf("lookups=%d during a burst, want cached resolution", got)
		}
		cancel()
		if err := <-errCh; err != nil {
			t.Fatal(err)
		}
	})
}

func TestReadLoopSkipsSlowResolve(t *testing.T) {
	t.Run("the next datagram is read while hostname resolution is still blocked", func(t *testing.T) {
		store, err := mem.Open()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = store.Close() })
		release := make(chan struct{})
		var once sync.Once
		unlatch := func() { once.Do(func() { close(release) }) }
		defer unlatch()
		resolver := &stallResolver{release: release}
		inner := fake.New()
		pkt := linkPacket(t, "1.3.6.1.6.3.1.1.5.3", 1)
		from := mustUDP(t, "192.0.2.9:4000")
		inner.QueuePacket("udp", "127.0.0.1:0", fake.Packet{Data: pkt, From: from})
		inner.QueuePacket("udp", "127.0.0.1:0", fake.Packet{Data: append([]byte(nil), pkt...), From: from})
		netw := &countingNet{inner: inner}
		rec := &Receiver{
			Listen:   "127.0.0.1:0",
			Store:    store,
			Clock:    clock.NewFake(time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)),
			Net:      netw,
			Links:    recordingLink{store: store},
			Security: trapPublic,
			Devices: []Device{
				{Name: "switch", Address: "switch.example", Ifaces: []Iface{{Name: "eth0", Index: 1}}},
				{Name: "router", Address: "router.example", Ifaces: []Iface{{Name: "eth0", Index: 1}}},
			},
			Resolver: resolver,
		}
		if err := rec.Bind(); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		errCh := make(chan error, 1)
		go func() { errCh <- rec.Serve(ctx) }()
		deadline := time.Now().Add(1500 * time.Millisecond)
		for netw.conn.reads.Load() < 2 {
			if resolver.done.Load() {
				t.Fatal("DNS returned before the next datagram was read")
			}
			if time.Now().After(deadline) {
				t.Fatalf("reads=%d while DNS was still blocked", netw.conn.reads.Load())
			}
			time.Sleep(5 * time.Millisecond)
		}
		if resolver.done.Load() {
			t.Fatal("DNS returned before the next datagram was read")
		}
		unlatch()
		waitTraps(t, store, 2)
		waitOutage(t, store, "192.0.2.9/eth0", false)
		cancel()
		if err := <-errCh; err != nil {
			t.Fatal(err)
		}
	})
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

func waitTraps(t *testing.T, store interface {
	QueryTraps(context.Context, time.Time, time.Time) ([]model.TrapEvent, error)
}, n int) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		traps, err := store.QueryTraps(context.Background(), time.Time{}, time.Time{})
		if err != nil {
			t.Fatal(err)
		}
		if len(traps) >= n {
			for _, trap := range traps {
				if trap.Name != "linkDown" {
					t.Fatalf("%+v", traps)
				}
			}
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("traps did not reach %d", n)
}

func waitAlerts(t *testing.T, note *recording.Recording, n int) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if len(note.Alerts()) >= n {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("got %d alerts, want %d: %+v", len(note.Alerts()), n, note.Alerts())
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
