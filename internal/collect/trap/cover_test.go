// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package trap

import (
	"bytes"
	"context"
	"errors"
	"log"
	"net"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/gosnmp/gosnmp"

	"github.com/seanmcadam/barnacle/internal/alert"
	"github.com/seanmcadam/barnacle/internal/clock"
	"github.com/seanmcadam/barnacle/internal/collect/listen"
	"github.com/seanmcadam/barnacle/internal/model"
	"github.com/seanmcadam/barnacle/internal/parse"
)

func TestBindRequiresStoreListenAndReportsListenError(t *testing.T) {
	rec := &Receiver{Listen: "127.0.0.1:0"}
	if err := rec.Bind(); err == nil {
		t.Fatal("bind without a store succeeded")
	}
	rec = &Receiver{Store: nopStore{}}
	if err := rec.Bind(); err == nil {
		t.Fatal("bind without a listen address succeeded")
	}
	rec = &Receiver{Listen: "127.0.0.1:0", Store: nopStore{}, Net: failNet{}}
	if err := rec.Bind(); err == nil {
		t.Fatal("listen error was ignored")
	}
}

func TestBindAndReceiveOnLoopback(t *testing.T) {
	store := &signalStore{got: make(chan model.TrapEvent, 1)}
	rec := &Receiver{
		Listen:   "127.0.0.1:0",
		Store:    store,
		Security: trapPublic,
	}
	if err := rec.Bind(); err != nil {
		t.Fatal(err)
	}
	addr := rec.conn.LocalAddr().String()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	errCh := make(chan error, 1)
	go func() { errCh <- rec.Serve(ctx) }()

	conn, err := net.Dial("udp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	if _, err := conn.Write(coldStartPacket(t)); err != nil {
		t.Fatal(err)
	}
	select {
	case ev := <-store.got:
		if ev.Name != "coldStart" || ev.Source != "127.0.0.1" {
			t.Fatalf("event %+v", ev)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("loopback trap was not stored")
	}
	cancel()
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("serve did not stop")
	}
}

func TestServeWithoutBindAndCloseIdle(t *testing.T) {
	rec := &Receiver{}
	if err := rec.Serve(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := rec.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestReadLoopErrorsAndEmptyDatagram(t *testing.T) {
	rec := &Receiver{}
	packets := make(chan datagram, 1)

	if err := rec.read(context.Background(), &scriptConn{errs: []error{errors.New("udp read")}}, packets); err == nil {
		t.Fatal("read error was ignored")
	}
	canceled, stop := context.WithCancel(context.Background())
	stop()
	if err := rec.read(canceled, &scriptConn{block: make(chan struct{})}, packets); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	conn := &scriptConn{
		errs: []error{timeoutError{}},
		reads: []scriptRead{
			{n: 0},
			{n: 4, data: []byte("abcd"), addr: mustUDP(t, "192.0.2.9:161")},
		},
		block: make(chan struct{}),
	}
	done := make(chan error, 1)
	go func() { done <- rec.read(ctx, conn, packets) }()
	select {
	case pkt := <-packets:
		if string(pkt.payload) != "abcd" {
			t.Fatalf("payload %q", pkt.payload)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("datagram was not queued")
	}
	cancel()
	close(conn.block)
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("read did not stop")
	}
}

func TestReadCancelWhileQueueBlocked(t *testing.T) {
	rec := &Receiver{}
	packets := make(chan datagram)
	ctx, cancel := context.WithCancel(context.Background())
	started := make(chan struct{})
	conn := &scriptConn{
		reads:   []scriptRead{{n: 1, data: []byte("x"), addr: mustUDP(t, "192.0.2.9:161")}},
		block:   make(chan struct{}),
		started: started,
	}
	done := make(chan error, 1)
	go func() { done <- rec.read(ctx, conn, packets) }()
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("read did not start")
	}
	cancel()
	close(conn.block)
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("blocked send did not observe cancel")
	}
}

func TestIngestErrorsAndLinkApply(t *testing.T) {
	now := time.Date(2026, 12, 11, 16, 0, 0, 0, time.UTC)
	from := mustUDP(t, "192.0.2.9:161")

	rec := &Receiver{Store: nopStore{}, Security: trapPublic, Clock: clock.NewFake(now)}
	if err := rec.ingest(context.Background(), []byte("nope"), from); err == nil {
		t.Fatal("malformed trap was stored")
	}

	rec.Store = errStore{err: errors.New("store")}
	if err := rec.ingest(context.Background(), linkPacket(t, parse.OIDLinkDown, 1), from); err == nil {
		t.Fatal("store error was ignored")
	}

	link := &recordLink{got: make(chan linkCall, 2)}
	rec = &Receiver{
		Store:    nopStore{},
		Security: trapPublic,
		Links:    link,
		Devices: []Device{{
			Name: "switch", Address: "192.0.2.9", Ifaces: []Iface{{Name: "lo", Index: 1}},
		}},
	}
	if err := rec.ingest(context.Background(), coldStartPacket(t), from); err != nil {
		t.Fatal(err)
	}
	select {
	case <-link.got:
		t.Fatal("coldStart applied a link change")
	default:
	}

	if err := rec.ingest(context.Background(), linkDownNoIndex(t), from); err != nil {
		t.Fatal(err)
	}
	select {
	case <-link.got:
		t.Fatal("linkDown without ifIndex applied a link change")
	default:
	}

	if err := rec.ingest(context.Background(), linkPacket(t, parse.OIDLinkDown, 1), mustUDP(t, "192.0.2.8:161")); err != nil {
		t.Fatal(err)
	}
	select {
	case <-link.got:
		t.Fatal("unmatched source applied a link change")
	default:
	}

	if err := rec.ingest(context.Background(), v1LinkDownPacket(t, "192.0.2.9", 1), &net.UDPAddr{}); err != nil {
		t.Fatal(err)
	}
	select {
	case call := <-link.got:
		if call.target != "192.0.2.9/lo" || call.up {
			t.Fatalf("v1 agent link %+v", call)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("v1 agent address did not apply linkDown")
	}

	if rec.now().IsZero() {
		t.Fatal("real clock returned zero")
	}
}

func TestIngestAlertError(t *testing.T) {
	rec := &Receiver{
		Store:    nopStore{},
		Security: trapPublic,
		Clock:    clock.NewFake(time.Date(2026, 12, 11, 16, 0, 0, 0, time.UTC)),
		Alerts:   errAlert{err: errors.New("alert failed")},
	}
	rules, err := alert.Compile([]alert.RuleSpec{{
		Name: "link-down",
		OID:  parse.OIDLinkDown,
	}})
	if err != nil {
		t.Fatal(err)
	}
	rec.SetRules(rules)
	if err := rec.ingest(context.Background(), linkPacket(t, parse.OIDLinkDown, 1), mustUDP(t, "192.0.2.9:161")); err == nil {
		t.Fatal("alert error was ignored")
	}
}

func TestResolveLookupCacheAndDrop(t *testing.T) {
	clk := clock.NewFake(time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC))
	resolver := &failThenOK{
		fail: errors.New("dns"),
		ips:  []net.IP{nil, net.ParseIP("192.0.2.9")},
	}
	rec := &Receiver{
		Clock:    clk,
		Resolver: resolver,
		Devices: []Device{
			{Name: "switch", Address: "switch.example", Ifaces: []Iface{{Name: "eth0", Index: 1}}},
			{Name: "dup", Address: "switch.example", Ifaces: []Iface{{Name: "eth1", Index: 2}}},
			{Name: "literal", Address: "192.0.2.9"},
			{Name: "empty"},
		},
	}
	got := rec.resolve(context.Background(), rec.devices())
	if got["switch.example"] != nil {
		t.Fatalf("failed lookup cached %+v", got)
	}

	resolver.setFail(nil)
	rec.dropUnusedNames(nil)
	got = rec.resolve(context.Background(), rec.devices())
	if len(got["switch.example"]) != 2 || !got["switch.example"][1].Equal(net.ParseIP("192.0.2.9")) {
		t.Fatalf("resolved %+v", got)
	}

	rec.SetDevices([]Device{{Name: "other", Address: "other.example"}})
	rec.cacheMu.Lock()
	_, kept := rec.names["switch.example"]
	rec.cacheMu.Unlock()
	if kept {
		t.Fatal("unused hostname stayed in the cache")
	}
	_ = rec.lookupHost(context.Background(), "other.example")

	ips, err := (GoResolver{}).Lookup(context.Background(), "localhost")
	if err != nil || len(ips) == 0 {
		t.Fatalf("localhost lookup = %v err=%v", ips, err)
	}

	rec.Resolver = nil
	if rec.doLookup(context.Background(), "localhost") == nil {
		t.Fatal("default resolver returned no address for localhost")
	}
}

func TestLookupHostWaitsAndCancels(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	resolver := &holdResolver{started: started, release: release, ips: []net.IP{net.ParseIP("192.0.2.9")}}
	rec := &Receiver{Resolver: resolver, Clock: clock.NewFake(time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC))}

	firstDone := make(chan []net.IP, 1)
	go func() { firstDone <- rec.lookupHost(context.Background(), "switch.example") }()
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("lookup did not start")
	}

	ctx, cancel := context.WithCancel(context.Background())
	waitDone := make(chan []net.IP, 1)
	go func() { waitDone <- rec.lookupHost(ctx, "switch.example") }()
	cancel()
	select {
	case ips := <-waitDone:
		if ips != nil {
			t.Fatalf("canceled waiter got %+v", ips)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("canceled waiter did not return")
	}
	close(release)
	select {
	case ips := <-firstDone:
		if len(ips) != 1 || !ips[0].Equal(net.ParseIP("192.0.2.9")) {
			t.Fatalf("first lookup %+v", ips)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("first lookup did not finish")
	}

	joined := make(chan []net.IP, 1)
	started2 := make(chan struct{})
	release2 := make(chan struct{})
	rec.Resolver = &holdResolver{started: started2, release: release2, ips: []net.IP{net.ParseIP("192.0.2.10")}}
	rec.dropUnusedNames(nil)
	go func() { joined <- rec.lookupHost(context.Background(), "other.example") }()
	select {
	case <-started2:
	case <-time.After(2 * time.Second):
		t.Fatal("second lookup did not start")
	}
	wait2 := make(chan []net.IP, 1)
	go func() { wait2 <- rec.lookupHost(context.Background(), "other.example") }()
	close(release2)
	select {
	case ips := <-wait2:
		if len(ips) != 1 || !ips[0].Equal(net.ParseIP("192.0.2.10")) {
			t.Fatalf("joined lookup %+v", ips)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("joined lookup did not finish")
	}
	<-joined
}

func TestRefreshHostSkipsInFlight(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	rec := &Receiver{
		Resolver: &holdResolver{started: started, release: release, ips: []net.IP{net.ParseIP("192.0.2.9")}},
		Clock:    clock.NewFake(time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)),
	}
	rec.refreshHost("switch.example")
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("refresh did not start")
	}
	rec.refreshHost("switch.example")
	done := make(chan []net.IP, 1)
	go func() { done <- rec.lookupHost(context.Background(), "switch.example") }()
	close(release)
	select {
	case ips := <-done:
		if len(ips) != 1 || !ips[0].Equal(net.ParseIP("192.0.2.9")) {
			t.Fatalf("refresh lookup %+v", ips)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("refresh did not finish")
	}
}

func TestMatchInterfaceRejectsBadIndexAndAddress(t *testing.T) {
	devices := []Device{
		{Name: "switch", Address: "", Ifaces: []Iface{{Name: "lo", Index: 1}}},
		{Name: "", Address: "192.0.2.9", Ifaces: []Iface{{Name: "lo", Index: 1}}},
		{Name: "switch", Address: "192.0.2.9", Ifaces: []Iface{{Name: "lo", Index: 1}}},
	}
	if _, ok := MatchInterface(devices, []net.IP{net.ParseIP("192.0.2.9")}, nil, 0); ok {
		t.Fatal("index 0 matched")
	}
	got, ok := MatchInterface(devices, []net.IP{net.ParseIP("192.0.2.9")}, nil, 1)
	if !ok || got != "192.0.2.9/lo" {
		t.Fatalf("%q %t", got, ok)
	}
	if _, ok := MatchInterface([]Device{{Name: "switch", Address: "192.0.2.9", Ifaces: []Iface{{Name: "lo", Index: 1}}}}, []net.IP{net.ParseIP("192.0.2.8")}, nil, 1); ok {
		t.Fatal("literal address matched the wrong candidate")
	}
	resolved := map[string][]net.IP{"switch.example": {net.ParseIP("192.0.2.8")}}
	if _, ok := MatchInterface([]Device{{Name: "switch", Address: "switch.example", Ifaces: []Iface{{Name: "lo", Index: 1}}}}, []net.IP{net.ParseIP("192.0.2.9")}, resolved, 1); ok {
		t.Fatal("hostname matched a different resolved IP")
	}
}

func TestConsumeStopsWhenContextCanceled(t *testing.T) {
	rec := &Receiver{Store: nopStore{}, Security: trapPublic}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	packets := make(chan datagram, 1)
	packets <- datagram{payload: linkPacket(t, parse.OIDLinkDown, 1), addr: mustUDP(t, "192.0.2.9:161")}
	close(packets)
	rec.consume(ctx, packets)

	var logs bytes.Buffer
	rec.Log = log.New(&logs, "", 0)
	rec.consumeOne(context.Background(), datagram{payload: []byte("nope"), addr: mustUDP(t, "192.0.2.9:161")})
	if !bytes.Contains(logs.Bytes(), []byte("trap:")) {
		t.Fatalf("ingest error was not logged: %s", logs.String())
	}
}

func TestPrefetchSkipsDuplicateAndLiteral(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	rec := &Receiver{
		Resolver: &holdResolver{started: started, release: release, ips: []net.IP{net.ParseIP("192.0.2.9")}},
		Clock:    clock.NewFake(time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)),
	}
	rec.prefetch([]Device{
		{Address: ""},
		{Address: "192.0.2.9"},
		{Address: "switch.example"},
		{Address: "switch.example"},
	})
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("prefetch did not look up the hostname")
	}
	done := make(chan []net.IP, 1)
	go func() { done <- rec.lookupHost(context.Background(), "switch.example") }()
	close(release)
	select {
	case ips := <-done:
		if len(ips) != 1 || !ips[0].Equal(net.ParseIP("192.0.2.9")) {
			t.Fatalf("prefetch lookup %+v", ips)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("prefetch lookup did not finish")
	}
}

func TestServeReportsReadError(t *testing.T) {
	rec := &Receiver{
		Listen: "127.0.0.1:0",
		Store:  nopStore{},
		Net:    errorNet{err: errors.New("udp read")},
	}
	if err := rec.Bind(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	errCh := make(chan error, 1)
	go func() { errCh <- rec.Serve(ctx) }()
	select {
	case err := <-errCh:
		if err == nil {
			t.Fatal("serve hid the read error")
		}
	case <-time.After(2 * time.Second):
		cancel()
		t.Fatal("serve did not return the read error")
	}
}

type nopStore struct{}

func (nopStore) AppendTraps(context.Context, []model.TrapEvent) error { return nil }

type errStore struct{ err error }

func (e errStore) AppendTraps(context.Context, []model.TrapEvent) error { return e.err }

type signalStore struct {
	got chan model.TrapEvent
}

func (s *signalStore) AppendTraps(_ context.Context, traps []model.TrapEvent) error {
	s.got <- traps[0]
	return nil
}

type errAlert struct{ err error }

func (e errAlert) Alert(context.Context, model.Alert) error { return e.err }

type linkCall struct {
	target string
	up     bool
}

type recordLink struct {
	got chan linkCall
}

func (r *recordLink) ApplyLink(_ context.Context, target string, up bool, _ time.Time) error {
	r.got <- linkCall{target: target, up: up}
	return nil
}

type failNet struct{}

func (failNet) ListenPacket(string, string) (listen.PacketConn, error) {
	return nil, errors.New("listen failed")
}
func (failNet) Listen(string, string) (listen.Listener, error) {
	return nil, errors.New("no stream")
}

type errorNet struct{ err error }

func (n errorNet) ListenPacket(string, string) (listen.PacketConn, error) {
	return &scriptConn{errs: []error{n.err}}, nil
}
func (errorNet) Listen(string, string) (listen.Listener, error) {
	return nil, errors.New("no stream")
}

type scriptRead struct {
	n    int
	data []byte
	addr net.Addr
}

type scriptConn struct {
	mu      sync.Mutex
	reads   []scriptRead
	errs    []error
	block   chan struct{}
	started chan struct{}
	closed  bool
}

func (c *scriptConn) ReadFrom(p []byte) (int, net.Addr, error) {
	c.mu.Lock()
	if c.started != nil {
		select {
		case <-c.started:
		default:
			close(c.started)
		}
	}
	if c.closed {
		c.mu.Unlock()
		return 0, nil, net.ErrClosed
	}
	if len(c.errs) > 0 {
		err := c.errs[0]
		c.errs = c.errs[1:]
		c.mu.Unlock()
		return 0, nil, err
	}
	if len(c.reads) > 0 {
		rd := c.reads[0]
		c.reads = c.reads[1:]
		c.mu.Unlock()
		copy(p, rd.data)
		return rd.n, rd.addr, nil
	}
	block := c.block
	c.mu.Unlock()
	if block != nil {
		<-block
	}
	return 0, nil, net.ErrClosed
}

func (c *scriptConn) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closed = true
	if c.block != nil {
		select {
		case <-c.block:
		default:
			close(c.block)
		}
	}
	return nil
}
func (c *scriptConn) LocalAddr() net.Addr             { return addrFake{} }
func (c *scriptConn) SetReadDeadline(time.Time) error { return nil }

type addrFake struct{}

func (addrFake) Network() string { return "fake" }
func (addrFake) String() string  { return "fake" }

type timeoutError struct{}

func (timeoutError) Error() string   { return "timeout" }
func (timeoutError) Timeout() bool   { return true }
func (timeoutError) Temporary() bool { return true }

type failThenOK struct {
	mu   sync.Mutex
	fail error
	ips  []net.IP
}

func (f *failThenOK) Lookup(context.Context, string) ([]net.IP, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail != nil {
		return nil, f.fail
	}
	return f.ips, nil
}

func (f *failThenOK) setFail(err error) {
	f.mu.Lock()
	f.fail = err
	f.mu.Unlock()
}

type holdResolver struct {
	started chan struct{}
	release <-chan struct{}
	ips     []net.IP
}

func (h *holdResolver) Lookup(ctx context.Context, host string) ([]net.IP, error) {
	select {
	case <-h.started:
	default:
		close(h.started)
	}
	select {
	case <-h.release:
		return h.ips, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func coldStartPacket(t *testing.T) []byte {
	t.Helper()
	return marshalPacket(t, gosnmp.SnmpPacket{
		Version:   gosnmp.Version2c,
		Community: "public",
		PDUType:   gosnmp.SNMPv2Trap,
		RequestID: 1,
		Variables: []gosnmp.SnmpPDU{
			{Name: ".1.3.6.1.2.1.1.3.0", Type: gosnmp.TimeTicks, Value: uint32(1000)},
			{Name: ".1.3.6.1.6.3.1.1.4.1.0", Type: gosnmp.ObjectIdentifier, Value: "." + parse.OIDColdStart},
		},
	})
}

func linkDownNoIndex(t *testing.T) []byte {
	t.Helper()
	return marshalPacket(t, gosnmp.SnmpPacket{
		Version:   gosnmp.Version2c,
		Community: "public",
		PDUType:   gosnmp.SNMPv2Trap,
		RequestID: 1,
		Variables: []gosnmp.SnmpPDU{
			{Name: ".1.3.6.1.2.1.1.3.0", Type: gosnmp.TimeTicks, Value: uint32(1000)},
			{Name: ".1.3.6.1.6.3.1.1.4.1.0", Type: gosnmp.ObjectIdentifier, Value: "." + parse.OIDLinkDown},
		},
	})
}

func v1LinkDownPacket(t *testing.T, agent string, index int) []byte {
	t.Helper()
	return marshalPacket(t, gosnmp.SnmpPacket{
		Version:      gosnmp.Version1,
		Community:    "public",
		PDUType:      gosnmp.Trap,
		Enterprise:   ".1.3.6.1.6.3.1.1.5",
		AgentAddress: agent,
		GenericTrap:  2,
		SpecificTrap: 0,
		Timestamp:    1,
		Variables: []gosnmp.SnmpPDU{{
			Name:  ".1.3.6.1.2.1.2.2.1.1." + strconv.Itoa(index),
			Type:  gosnmp.Integer,
			Value: index,
		}},
	})
}

func marshalPacket(t *testing.T, pkt gosnmp.SnmpPacket) []byte {
	t.Helper()
	raw, err := pkt.MarshalMsg()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
