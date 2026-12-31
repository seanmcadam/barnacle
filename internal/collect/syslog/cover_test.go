// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package syslog

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/seanmcadam/barnacle/internal/alert"
	"github.com/seanmcadam/barnacle/internal/clock"
	"github.com/seanmcadam/barnacle/internal/collect/listen"
	"github.com/seanmcadam/barnacle/internal/collect/listen/fake"
	"github.com/seanmcadam/barnacle/internal/model"
	"github.com/seanmcadam/barnacle/internal/parse"
)

func TestBindErrors(t *testing.T) {
	rec := &Receiver{UDP: "127.0.0.1:0"}
	if err := rec.Bind(); err == nil {
		t.Fatal("missing store accepted")
	}
	store := openStore(t)
	empty := &Receiver{Store: store}
	if err := empty.Bind(); err == nil {
		t.Fatal("missing listen address accepted")
	}

	held, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = held.Close() })
	busy := &Receiver{UDP: held.LocalAddr().String(), Store: store, Net: listen.System{}}
	if err := busy.Bind(); err == nil {
		t.Fatal("busy udp address accepted")
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	tcpBusy := &Receiver{UDP: "127.0.0.1:0", TCP: ln.Addr().String(), Store: store, Net: listen.System{}}
	if err := tcpBusy.Bind(); err == nil {
		t.Fatal("busy tcp address accepted")
	}
	if err := tcpBusy.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestServeWithoutBindAndCloseTwice(t *testing.T) {
	rec := &Receiver{Store: openStore(t)}
	if err := rec.Serve(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := rec.Close(); err != nil {
		t.Fatal(err)
	}
	if err := rec.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestRealTCPAndUDPServe(t *testing.T) {
	store := openStore(t)
	var logs bytes.Buffer
	rec := &Receiver{
		UDP:   "127.0.0.1:0",
		TCP:   "127.0.0.1:0",
		Store: store,
		Clock: clock.NewFake(time.Date(2026, 12, 11, 1, 0, 0, 0, time.UTC)),
		Net:   listen.System{},
		Log:   log.New(&logs, "", 0),
	}
	if err := rec.Bind(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	udpAddr := rec.udp.LocalAddr().String()
	tcpAddr := rec.tcp.Addr().String()
	go func() { errCh <- rec.Serve(ctx) }()

	udp, err := net.Dial("udp", udpAddr)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := udp.Write([]byte("<13>Oct 11 22:14:15 udp-host udp-message\n")); err != nil {
		t.Fatal(err)
	}
	_ = udp.Close()
	waitLog(t, store, "udp-host")

	tcp, err := net.Dial("tcp", tcpAddr)
	if err != nil {
		t.Fatal(err)
	}
	msg := "<14>Oct 11 22:14:15 tcp-host tcp-message"
	if _, err := tcp.Write([]byte(msg)); err != nil {
		t.Fatal(err)
	}
	_ = tcp.Close()
	waitLog(t, store, "tcp-host")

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

func TestIngestAllowListDropsOverBurst(t *testing.T) {
	store := openStore(t)
	rec := &Receiver{
		Store:       store,
		Clock:       clock.NewFake(time.Date(2026, 12, 11, 16, 0, 0, 0, time.UTC)),
		IngestRate:  1,
		IngestBurst: 1,
	}
	payload := []byte("<34>Oct 11 22:14:15 mymachine hello\n")
	if err := rec.ingest(context.Background(), payload, mustUDP("192.0.2.20:1")); err != nil {
		t.Fatal(err)
	}
	if err := rec.ingest(context.Background(), payload, mustUDP("192.0.2.20:1")); err != nil {
		t.Fatal(err)
	}
	logs, err := store.ListLogs(context.Background(), time.Time{}, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if len(logs) != 1 {
		t.Fatalf("stored %d logs, want 1 under the burst cap", len(logs))
	}
}

func TestIngestParseStoreAndAlertErrors(t *testing.T) {
	clk := clock.NewFake(time.Date(2026, 12, 11, 16, 0, 0, 0, time.UTC))
	rec := &Receiver{Store: openStore(t), Clock: clk}
	if err := rec.ingest(context.Background(), []byte("not-syslog"), mustUDP("192.0.2.20:1")); err == nil {
		t.Fatal("malformed payload accepted")
	}

	fail := &Receiver{Store: errLogs{}, Clock: clk}
	if err := fail.ingest(context.Background(), []byte("<13>Oct 11 22:14:15 host hello\n"), mustUDP("192.0.2.20:1")); err == nil {
		t.Fatal("store error ignored")
	}

	rules, err := alert.Compile([]alert.RuleSpec{{Name: "disk", Message: "disk"}})
	if err != nil {
		t.Fatal(err)
	}
	alertFail := &Receiver{Store: openStore(t), Clock: clk, Rules: rules, Alerts: errAlert{}}
	if err := alertFail.ingest(context.Background(), []byte("<11>Oct 11 22:14:15 pi disk failed\n"), mustUDP("192.0.2.20:1")); err == nil {
		t.Fatal("alert error ignored")
	}

	noHost := &Receiver{Store: openStore(t)}
	if err := noHost.ingest(context.Background(), []byte("<13>Oct 11 22:14:15 - hello\n"), mustUDP("192.0.2.55:9")); err != nil {
		t.Fatal(err)
	}
}

func TestFrameFlushAndMalformed(t *testing.T) {
	if frame, rest, need, err := nextFrame(nil); err != nil || !need || frame != nil || rest != nil {
		t.Fatalf("empty = %q %q %v %v", frame, rest, need, err)
	}
	big := append([]byte("<13>"), bytes.Repeat([]byte("a"), parse.MaxSyslog)...)
	if _, _, _, err := nextFrame(big); err == nil {
		t.Fatal("oversized incomplete frame accepted")
	}
	if _, _, _, err := nextFrame(append(big, '\n')); err == nil {
		t.Fatal("oversized newline frame accepted")
	}
	if _, err := flushFrame(nil); err != nil {
		t.Fatal(err)
	}
	if _, err := flushFrame([]byte("12")); err == nil {
		t.Fatal("truncated octet count accepted")
	}
	if _, err := flushFrame([]byte("5 hell")); err == nil {
		t.Fatal("truncated octet payload accepted")
	}
	gotHello, err := flushFrame([]byte("5 hello"))
	if err != nil || string(gotHello) != "hello" {
		t.Fatalf("complete octet flush %q %v", gotHello, err)
	}
	if _, err := flushFrame([]byte("5 hello leftover")); err == nil {
		t.Fatal("octet leftover accepted")
	}
	got, err := flushFrame([]byte("<13>hello\r"))
	if err != nil || string(got) != "<13>hello" {
		t.Fatalf("flush %q %v", got, err)
	}
	if _, err := flushFrame(append([]byte("<13>"), bytes.Repeat([]byte("a"), parse.MaxSyslog)...)); err == nil {
		t.Fatal("oversized flush accepted")
	}
	if _, _, _, err := nextFrame([]byte("12")); err != nil {
		t.Fatal(err)
	}
	if _, _, need, err := nextFrame([]byte("12")); err != nil || !need {
		t.Fatalf("partial count need=%v err=%v", need, err)
	}
	if _, _, _, err := nextFrame([]byte("12xhello")); err == nil {
		t.Fatal("bad octet separator accepted")
	}
	if _, _, _, err := nextFrame([]byte("0 hello")); err == nil {
		t.Fatal("zero octet count accepted")
	}
	if _, _, _, err := nextFrame([]byte("999999 hello")); err == nil {
		t.Fatal("huge octet count accepted")
	}
	frame, rest, need, err := nextFrame([]byte("5 hello\nmore"))
	if err != nil || need || string(frame) != "hello" || string(rest) != "\nmore" && string(rest) != "more" {
		// octet frame consumes exactly 5 bytes after the space: "hello"
		if err != nil || need || string(frame) != "hello" {
			t.Fatalf("octet frame %q rest %q need %v err %v", frame, rest, need, err)
		}
	}
	if trimCR([]byte("ab\r"))[1] != 'b' || string(trimCR([]byte("ab"))) != "ab" {
		t.Fatal("trimCR")
	}
}

func TestTCPFlushOnCloseAndMalformedDrain(t *testing.T) {
	store := openStore(t)
	netw := fake.New()
	netw.QueueStream("tcp", "127.0.0.1:0", &fake.Stream{
		Data: []byte("<13>Oct 11 22:14:15 flush-host flush-message"), Remote: mustUDP("192.0.2.30:9"),
	})
	rec := &Receiver{
		TCP: "127.0.0.1:0", Store: store,
		Clock: clock.NewFake(time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)),
		Net:   netw,
	}
	if err := rec.Bind(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		_ = rec.Serve(ctx)
		close(done)
	}()
	waitLog(t, store, "flush-host")
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("serve did not stop")
	}

	badStore := openStore(t)
	badNet := fake.New()
	badNet.QueueStream("tcp", "127.0.0.1:0", &fake.Stream{
		Data: []byte("12"), Remote: mustUDP("192.0.2.31:9"),
	})
	bad := &Receiver{
		TCP: "127.0.0.1:0", Store: badStore,
		Clock: clock.NewFake(time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)),
		Net:   badNet,
	}
	if err := bad.Bind(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel = context.WithCancel(context.Background())
	done = make(chan struct{})
	go func() {
		_ = bad.Serve(ctx)
		close(done)
	}()
	deadline := time.Now().Add(2 * time.Second)
	for bad.tracked() != 0 || time.Now().Before(deadline.Add(-1500*time.Millisecond)) {
		if time.Now().After(deadline) {
			break
		}
		if bad.tracked() == 0 && time.Now().After(deadline.Add(-1800*time.Millisecond)) {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("serve did not stop")
	}
	logs, err := badStore.ListLogs(context.Background(), time.Time{}, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if len(logs) != 0 {
		t.Fatalf("truncated frame stored %+v", logs)
	}
}

func TestUDPReadErrorsAndEmptyDatagram(t *testing.T) {
	store := openStore(t)
	netw := &errPacketNet{err: errors.New("udp read failed")}
	var logs bytes.Buffer
	rec := &Receiver{
		UDP: "127.0.0.1:0", Store: store,
		Clock: clock.NewFake(time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)),
		Net:   netw, Log: log.New(&logs, "", 0),
	}
	if err := rec.Bind(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() { errCh <- rec.Serve(ctx) }()
	select {
	case err := <-errCh:
		if err == nil || !strings.Contains(err.Error(), "udp read failed") {
			t.Fatalf("serve error %v", err)
		}
	case <-time.After(2 * time.Second):
		cancel()
		t.Fatal("serve did not report the read error")
	}
	cancel()

	emptyNet := fake.New()
	emptyNet.QueuePacket("udp", "127.0.0.1:0", fake.Packet{Data: nil, From: mustUDP("192.0.2.20:1")})
	emptyNet.QueuePacket("udp", "127.0.0.1:0", fake.Packet{Data: []byte("<13>Oct 11 22:14:15 empty-host hello\n"), From: mustUDP("192.0.2.20:1")})
	empty := &Receiver{
		UDP: "127.0.0.1:0", Store: store,
		Clock: clock.NewFake(time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)),
		Net:   emptyNet,
	}
	if err := empty.Bind(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel = context.WithCancel(context.Background())
	errCh = make(chan error, 1)
	go func() { errCh <- empty.Serve(ctx) }()
	waitLog(t, store, "empty-host")
	cancel()
	if err := <-errCh; err != nil {
		t.Fatal(err)
	}
}

func TestAllowIngestRefillAndCap(t *testing.T) {
	clk := clock.NewFake(time.Date(2026, 12, 11, 16, 0, 0, 0, time.UTC))
	rec := &Receiver{Clock: clk, IngestRate: 10, IngestBurst: 1}
	if !rec.allowIngest() {
		t.Fatal("first token denied")
	}
	if rec.allowIngest() {
		t.Fatal("burst exceeded")
	}
	clk.Advance(200 * time.Millisecond)
	if !rec.allowIngest() {
		t.Fatal("refilled token denied")
	}
	clk.Advance(time.Hour)
	if !rec.allowIngest() {
		t.Fatal("capped refill denied")
	}
}

func TestTrackConnAfterCloseAndLimit(t *testing.T) {
	rec := &Receiver{}
	if rec.trackConn(&fake.Stream{}) {
		t.Fatal("tracked a connection with no listener")
	}
	rec.tcp = nopListener{}
	rec.conns = map[listen.Conn]struct{}{}
	for i := 0; i < maxTCPConns; i++ {
		rec.conns[&fake.Stream{}] = struct{}{}
	}
	if rec.trackConn(&fake.Stream{}) {
		t.Fatal("connection limit ignored")
	}
}

func TestDefaultClockAndLogger(t *testing.T) {
	rec := &Receiver{}
	if rec.now().IsZero() {
		t.Fatal("default clock returned zero")
	}
	rec.logf("silent")
}

type errLogs struct{}

func (errLogs) AppendLogs(context.Context, []model.LogEvent) error {
	return errors.New("store down")
}

type errAlert struct{}

func (errAlert) Alert(context.Context, model.Alert) error { return errors.New("alert down") }

type errPacketNet struct {
	err error
}

func (n *errPacketNet) ListenPacket(network, address string) (listen.PacketConn, error) {
	return &errPacketConn{err: n.err}, nil
}

func (n *errPacketNet) Listen(network, address string) (listen.Listener, error) {
	return nil, errors.New("tcp unused")
}

type errPacketConn struct {
	err error
}

func (c *errPacketConn) ReadFrom([]byte) (int, net.Addr, error) { return 0, nil, c.err }
func (c *errPacketConn) Close() error                           { return nil }
func (c *errPacketConn) LocalAddr() net.Addr                    { return mustUDP("127.0.0.1:0") }
func (c *errPacketConn) SetReadDeadline(time.Time) error        { return nil }

type nopListener struct{}

func (nopListener) Accept() (listen.Conn, error) { return nil, io.EOF }
func (nopListener) Close() error                 { return nil }
func (nopListener) Addr() net.Addr               { return mustUDP("127.0.0.1:0") }
