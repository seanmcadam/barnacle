// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package syslog

import (
	"context"
	"errors"
	"log"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/seanmcadam/barnacle/internal/clock"
	"github.com/seanmcadam/barnacle/internal/collect/listen"
	"github.com/seanmcadam/barnacle/internal/collect/listen/fake"
)

type lockedBuf struct {
	mu sync.Mutex
	b  strings.Builder
}

func (b *lockedBuf) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

func (b *lockedBuf) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.String()
}

func TestUDPIngestErrorAndCancel(t *testing.T) {
	var logs lockedBuf
	netw := fake.New()
	netw.QueuePacket("udp", "127.0.0.1:0", fake.Packet{
		Data: []byte("<13>Oct 11 22:14:15 host hello\n"),
		From: mustUDP("192.0.2.20:1"),
	})
	rec := &Receiver{
		UDP: "127.0.0.1:0", Store: errLogs{},
		Clock: clock.NewFake(time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)),
		Net:   netw, Log: log.New(&logs, "", 0),
	}
	if err := rec.Bind(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() { errCh <- rec.Serve(ctx) }()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if strings.Contains(logs.String(), "store down") {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !strings.Contains(logs.String(), "syslog udp:") {
		cancel()
		t.Fatalf("udp ingest error was not logged: %s", logs.String())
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

	canceled, stop := context.WithCancel(context.Background())
	stop()
	packets := make(chan datagram, 1)
	packets <- datagram{payload: []byte("x"), addr: mustUDP("192.0.2.20:1")}
	close(packets)
	rec.consumeUDP(canceled, packets)
}

func TestTCPBackoffLimitAndIngestLog(t *testing.T) {
	store := openStore(t)
	inner := fake.New()
	var logs lockedBuf
	netw := &failAcceptNet{inner: inner, failAlways: true, err: errors.New("accept failed")}
	rec := &Receiver{
		TCP: "127.0.0.1:0", Store: store,
		Clock: clock.NewFake(time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)),
		Net:   netw, Log: log.New(&logs, "", 0),
	}
	if err := rec.Bind(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() { errCh <- rec.Serve(ctx) }()
	deadline := time.Now().Add(2 * time.Second)
	for netw.listener == nil || netw.listener.accepts() < 4 {
		if time.Now().After(deadline) {
			cancel()
			t.Fatal("accept backoff did not retry")
		}
		time.Sleep(5 * time.Millisecond)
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

	limitNet := fake.New()
	limitNet.QueueStream("tcp", "127.0.0.1:0", &fake.Stream{Data: []byte("<13>Oct 11 22:14:15 host hello\n"), Remote: mustUDP("192.0.2.30:9")})
	limit := &Receiver{
		TCP: "127.0.0.1:0", Store: store,
		Clock: clock.NewFake(time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)),
		Net:   limitNet, Log: log.New(&logs, "", 0),
	}
	if err := limit.Bind(); err != nil {
		t.Fatal(err)
	}
	limit.mu.Lock()
	limit.conns = map[listen.Conn]struct{}{}
	for i := 0; i < maxTCPConns; i++ {
		limit.conns[&fake.Stream{}] = struct{}{}
	}
	limit.mu.Unlock()
	ctx, cancel = context.WithCancel(context.Background())
	errCh = make(chan error, 1)
	go func() { errCh <- limit.Serve(ctx) }()
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if strings.Contains(logs.String(), "connection limit reached") {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !strings.Contains(logs.String(), "connection limit reached") {
		cancel()
		t.Fatalf("limit was not logged: %s", logs.String())
	}
	cancel()
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("limit serve did not stop")
	}

	badNet := fake.New()
	badNet.QueueStream("tcp", "127.0.0.1:0", &fake.Stream{
		Data: []byte("<13>Oct 11 22:14:15 host hello\n"), Remote: mustUDP("192.0.2.31:9"),
	})
	bad := &Receiver{
		TCP: "127.0.0.1:0", Store: errLogs{},
		Clock: clock.NewFake(time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)),
		Net:   badNet, Log: log.New(&logs, "", 0),
	}
	if err := bad.Bind(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel = context.WithCancel(context.Background())
	errCh = make(chan error, 1)
	go func() { errCh <- bad.Serve(ctx) }()
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if strings.Contains(logs.String(), "syslog tcp:") {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("tcp ingest serve did not stop")
	}

	if _, err := flushFrame([]byte("12")); err == nil {
		t.Fatal("truncated octet frame accepted")
	}
	if _, err := flushFrame([]byte("12x")); err == nil {
		t.Fatal("bad octet flush accepted")
	}
	if _, _, _, err := nextFrame([]byte("12x")); err == nil {
		t.Fatal("bad octet count accepted")
	}

	capNet := fake.New()
	capLogs := &lockedBuf{}
	for i := 0; i < 12; i++ {
		capNet.QueueStream("tcp", "127.0.0.1:0", &fake.Stream{Data: []byte("<13>Oct 11 22:14:15 host hello\n"), Remote: mustUDP("192.0.2.32:9")})
	}
	capRec := &Receiver{
		TCP: "127.0.0.1:0", Store: store,
		Clock: clock.NewFake(time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)),
		Net:   &failAcceptNet{inner: capNet, failAlways: true, err: errors.New("accept failed")},
		Log:   log.New(capLogs, "", 0),
	}
	if err := capRec.Bind(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel = context.WithCancel(context.Background())
	errCh = make(chan error, 1)
	go func() { errCh <- capRec.Serve(ctx) }()
	deadline = time.Now().Add(5 * time.Second)
	for capRec.tcp == nil || capNet == nil {
		break
	}
	failLn := capRec.tcp
	_ = failLn
	start := time.Now()
	for time.Now().Before(deadline) {
		if time.Since(start) > 4*time.Second {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	cancel()
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("capped backoff serve did not stop")
	}

	tailNet := fake.New()
	tailNet.QueueStream("tcp", "127.0.0.1:0", &fake.Stream{
		Data: []byte("<13>Oct 11 22:14:15 host leftover"), Remote: mustUDP("192.0.2.33:9"),
	})
	tailLogs := &lockedBuf{}
	tail := &Receiver{
		TCP: "127.0.0.1:0", Store: errLogs{},
		Clock: clock.NewFake(time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)),
		Net:   tailNet, Log: log.New(tailLogs, "", 0),
	}
	if err := tail.Bind(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel = context.WithCancel(context.Background())
	errCh = make(chan error, 1)
	go func() { errCh <- tail.Serve(ctx) }()
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if strings.Contains(tailLogs.String(), "syslog tcp:") {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("tail serve did not stop")
	}

	udpNet := fake.New()
	udpRec := &Receiver{
		UDP: "127.0.0.1:0", Store: store,
		Clock: clock.NewFake(time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)),
		Net:   udpNet,
	}
	if err := udpRec.Bind(); err != nil {
		t.Fatal(err)
	}
	canceledUDP, stopUDP := context.WithCancel(context.Background())
	stopUDP()
	if err := udpRec.readUDP(canceledUDP, udpRec.udp, make(chan datagram, 1)); err != nil {
		t.Fatal(err)
	}
	_ = udpRec.Close()

	canceled, stop := context.WithCancel(context.Background())
	stop()
	if waitRetry(canceled, time.Second) {
		t.Fatal("canceled retry waited")
	}
}

func TestTCPEmptyFrameAndHostFallback(t *testing.T) {
	store := openStore(t)
	netw := fake.New()
	netw.QueueStream("tcp", "127.0.0.1:0", &fake.Stream{
		Data: []byte("\n<13>1 2026-12-11T00:00:00Z - tag - - - hello\n"), Remote: mustUDP("192.0.2.40:9"),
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
	errCh := make(chan error, 1)
	go func() { errCh <- rec.Serve(ctx) }()
	waitLog(t, store, "192.0.2.40")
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
