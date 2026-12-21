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
	"sync"
	"testing"
	"time"

	"github.com/seanmcadam/barnacle/internal/clock"
	"github.com/seanmcadam/barnacle/internal/collect/listen"
	"github.com/seanmcadam/barnacle/internal/collect/listen/fake"
)

func TestTCPAcceptRetriesTransientError(t *testing.T) {
	t.Run("a later connection is read after a non-close Accept error", func(t *testing.T) {
		store := openStore(t)
		inner := fake.New()
		first := []byte("<13>Oct 11 22:14:15 first first-message\n")
		second := []byte("<13>Oct 11 22:14:15 second second-message\n")
		inner.QueueStream("tcp", "127.0.0.1:0", &fake.Stream{Data: first, Remote: mustUDP("192.0.2.30:9")})
		inner.QueueStream("tcp", "127.0.0.1:0", &fake.Stream{Data: second, Remote: mustUDP("192.0.2.31:9")})
		var logs bytes.Buffer
		netw := &failAcceptNet{inner: inner, failAt: 2, err: errors.New("temporary accept failure")}
		rec := &Receiver{
			TCP:   "127.0.0.1:0",
			Store: store,
			Clock: clock.NewFake(time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)),
			Net:   netw,
			Log:   log.New(&logs, "", 0),
		}
		if err := rec.Bind(); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		errCh := make(chan error, 1)
		go func() { errCh <- rec.Serve(ctx) }()
		waitLog(t, store, "first")
		waitLog(t, store, "second")
		cancel()
		if err := <-errCh; err != nil {
			t.Fatal(err)
		}
		if !bytes.Contains(logs.Bytes(), []byte("temporary accept failure")) {
			t.Fatalf("accept error was not logged: %s", logs.String())
		}
		if netw.listener.accepts() < 3 {
			t.Fatalf("accepts=%d, want retry after the transient error", netw.listener.accepts())
		}
	})
}

func TestTCPAcceptErrorStopsOnCancel(t *testing.T) {
	t.Run("Serve returns when the context ends during Accept backoff", func(t *testing.T) {
		store := openStore(t)
		inner := fake.New()
		netw := &failAcceptNet{inner: inner, failAlways: true, err: errors.New("accept failed")}
		rec := &Receiver{
			TCP:   "127.0.0.1:0",
			Store: store,
			Clock: clock.NewFake(time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)),
			Net:   netw,
		}
		if err := rec.Bind(); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		errCh := make(chan error, 1)
		go func() { errCh <- rec.Serve(ctx) }()
		deadline := time.Now().Add(time.Second)
		for netw.listener == nil || netw.listener.accepts() < 1 {
			if time.Now().After(deadline) {
				t.Fatal("Accept was not called")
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
	})
}

func TestTCPIdleTimeoutClosesSilentClient(t *testing.T) {
	t.Run("a silent TCP client is closed after the idle read deadline", func(t *testing.T) {
		store := openStore(t)
		netw := fake.New()
		idle := &fake.Stream{Hold: true, Remote: mustUDP("192.0.2.40:9")}
		netw.QueueStream("tcp", "127.0.0.1:0", idle)
		later := []byte("<13>Oct 11 22:14:15 later later-message\n")
		netw.QueueStream("tcp", "127.0.0.1:0", &fake.Stream{Data: later, Remote: mustUDP("192.0.2.41:9")})
		rec := &Receiver{
			TCP:   "127.0.0.1:0",
			Store: store,
			Clock: clock.NewFake(time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)),
			Net:   netw,
			idle:  40 * time.Millisecond,
		}
		if err := rec.Bind(); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		errCh := make(chan error, 1)
		go func() { errCh <- rec.Serve(ctx) }()
		deadline := time.Now().Add(2 * time.Second)
		for !idle.Closed() {
			if time.Now().After(deadline) {
				t.Fatal("idle connection was not closed")
			}
			time.Sleep(5 * time.Millisecond)
		}
		waitLog(t, store, "later")
		cancel()
		if err := <-errCh; err != nil {
			t.Fatal(err)
		}
	})
}

func TestTCPShutdownClosesIdleClient(t *testing.T) {
	t.Run("cancel closes an idle TCP client without waiting for the idle deadline", func(t *testing.T) {
		store := openStore(t)
		netw := fake.New()
		idle := &fake.Stream{Hold: true, Remote: mustUDP("192.0.2.42:9")}
		netw.QueueStream("tcp", "127.0.0.1:0", idle)
		rec := &Receiver{
			TCP:   "127.0.0.1:0",
			Store: store,
			Clock: clock.NewFake(time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)),
			Net:   netw,
			idle:  30 * time.Second,
		}
		if err := rec.Bind(); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		errCh := make(chan error, 1)
		go func() { errCh <- rec.Serve(ctx) }()
		deadline := time.Now().Add(time.Second)
		for rec.tracked() == 0 {
			if time.Now().After(deadline) {
				t.Fatal("idle connection was not accepted")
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
		if !idle.Closed() {
			t.Fatal("idle connection stayed open after shutdown")
		}
	})
}

func TestRealTCPIdleTimeout(t *testing.T) {
	store := openStore(t)
	rec := &Receiver{
		TCP:   "127.0.0.1:0",
		Store: store,
		Clock: clock.NewFake(time.Date(2026, 12, 11, 1, 0, 0, 0, time.UTC)),
		Net:   listen.System{},
		idle:  50 * time.Millisecond,
	}
	if err := rec.Bind(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	errCh := make(chan error, 1)
	addr := rec.tcp.Addr().String()
	go func() { errCh <- rec.Serve(ctx) }()
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 1)
	_, err = conn.Read(buf)
	if err == nil {
		t.Fatal("idle connection stayed open")
	}
	if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatal("client read timed out before the server closed the idle connection")
	}
	if !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
		// A reset is also a closed connection.
		if op, ok := err.(*net.OpError); !ok || op.Err == nil {
			t.Fatalf("read: %v", err)
		}
	}
	cancel()
	if err := <-errCh; err != nil {
		t.Fatal(err)
	}
}

func (r *Receiver) tracked() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.conns)
}

type failAcceptNet struct {
	inner      *fake.Network
	failAt     int
	failAlways bool
	err        error
	listener   *failAcceptListener
}

func (n *failAcceptNet) ListenPacket(network, address string) (listen.PacketConn, error) {
	return n.inner.ListenPacket(network, address)
}

func (n *failAcceptNet) Listen(network, address string) (listen.Listener, error) {
	ln, err := n.inner.Listen(network, address)
	if err != nil {
		return nil, err
	}
	n.listener = &failAcceptListener{Listener: ln, failAt: n.failAt, failAlways: n.failAlways, err: n.err}
	return n.listener, nil
}

type failAcceptListener struct {
	listen.Listener
	failAt     int
	failAlways bool
	err        error

	mu sync.Mutex
	n  int
}

func (l *failAcceptListener) Accept() (listen.Conn, error) {
	l.mu.Lock()
	l.n++
	n := l.n
	l.mu.Unlock()
	if l.failAlways || n == l.failAt {
		return nil, l.err
	}
	return l.Listener.Accept()
}

func (l *failAcceptListener) accepts() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.n
}
