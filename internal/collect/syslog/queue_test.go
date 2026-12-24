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
	"log"
	"sync"
	"testing"
	"time"

	"github.com/seanmcadam/barnacle/internal/clock"
	"github.com/seanmcadam/barnacle/internal/collect/listen/fake"
	"github.com/seanmcadam/barnacle/internal/model"
)

func TestUDPQueueDropsWhenFull(t *testing.T) {
	t.Run("syslog: a full UDP ingest queue drops datagrams and the read loop keeps going", func(t *testing.T) {
		store := &blockStore{hold: make(chan struct{})}
		netw := fake.New()
		payload := []byte("<14>Oct 11 22:14:15 host hello\n")
		for i := 0; i < 8; i++ {
			netw.QueuePacket("udp", "127.0.0.1:0", fake.Packet{Data: payload, From: mustUDP("192.0.2.20:1")})
		}
		var logs bytes.Buffer
		rec := &Receiver{
			UDP:   "127.0.0.1:0",
			Store: store,
			Clock: clock.NewFake(time.Date(2026, 12, 23, 0, 0, 0, 0, time.UTC)),
			Net:   netw,
			Log:   log.New(&logs, "", 0),
			queue: 1,
		}
		if err := rec.Bind(); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		errCh := make(chan error, 1)
		go func() { errCh <- rec.Serve(ctx) }()
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			if rec.Dropped() > 0 {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		if rec.Dropped() == 0 {
			t.Fatal("full queue did not drop")
		}
		if !bytes.Contains(logs.Bytes(), []byte("queue full")) {
			t.Fatalf("drop was not logged: %s", logs.String())
		}
		close(store.hold)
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

func TestUDPQueueShutdown(t *testing.T) {
	t.Run("syslog: UDP ingest stops cleanly after the worker drains", func(t *testing.T) {
		store := openStore(t)
		netw := fake.New()
		netw.QueuePacket("udp", ":514", fake.Packet{
			Data: []byte("<34>Oct 11 22:14:15 mymachine hello\n"),
			From: mustUDP("192.0.2.20:514"),
		})
		rec := &Receiver{UDP: ":514", Store: store, Clock: clock.NewFake(time.Date(2026, 12, 23, 0, 0, 0, 0, time.UTC)), Net: netw}
		if err := rec.Bind(); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		errCh := make(chan error, 1)
		go func() { errCh <- rec.Serve(ctx) }()
		waitLog(t, store, "mymachine")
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

type blockStore struct {
	hold chan struct{}
	once sync.Once
}

func (b *blockStore) AppendLogs(ctx context.Context, events []model.LogEvent) error {
	b.once.Do(func() {
		select {
		case <-b.hold:
		case <-ctx.Done():
		}
	})
	return nil
}
