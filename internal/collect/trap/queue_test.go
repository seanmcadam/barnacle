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
	"log"
	"sync"
	"testing"
	"time"

	"github.com/seanmcadam/barnacle/internal/clock"
	"github.com/seanmcadam/barnacle/internal/collect/listen/fake"
	"github.com/seanmcadam/barnacle/internal/model"
)

func TestUDPQueueDropsWhenFull(t *testing.T) {
	t.Run("trap: a full UDP ingest queue drops datagrams and the read loop keeps going", func(t *testing.T) {
		store := &blockTrapStore{hold: make(chan struct{})}
		inner := fake.New()
		pkt := linkPacket(t, "1.3.6.1.6.3.1.1.5.3", 1)
		from := mustUDP(t, "192.0.2.9:4000")
		const burst = 300
		for i := 0; i < burst; i++ {
			inner.QueuePacket("udp", "127.0.0.1:0", fake.Packet{Data: append([]byte(nil), pkt...), From: from})
		}
		netw := &countingNet{inner: inner}
		var logs bytes.Buffer
		rec := &Receiver{
			Listen:   "127.0.0.1:0",
			Store:    store,
			Clock:    clock.NewFake(time.Date(2026, 12, 26, 0, 0, 0, 0, time.UTC)),
			Net:      netw,
			Security: trapPublic,
			Log:      log.New(&logs, "", 0),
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
			if rec.Dropped() > 0 && netw.conn != nil && netw.conn.reads.Load() >= burst {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		reads := int32(0)
		if netw.conn != nil {
			reads = netw.conn.reads.Load()
		}
		if rec.Dropped() == 0 {
			t.Fatalf("full queue did not drop, reads=%d", reads)
		}
		if reads < burst {
			t.Fatalf("read loop stalled at %d of %d datagrams", reads, burst)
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

type blockTrapStore struct {
	hold chan struct{}
	once sync.Once
}

func (b *blockTrapStore) AppendTraps(ctx context.Context, traps []model.TrapEvent) error {
	b.once.Do(func() {
		select {
		case <-b.hold:
		case <-ctx.Done():
		}
	})
	return nil
}
