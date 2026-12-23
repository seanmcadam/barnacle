// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package syslog

import (
	"context"
	"testing"
	"time"

	"github.com/seanmcadam/barnacle/internal/clock"
	"github.com/seanmcadam/barnacle/internal/collect/listen/fake"
)

func TestIngestRateLimit(t *testing.T) {
	store := openStore(t)
	netw := fake.New()
	payload := []byte("<34>Oct 11 22:14:15 mymachine su: hello\n")
	for i := 0; i < 5; i++ {
		netw.QueuePacket("udp", ":514", fake.Packet{Data: payload, From: mustUDP("192.0.2.20:514")})
	}
	clk := clock.NewFake(time.Date(2026, 12, 11, 16, 0, 0, 0, time.UTC))
	rec := &Receiver{UDP: ":514", Store: store, Clock: clk, Net: netw, IngestRate: 1, IngestBurst: 2}
	if err := rec.Bind(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	errCh := make(chan error, 1)
	go func() { errCh <- rec.Serve(ctx) }()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		logs, err := store.ListLogs(context.Background(), time.Time{}, time.Time{})
		if err != nil {
			t.Fatal(err)
		}
		if len(logs) >= 2 {
			time.Sleep(50 * time.Millisecond)
			logs, err = store.ListLogs(context.Background(), time.Time{}, time.Time{})
			if err != nil {
				t.Fatal(err)
			}
			if len(logs) != 2 {
				t.Fatalf("stored %d logs, want 2 under the burst cap", len(logs))
			}
			cancel()
			if err := <-errCh; err != nil {
				t.Fatal(err)
			}
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	if err := <-errCh; err != nil {
		t.Fatal(err)
	}
	t.Fatal("rate-limited receiver stored no logs")
}
