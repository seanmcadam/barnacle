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
	"github.com/seanmcadam/barnacle/internal/parse"
)

type panicStore struct{}

func (panicStore) AppendTraps(context.Context, []model.TrapEvent) error {
	panic("trap store")
}

type syncBuf struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.Write(p)
}

func (s *syncBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.String()
}

func TestConsumeRecoversPanic(t *testing.T) {
	var buf syncBuf
	netw := fake.New()
	netw.QueuePacket("udp", ":162", fake.Packet{
		Data: linkPacket(t, "1.3.6.1.6.3.1.1.5.3", 1),
		From: mustUDP(t, "192.0.2.9:161"),
	})
	rec := &Receiver{
		Listen:   ":162",
		Store:    panicStore{},
		Clock:    clock.NewFake(time.Date(2026, 12, 11, 16, 0, 0, 0, time.UTC)),
		Net:      netw,
		Security: parse.Security{Community: "public"},
		Log:      log.New(&buf, "", 0),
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
		if bytes.Contains([]byte(buf.String()), []byte("panic")) {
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
	t.Fatalf("panic was not recovered: %q", buf.String())
}
