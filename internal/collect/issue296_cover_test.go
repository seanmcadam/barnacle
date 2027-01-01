// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package collect

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/seanmcadam/barnacle/internal/clock"
	"github.com/seanmcadam/barnacle/internal/model"
	"github.com/seanmcadam/barnacle/internal/notify/null"
)

func TestPollCancelDuringReleaseAndLinkNoAlert(t *testing.T) {
	when := time.Date(2026, 12, 21, 2, 0, 0, 0, time.UTC)
	store := openMem(t)
	gw := &hierarchyCollector{name: "gateway", success: false}
	cam := &hierarchyCollector{name: "camera", success: true}
	sched := newSched(t, store, null.Notifier{}, clock.NewFake(when), []Collector{gw, cam}, map[string]Policy{
		"gateway": {DownAfter: 1, UpAfter: 1},
		"camera":  {DownAfter: 1, UpAfter: 1, Parent: "gateway"},
	}, nil)
	if err := sched.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := sched.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	if cam.calls != 1 {
		t.Fatalf("camera calls %d, want the first poll only", cam.calls)
	}

	ctx, cancel := context.WithCancel(context.Background())
	gw.success = true
	cam.before = cancel
	cam.collect = func(ctx context.Context) (Result, error) {
		cancel()
		return Result{}, ctx.Err()
	}
	if err := sched.Poll(ctx); err == nil {
		t.Fatal("cancel during release succeeded")
	}

	if err := sched.ApplyLink(context.Background(), "192.0.2.1/eth0", true, when); err != nil {
		t.Fatal(err)
	}
	if err := sched.ApplyLink(context.Background(), "192.0.2.1/eth0", true, when.Add(time.Second)); err != nil {
		t.Fatal(err)
	}

	store2 := openMem(t)
	if err := store2.PutOutage(context.Background(), model.Outage{Target: "old", Start: when, End: when.Add(time.Minute)}); err != nil {
		t.Fatal(err)
	}
	shift := &shiftingCollector{name: "pi", id: "old", success: true}
	sched2 := newSched(t, store2, null.Notifier{}, clock.NewFake(when), []Collector{shift}, map[string]Policy{
		"pi": {DownAfter: 1, UpAfter: 1},
	}, nil)
	if err := sched2.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	shift.id = "new"
	if err := sched2.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}

	if _, err := ResolveIdentity(context.Background(), "odd.example", func(context.Context, string, string) ([]net.IP, error) {
		return []net.IP{net.IP{1, 2, 3}}, nil
	}); err == nil {
		t.Fatal("short IP accepted")
	}
}
