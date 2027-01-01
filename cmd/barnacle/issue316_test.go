// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package main

import (
	"context"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/seanmcadam/barnacle/internal/clock"
	"github.com/seanmcadam/barnacle/internal/collect"
	"github.com/seanmcadam/barnacle/internal/collect/ssh"
	"github.com/seanmcadam/barnacle/internal/model"
	"github.com/seanmcadam/barnacle/internal/notify/recording"
	"github.com/seanmcadam/barnacle/internal/storage/mem"
)

func TestJoinedBannerFailureMarksDownWhilePingSucceeds(t *testing.T) {
	col := joinCollectors("core1",
		partCollector{name: "ping", result: collect.Result{Success: true}},
		partCollector{name: "banner", result: collect.Result{Success: false, Problem: errBanner}},
		partCollector{name: "ssh", result: collect.Result{Success: true}},
	)
	got, err := col.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got.Success {
		t.Fatal("banner failure left the join successful")
	}
}

var errBanner = errString("ssh banner timeout")

type errString string

func (e errString) Error() string { return string(e) }

func TestBannerHysteresisOpensOutageAndAlert(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	var reply atomic.Bool
	reply.Store(true)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				if reply.Load() {
					_, _ = io.WriteString(conn, "SSH-2.0-ok\r\n")
					return
				}
				time.Sleep(200 * time.Millisecond)
			}(conn)
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	now := time.Date(2027, 1, 1, 16, 0, 0, 0, time.UTC)
	clk := clock.NewFake(now)
	banner, err := ssh.NewBanner(ssh.BannerOptions{
		Name: "core1", Address: "127.0.0.1", Port: port, Timeout: 40 * time.Millisecond, Clock: clk,
	})
	if err != nil {
		t.Fatal(err)
	}
	store, err := mem.Open()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	notes := &recording.Recording{}
	ping := identifiedPart{partCollector: partCollector{name: "ping", result: collect.Result{Success: true, Samples: []model.Sample{{
		Series: model.Series{Name: model.MetricPingUnreachable, Labels: []model.Label{{Name: model.LabelTarget, Value: "127.0.0.1"}}},
		Time:   now, Value: 0,
	}}}}, id: "127.0.0.1"}
	joined := joinCollectors("core1", ping, banner)
	sched, err := collect.New(collect.Options{
		Store: store, Notifier: notes, Clock: clk, Interval: time.Second,
		Collectors: []collect.Collector{joined},
		Policies:   map[string]collect.Policy{"core1": {DownAfter: 3, UpAfter: 2}},
	})
	if err != nil {
		t.Fatal(err)
	}
	reply.Store(false)
	for i := 0; i < 2; i++ {
		if err := sched.Poll(context.Background()); err != nil {
			t.Fatal(err)
		}
		clk.Advance(time.Second)
	}
	outages, err := store.ListOutages(context.Background(), "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if len(outages) != 0 {
		t.Fatalf("outage before downAfter %+v", outages)
	}
	if err := sched.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	outages, err = store.ListOutages(context.Background(), "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if len(outages) != 1 || !outages[0].End.IsZero() {
		t.Fatalf("open outage %+v", outages)
	}
	alerts := notes.Alerts()
	if len(alerts) == 0 || alerts[len(alerts)-1].Name != "updown" || alerts[len(alerts)-1].Message != "down" {
		t.Fatalf("alerts %+v", alerts)
	}
	reply.Store(true)
	clk.Advance(time.Second)
	if err := sched.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	outages, err = store.ListOutages(context.Background(), "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if len(outages) != 1 || !outages[0].End.IsZero() {
		t.Fatalf("recovered before upAfter %+v", outages)
	}
	clk.Advance(time.Second)
	if err := sched.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	outages, err = store.ListOutages(context.Background(), "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if len(outages) != 1 || outages[0].End.IsZero() {
		t.Fatalf("closed outage %+v", outages)
	}
}

type identifiedPart struct {
	partCollector
	id string
}

func (p identifiedPart) Identity() string { return p.id }
