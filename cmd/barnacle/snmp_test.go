// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package main

import (
	"context"
	"testing"
	"time"

	"github.com/seanmcadam/barnacle/internal/clock"
	"github.com/seanmcadam/barnacle/internal/collect/ping/canned"
	"github.com/seanmcadam/barnacle/internal/collect/snmp/fake"
	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/model"
	"github.com/seanmcadam/barnacle/internal/storage/mem"
)

func TestBandwidthFeedsAlert(t *testing.T) {
	store, err := mem.Open()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	cfg := config.Default()
	cfg.Interval = "1s"
	cfg.Ping.Count = 1
	cfg.Ping.Period = "50ms"
	cfg.Ping.Timeout = "200ms"
	cfg.Targets = []config.Target{{
		Name:      "router",
		Address:   "192.0.2.10",
		Display:   config.DisplayStatus,
		DownAfter: 3,
		UpAfter:   2,
		SNMP: &config.SNMP{
			Port: 161, Version: "2c", Community: "public", Timeout: "1s", Retries: 1,
			Interfaces: []config.Interface{{
				Name:      "eth0",
				Index:     1,
				Bandwidth: &config.Threshold{Warn: 100, Critical: 200},
			}},
		},
	}}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	when := time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)
	clk := clock.NewFake(when)
	dialer := fake.New(
		fake.Snapshot{InOctets: map[int]uint64{1: 0}, OutOctets: map[int]uint64{1: 0}, InErrors: map[int]uint64{1: 0}, OutErrors: map[int]uint64{1: 0}},
		fake.Snapshot{InOctets: map[int]uint64{1: 2000}, OutOctets: map[int]uint64{1: 0}, InErrors: map[int]uint64{1: 0}, OutErrors: map[int]uint64{1: 0}},
	)
	sched, err := buildSchedulerWith(cfg, store, clk, nil, &canned.Pinger{Output: []byte("192.0.2.10 : 1.00\n")}, dialer, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := sched.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	clk.Advance(10 * time.Second)
	if err := sched.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	alerts, err := store.QueryAlerts(context.Background(), time.Time{}, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, al := range alerts {
		if al.Target == "192.0.2.10" && al.Name == "bandwidth-in/eth0" && al.State == model.StateCritical {
			found = true
		}
	}
	if !found {
		t.Fatalf("alerts = %+v", alerts)
	}
}
