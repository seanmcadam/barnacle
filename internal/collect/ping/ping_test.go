// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package ping_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/seanmcadam/barnacle/internal/clock"
	"github.com/seanmcadam/barnacle/internal/collect/ping"
	"github.com/seanmcadam/barnacle/internal/collect/ping/canned"
)

func TestCollectBurst(t *testing.T) {
	when := time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)
	fake := &canned.Pinger{Output: []byte("192.0.2.10 : 10.00 20.00 30.00 40.00 50.00\n")}
	col, err := ping.New(ping.Options{
		Name:    "router",
		Address: "192.0.2.10",
		Count:   5,
		Period:  200 * time.Millisecond,
		Timeout: 500 * time.Millisecond,
		Pinger:  fake,
		Clock:   clock.NewFake(when),
	})
	if err != nil {
		t.Fatal(err)
	}
	got, err := col.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !got.Success || got.Problem != nil {
		t.Fatalf("result = %+v", got)
	}
	want := map[string]float64{
		ping.SeriesLoss:        0,
		ping.SeriesUnreachable: 0,
		ping.SeriesRTTMin:      10,
		ping.SeriesRTTAvg:      30,
		ping.SeriesRTTMax:      50,
	}
	if len(got.Samples) != len(want) {
		t.Fatalf("samples = %+v", got.Samples)
	}
	for _, sample := range got.Samples {
		value, ok := want[sample.Series.Name]
		if !ok || sample.Value != value || !sample.Time.Equal(when) {
			t.Fatalf("sample = %+v", sample)
		}
		if len(sample.Series.Labels) != 1 || sample.Series.Labels[0].Value != "router" {
			t.Fatalf("labels = %+v", sample.Series.Labels)
		}
	}
	if len(fake.Specs) != 1 || fake.Specs[0].Count != 5 || fake.Specs[0].Address != "192.0.2.10" {
		t.Fatalf("specs = %+v", fake.Specs)
	}
}

func TestCollectLoss(t *testing.T) {
	when := time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)
	fake := &canned.Pinger{Output: []byte("192.0.2.12 : - - - - -\n")}
	col, err := ping.New(ping.Options{
		Name:    "blackhole",
		Address: "192.0.2.12",
		Count:   5,
		Period:  time.Millisecond,
		Timeout: time.Millisecond,
		Pinger:  fake,
		Clock:   clock.NewFake(when),
	})
	if err != nil {
		t.Fatal(err)
	}
	got, err := col.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got.Success || got.Problem != nil {
		t.Fatalf("result = %+v", got)
	}
	seen := map[string]float64{}
	for _, sample := range got.Samples {
		seen[sample.Series.Name] = sample.Value
	}
	if seen[ping.SeriesLoss] != 100 || seen[ping.SeriesUnreachable] != 1 {
		t.Fatalf("samples = %+v", got.Samples)
	}
	if _, ok := seen[ping.SeriesRTTAvg]; ok {
		t.Fatal("lost burst stored an RTT")
	}
}

func TestCollectPingerError(t *testing.T) {
	fake := &canned.Pinger{Err: errors.New("fping missing")}
	col, err := ping.New(ping.Options{
		Name:    "pi",
		Address: "192.0.2.10",
		Count:   1,
		Period:  time.Millisecond,
		Timeout: time.Millisecond,
		Pinger:  fake,
		Clock:   clock.NewFake(time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)),
	})
	if err != nil {
		t.Fatal(err)
	}
	got, err := col.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got.Success || got.Problem == nil {
		t.Fatalf("result = %+v", got)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := col.Collect(ctx); err == nil {
		t.Fatal("cancelled collect returned nil")
	}
}

func TestNewRejects(t *testing.T) {
	if _, err := ping.New(ping.Options{Address: "192.0.2.10", Count: 1, Period: time.Millisecond, Timeout: time.Millisecond}); err == nil {
		t.Fatal("missing name")
	}
	if _, err := ping.New(ping.Options{Name: "pi", Address: "192.0.2.10", Period: time.Millisecond, Timeout: time.Millisecond}); err == nil {
		t.Fatal("missing count")
	}
}
