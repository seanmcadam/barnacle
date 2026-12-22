// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package snmp_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/seanmcadam/barnacle/internal/clock"
	"github.com/seanmcadam/barnacle/internal/collect/snmp"
	"github.com/seanmcadam/barnacle/internal/collect/snmp/fake"
)

func TestSNMPOK(t *testing.T) {
	now := time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)

	t.Run("snmp: a dial failure writes snmp_ok 0 and keeps Success true", func(t *testing.T) {
		clk := clock.NewFake(now)
		d := fake.New()
		d.Err = errors.New("snmp: dial refused")
		col := newCol(t, clk, "eth0", d)
		res, err := col.Collect(context.Background())
		if err != nil || !res.Success || res.Problem == nil {
			t.Fatalf("result = %+v err=%v", res, err)
		}
		if okValue(t, res.Samples, "eth0") != 0 {
			t.Fatalf("snmp_ok = %+v", res.Samples)
		}
		if res.Samples[0].Series.Labels[0].Value != "192.0.2.10" {
			t.Fatalf("labels = %+v", res.Samples[0].Series.Labels)
		}
	})

	t.Run("snmp: a timeout is a failure and writes snmp_ok 0", func(t *testing.T) {
		clk := clock.NewFake(now)
		d := fake.New()
		d.Err = context.DeadlineExceeded
		col := newCol(t, clk, "eth0", d)
		ctx, cancel := context.WithTimeout(context.Background(), time.Nanosecond)
		defer cancel()
		time.Sleep(time.Millisecond)
		if !errors.Is(ctx.Err(), context.DeadlineExceeded) {
			t.Fatalf("ctx = %v", ctx.Err())
		}
		res, err := col.Collect(ctx)
		if err != nil || !res.Success || res.Problem == nil {
			t.Fatalf("timeout treated as cancel: %+v err=%v", res, err)
		}
		if okValue(t, res.Samples, "eth0") != 0 {
			t.Fatalf("snmp_ok = %+v", res.Samples)
		}
	})

	t.Run("snmp: cancellation writes nothing", func(t *testing.T) {
		col := newCol(t, clock.NewFake(now), "eth0", fake.New(snap(1, "eth0", 1, 1, 0, 0)))
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		res, err := col.Collect(ctx)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("err = %v", err)
		}
		if len(res.Samples) != 0 {
			t.Fatalf("cancelled poll wrote %+v", res.Samples)
		}
	})

	t.Run("snmp: one missing interface writes 0 only for that name", func(t *testing.T) {
		clk := clock.NewFake(now)
		d := fake.New(fake.Snapshot{
			IfName:    map[int]string{1: "eth0"},
			InOctets:  map[int]uint64{1: 1000},
			OutOctets: map[int]uint64{1: 0},
			InErrors:  map[int]uint64{1: 0},
			OutErrors: map[int]uint64{1: 0},
		})
		col := newIfaces(t, clk, d, snmp.Iface{Name: "eth0"}, snmp.Iface{Name: "wan0"})
		res, err := col.Collect(context.Background())
		if err != nil || !res.Success || res.Problem == nil {
			t.Fatalf("result = %+v err=%v", res, err)
		}
		if okValue(t, res.Samples, "eth0") != 1 || okValue(t, res.Samples, "wan0") != 0 {
			t.Fatalf("snmp_ok = %+v", res.Samples)
		}
	})

	t.Run("snmp: the first successful read writes snmp_ok 1 and no rate", func(t *testing.T) {
		col := newCol(t, clock.NewFake(now), "eth0", fake.New(snap(1, "eth0", 1000, 0, 0, 0)))
		res, err := col.Collect(context.Background())
		if err != nil || res.Problem != nil || !res.Success {
			t.Fatalf("result = %+v err=%v", res, err)
		}
		if hasRate(res.Samples) {
			t.Fatalf("first read emitted a rate: %+v", res.Samples)
		}
		if okValue(t, res.Samples, "eth0") != 1 {
			t.Fatalf("snmp_ok = %+v", res.Samples)
		}
	})

	t.Run("snmp: recovery writes snmp_ok 1 on the next successful poll", func(t *testing.T) {
		clk := clock.NewFake(now)
		d := fake.New(snap(1, "eth0", 1000, 0, 0, 0), snap(1, "eth0", 2500, 0, 0, 0))
		col := newCol(t, clk, "eth0", d)
		d.Err = errors.New("snmp: dial refused")
		fail, err := col.Collect(context.Background())
		if err != nil || okValue(t, fail.Samples, "eth0") != 0 {
			t.Fatalf("fail = %+v err=%v", fail, err)
		}
		d.Err = nil
		clk.Advance(10 * time.Second)
		ok, err := col.Collect(context.Background())
		if err != nil || ok.Problem != nil || okValue(t, ok.Samples, "eth0") != 1 {
			t.Fatalf("recover = %+v err=%v", ok, err)
		}
	})

	t.Run("snmp: a poll that never worked writes snmp_ok 0", func(t *testing.T) {
		d := fake.New()
		d.Err = errors.New("snmp: authentication failed")
		col := newCol(t, clock.NewFake(now), "eth0", d)
		res, err := col.Collect(context.Background())
		if err != nil || !res.Success || okValue(t, res.Samples, "eth0") != 0 {
			t.Fatalf("result = %+v err=%v", res, err)
		}
	})
}
