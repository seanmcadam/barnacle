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
	"math"
	"strings"
	"testing"
	"time"

	"github.com/seanmcadam/barnacle/internal/clock"
	"github.com/seanmcadam/barnacle/internal/collect/snmp"
	"github.com/seanmcadam/barnacle/internal/collect/snmp/fake"
	"github.com/seanmcadam/barnacle/internal/model"
)

func TestCounterRate(t *testing.T) {
	t.Run("snmp: two ifHCInOctets samples become an inbound octet rate", func(t *testing.T) {
		rate, ok := snmp.CounterRate(1000, 2500, 10*time.Second, 64)
		if !ok || rate != 150 {
			t.Fatalf("rate = %v ok=%v", rate, ok)
		}
		now := time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)
		clk := clock.NewFake(now)
		col := newCol(t, clk, "eth0", fake.New(
			snap(1, "eth0", 1000, 0, 0, 0),
			snap(1, "eth0", 2500, 0, 0, 0),
		))
		first, err := col.Collect(context.Background())
		if err != nil || first.Problem != nil || hasRate(first.Samples) {
			t.Fatalf("baseline = %+v err=%v", first, err)
		}
		if got := okValue(t, first.Samples, "eth0"); got != 1 {
			t.Fatalf("baseline snmp_ok = %v", got)
		}
		clk.Advance(10 * time.Second)
		second, err := col.Collect(context.Background())
		if err != nil || second.Problem != nil {
			t.Fatalf("second = %+v err=%v", second, err)
		}
		got := sample(t, second.Samples, model.MetricIfInOctets)
		if got.Value != 150 {
			t.Fatalf("inbound = %v", got.Value)
		}
		if got.Series.Labels[0].Value != "192.0.2.10" || got.Series.Labels[1].Value != "eth0" {
			t.Fatalf("labels = %+v", got.Series.Labels)
		}
	})

	t.Run("snmp: a counter that wraps from MaxUint64 to a small value stays a non-negative rate", func(t *testing.T) {
		rate, ok := snmp.CounterRate(math.MaxUint64, 5, time.Second, 64)
		if !ok || rate != 6 || rate < 0 {
			t.Fatalf("wrap rate = %v ok=%v", rate, ok)
		}
		reset, ok := snmp.CounterRate(1000, 10, time.Second, 64)
		if !ok || reset != 10 || reset < 0 {
			t.Fatalf("reset rate = %v ok=%v", reset, ok)
		}
		now := time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)
		clk := clock.NewFake(now)
		col := newCol(t, clk, "eth0", fake.New(
			snap(1, "eth0", math.MaxUint64, 0, 0, 0),
			snap(1, "eth0", 5, 0, 0, 0),
		))
		if _, err := col.Collect(context.Background()); err != nil {
			t.Fatal(err)
		}
		clk.Advance(time.Second)
		second, err := col.Collect(context.Background())
		if err != nil || second.Problem != nil {
			t.Fatalf("second = %+v err=%v", second, err)
		}
		got := sample(t, second.Samples, model.MetricIfInOctets)
		if got.Value != 6 {
			t.Fatalf("wrapped inbound = %v", got.Value)
		}
	})

	t.Run("snmp: ifInErrors and ifOutErrors use the same rate function", func(t *testing.T) {
		in, ok := snmp.CounterRate(10, 40, 10*time.Second, 32)
		out, ok2 := snmp.CounterRate(10, 40, 10*time.Second, 32)
		if !ok || !ok2 || in != out || in != 3 {
			t.Fatalf("in=%v out=%v ok=%v %v", in, out, ok, ok2)
		}
		now := time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)
		clk := clock.NewFake(now)
		col := newCol(t, clk, "eth0", fake.New(
			snap(2, "eth0", 0, 0, 10, 10),
			snap(2, "eth0", 0, 0, 40, 40),
		))
		if _, err := col.Collect(context.Background()); err != nil {
			t.Fatal(err)
		}
		clk.Advance(10 * time.Second)
		second, err := col.Collect(context.Background())
		if err != nil || second.Problem != nil {
			t.Fatalf("second = %+v err=%v", second, err)
		}
		inSample := sample(t, second.Samples, model.MetricIfInErrors)
		outSample := sample(t, second.Samples, model.MetricIfOutErrors)
		want, _ := snmp.CounterRate(10, 40, 10*time.Second, 32)
		if inSample.Value != want || outSample.Value != want {
			t.Fatalf("errors in=%v out=%v want %v", inSample.Value, outSample.Value, want)
		}
	})

	t.Run("snmp: bandwidth uses ifHCInOctets and ifHCOutOctets", func(t *testing.T) {
		d := fake.New(
			snap(1, "eth0", 1000, 5000, 1, 2),
			snap(1, "eth0", 3000, 9000, 1, 2),
		)
		now := time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)
		clk := clock.NewFake(now)
		col := newCol(t, clk, "eth0", d)
		if _, err := col.Collect(context.Background()); err != nil {
			t.Fatal(err)
		}
		clk.Advance(2 * time.Second)
		second, err := col.Collect(context.Background())
		if err != nil || second.Problem != nil {
			t.Fatalf("second = %+v err=%v", second, err)
		}
		in := sample(t, second.Samples, model.MetricIfInOctets)
		out := sample(t, second.Samples, model.MetricIfOutOctets)
		if in.Value != 1000 || out.Value != 2000 {
			t.Fatalf("in=%v out=%v", in.Value, out.Value)
		}
		if len(d.Gets) < 2 {
			t.Fatalf("gets = %d", len(d.Gets))
		}
		joined := strings.Join(d.Gets[1], " ")
		if !strings.Contains(joined, snmp.OIDIfHCInOctets+".1") || !strings.Contains(joined, snmp.OIDIfHCOutOctets+".1") {
			t.Fatalf("oids %s", joined)
		}
		if strings.Contains(joined, "1.3.6.1.2.1.2.2.1.13") {
			t.Fatalf("discards were collected: %s", joined)
		}
	})
}

func TestDialUnreachable(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	client, err := (snmp.GoSNMP{}).Dial(ctx, snmp.Target{
		Address:   "127.0.0.1",
		Port:      1,
		Version:   "2c",
		Community: "public",
		Timeout:   50 * time.Millisecond,
		Retries:   0,
	})
	if err != nil {
		return
	}
	defer func() { _ = client.Close() }()
	if _, err := client.Get(ctx, []string{"1.3.6.1.2.1.1.1.0"}); err == nil {
		t.Fatal("expected a timeout from a closed port")
	}
}

func TestMissingInterface(t *testing.T) {
	col := newCol(t, clock.Real{}, "nope", fake.New(snap(1, "eth0", 1, 1, 0, 0)))
	res, err := col.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if res.Problem == nil || !res.Success || hasRate(res.Samples) {
		t.Fatalf("result = %+v", res)
	}
	if got := okValue(t, res.Samples, "nope"); got != 0 {
		t.Fatalf("snmp_ok = %v", got)
	}
}

func TestPartialInterface(t *testing.T) {
	t.Run("snmp: one missing interface name still rates the interface that resolved", func(t *testing.T) {
		now := time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)
		clk := clock.NewFake(now)
		d := fake.New(
			fake.Snapshot{
				IfName:    map[int]string{1: "eth0"},
				InOctets:  map[int]uint64{1: 1000},
				OutOctets: map[int]uint64{1: 0},
				InErrors:  map[int]uint64{1: 0},
				OutErrors: map[int]uint64{1: 0},
			},
			fake.Snapshot{
				IfName:    map[int]string{1: "eth0"},
				InOctets:  map[int]uint64{1: 2500},
				OutOctets: map[int]uint64{1: 0},
				InErrors:  map[int]uint64{1: 0},
				OutErrors: map[int]uint64{1: 0},
			},
		)
		col, err := snmp.New(snmp.Options{
			Name: "router",
			Target: snmp.Target{
				Address:   "192.0.2.10",
				Port:      161,
				Version:   "2c",
				Community: "public",
				Timeout:   time.Second,
				Retries:   1,
			},
			Interfaces: []snmp.Iface{{Name: "eth0"}, {Name: "wan0"}},
			Dialer:     d,
			Clock:      clk,
		})
		if err != nil {
			t.Fatal(err)
		}
		first, err := col.Collect(context.Background())
		if err != nil || !first.Success || hasRate(first.Samples) {
			t.Fatalf("baseline = %+v err=%v", first, err)
		}
		if first.Problem == nil || !strings.Contains(first.Problem.Error(), "wan0") {
			t.Fatalf("problem = %v", first.Problem)
		}
		if okValue(t, first.Samples, "eth0") != 1 || okValue(t, first.Samples, "wan0") != 0 {
			t.Fatalf("baseline snmp_ok = %+v", first.Samples)
		}
		clk.Advance(10 * time.Second)
		second, err := col.Collect(context.Background())
		if err != nil || !second.Success {
			t.Fatalf("second = %+v err=%v", second, err)
		}
		if second.Problem == nil || !strings.Contains(second.Problem.Error(), "wan0") {
			t.Fatalf("problem = %v", second.Problem)
		}
		if strings.Contains(second.Problem.Error(), "eth0") {
			t.Fatalf("resolved interface reported missing: %v", second.Problem)
		}
		got := sample(t, second.Samples, model.MetricIfInOctets)
		if got.Value != 150 || got.Series.Labels[1].Value != "eth0" {
			t.Fatalf("inbound = %+v", got)
		}
	})
}

func TestResolveWalkFallback(t *testing.T) {
	ifNameErr := errors.New("ifName walk failed")
	ifDescrErr := errors.New("ifDescr walk failed")

	t.Run("snmp: an ifName walk error falls back to ifDescr", func(t *testing.T) {
		now := time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)
		clk := clock.NewFake(now)
		d := fake.New(
			fake.Snapshot{
				IfNameErr: ifNameErr,
				IfDescr:   map[int]string{1: "eth0"},
				InOctets:  map[int]uint64{1: 1000},
				OutOctets: map[int]uint64{1: 0},
				InErrors:  map[int]uint64{1: 0},
				OutErrors: map[int]uint64{1: 0},
			},
			fake.Snapshot{
				IfNameErr: ifNameErr,
				IfDescr:   map[int]string{1: "eth0"},
				InOctets:  map[int]uint64{1: 2500},
				OutOctets: map[int]uint64{1: 0},
				InErrors:  map[int]uint64{1: 0},
				OutErrors: map[int]uint64{1: 0},
			},
		)
		col := newCol(t, clk, "eth0", d)
		first, err := col.Collect(context.Background())
		if err != nil || first.Problem != nil || !first.Success || hasRate(first.Samples) {
			t.Fatalf("baseline = %+v err=%v", first, err)
		}
		if okValue(t, first.Samples, "eth0") != 1 {
			t.Fatalf("baseline snmp_ok = %+v", first.Samples)
		}
		if !walked(d.Walks, snmp.OIDIfName) || !walked(d.Walks, snmp.OIDIfDescr) {
			t.Fatalf("walks = %v", d.Walks)
		}
		clk.Advance(10 * time.Second)
		second, err := col.Collect(context.Background())
		if err != nil || second.Problem != nil || !second.Success {
			t.Fatalf("second = %+v err=%v", second, err)
		}
		got := sample(t, second.Samples, model.MetricIfInOctets)
		if got.Value != 150 || got.Series.Labels[1].Value != "eth0" {
			t.Fatalf("inbound = %+v", got)
		}
	})

	t.Run("snmp: an ifDescr walk error keeps interfaces resolved from ifName", func(t *testing.T) {
		now := time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)
		clk := clock.NewFake(now)
		d := fake.New(
			fake.Snapshot{
				IfName:     map[int]string{1: "eth0"},
				IfDescrErr: ifDescrErr,
				InOctets:   map[int]uint64{1: 1000},
				OutOctets:  map[int]uint64{1: 0},
				InErrors:   map[int]uint64{1: 0},
				OutErrors:  map[int]uint64{1: 0},
			},
			fake.Snapshot{
				IfName:     map[int]string{1: "eth0"},
				IfDescrErr: ifDescrErr,
				InOctets:   map[int]uint64{1: 2500},
				OutOctets:  map[int]uint64{1: 0},
				InErrors:   map[int]uint64{1: 0},
				OutErrors:  map[int]uint64{1: 0},
			},
		)
		col := newIfaces(t, clk, d, snmp.Iface{Name: "eth0"}, snmp.Iface{Name: "wan0"})
		first, err := col.Collect(context.Background())
		if err != nil || !first.Success || hasRate(first.Samples) {
			t.Fatalf("baseline = %+v err=%v", first, err)
		}
		if first.Problem == nil || !strings.Contains(first.Problem.Error(), ifDescrErr.Error()) {
			t.Fatalf("problem = %v", first.Problem)
		}
		if okValue(t, first.Samples, "eth0") != 1 || okValue(t, first.Samples, "wan0") != 0 {
			t.Fatalf("baseline snmp_ok = %+v", first.Samples)
		}
		clk.Advance(10 * time.Second)
		second, err := col.Collect(context.Background())
		if err != nil || !second.Success {
			t.Fatalf("second = %+v err=%v", second, err)
		}
		if second.Problem == nil || !strings.Contains(second.Problem.Error(), ifDescrErr.Error()) {
			t.Fatalf("problem = %v", second.Problem)
		}
		got := sample(t, second.Samples, model.MetricIfInOctets)
		if got.Value != 150 || got.Series.Labels[1].Value != "eth0" {
			t.Fatalf("inbound = %+v", got)
		}
		for _, s := range second.Samples {
			if s.Series.Labels[1].Value == "wan0" && s.Series.Name != model.MetricSNMPOK {
				t.Fatalf("unresolved interface produced a rate sample: %+v", s)
			}
		}
		if okValue(t, second.Samples, "wan0") != 0 {
			t.Fatalf("wan0 snmp_ok = %+v", second.Samples)
		}
	})

	t.Run("snmp: ifName and ifDescr both resolve names", func(t *testing.T) {
		now := time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)
		clk := clock.NewFake(now)
		d := fake.New(
			fake.Snapshot{
				IfName:    map[int]string{1: "eth0"},
				IfDescr:   map[int]string{2: "wan0"},
				InOctets:  map[int]uint64{1: 1000, 2: 4000},
				OutOctets: map[int]uint64{1: 0, 2: 0},
				InErrors:  map[int]uint64{1: 0, 2: 0},
				OutErrors: map[int]uint64{1: 0, 2: 0},
			},
			fake.Snapshot{
				IfName:    map[int]string{1: "eth0"},
				IfDescr:   map[int]string{2: "wan0"},
				InOctets:  map[int]uint64{1: 2500, 2: 7000},
				OutOctets: map[int]uint64{1: 0, 2: 0},
				InErrors:  map[int]uint64{1: 0, 2: 0},
				OutErrors: map[int]uint64{1: 0, 2: 0},
			},
		)
		col := newIfaces(t, clk, d, snmp.Iface{Name: "eth0"}, snmp.Iface{Name: "wan0"})
		first, err := col.Collect(context.Background())
		if err != nil || first.Problem != nil || !first.Success || hasRate(first.Samples) {
			t.Fatalf("baseline = %+v err=%v", first, err)
		}
		if okValue(t, first.Samples, "eth0") != 1 || okValue(t, first.Samples, "wan0") != 1 {
			t.Fatalf("baseline snmp_ok = %+v", first.Samples)
		}
		if !walked(d.Walks, snmp.OIDIfName) || !walked(d.Walks, snmp.OIDIfDescr) {
			t.Fatalf("walks = %v", d.Walks)
		}
		clk.Advance(10 * time.Second)
		second, err := col.Collect(context.Background())
		if err != nil || second.Problem != nil || !second.Success {
			t.Fatalf("second = %+v err=%v", second, err)
		}
		got := map[string]float64{}
		for _, s := range second.Samples {
			if s.Series.Name == model.MetricIfInOctets {
				got[s.Series.Labels[1].Value] = s.Value
			}
		}
		if got["eth0"] != 150 || got["wan0"] != 300 {
			t.Fatalf("inbound = %+v", got)
		}
	})

	t.Run("snmp: ifName and ifDescr walk errors leave no samples", func(t *testing.T) {
		d := fake.New(fake.Snapshot{
			IfNameErr:  ifNameErr,
			IfDescrErr: ifDescrErr,
			InOctets:   map[int]uint64{1: 1000},
			OutOctets:  map[int]uint64{1: 0},
			InErrors:   map[int]uint64{1: 0},
			OutErrors:  map[int]uint64{1: 0},
		})
		col := newCol(t, clock.Real{}, "eth0", d)
		res, err := col.Collect(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if !res.Success || res.Problem == nil || hasRate(res.Samples) {
			t.Fatalf("result = %+v", res)
		}
		if okValue(t, res.Samples, "eth0") != 0 {
			t.Fatalf("snmp_ok = %+v", res.Samples)
		}
		if !strings.Contains(res.Problem.Error(), ifNameErr.Error()) || !strings.Contains(res.Problem.Error(), ifDescrErr.Error()) {
			t.Fatalf("problem = %v", res.Problem)
		}
		if !walked(d.Walks, snmp.OIDIfName) || !walked(d.Walks, snmp.OIDIfDescr) {
			t.Fatalf("walks = %v", d.Walks)
		}
		if len(d.Gets) != 0 {
			t.Fatalf("gets = %v", d.Gets)
		}
	})

	t.Run("snmp: walk errors keep an interface that already has an index", func(t *testing.T) {
		now := time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)
		clk := clock.NewFake(now)
		d := fake.New(
			fake.Snapshot{
				IfNameErr:  ifNameErr,
				IfDescrErr: ifDescrErr,
				InOctets:   map[int]uint64{7: 1000},
				OutOctets:  map[int]uint64{7: 0},
				InErrors:   map[int]uint64{7: 0},
				OutErrors:  map[int]uint64{7: 0},
			},
			fake.Snapshot{
				IfNameErr:  ifNameErr,
				IfDescrErr: ifDescrErr,
				InOctets:   map[int]uint64{7: 2500},
				OutOctets:  map[int]uint64{7: 0},
				InErrors:   map[int]uint64{7: 0},
				OutErrors:  map[int]uint64{7: 0},
			},
		)
		col := newIfaces(t, clk, d, snmp.Iface{Name: "eth0", Index: 7}, snmp.Iface{Name: "wan0"})
		first, err := col.Collect(context.Background())
		if err != nil || !first.Success || hasRate(first.Samples) {
			t.Fatalf("baseline = %+v err=%v", first, err)
		}
		if first.Problem == nil || !strings.Contains(first.Problem.Error(), ifNameErr.Error()) {
			t.Fatalf("problem = %v", first.Problem)
		}
		if okValue(t, first.Samples, "eth0") != 1 || okValue(t, first.Samples, "wan0") != 0 {
			t.Fatalf("baseline snmp_ok = %+v", first.Samples)
		}
		clk.Advance(10 * time.Second)
		second, err := col.Collect(context.Background())
		if err != nil || !second.Success {
			t.Fatalf("second = %+v err=%v", second, err)
		}
		got := sample(t, second.Samples, model.MetricIfInOctets)
		if got.Value != 150 || got.Series.Labels[1].Value != "eth0" {
			t.Fatalf("inbound = %+v", got)
		}
	})
}

func TestCollectorNameAndIdentity(t *testing.T) {
	col := newCol(t, clock.NewFake(time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)), "eth0", fake.New())
	if col.Name() != "router" || col.Identity() != "192.0.2.10" {
		t.Fatalf("name %q identity %q", col.Name(), col.Identity())
	}
}

func newCol(t *testing.T, clk clock.Clock, iface string, d snmp.Dialer) *snmp.Collector {
	t.Helper()
	return newIfaces(t, clk, d, snmp.Iface{Name: iface})
}

func newIfaces(t *testing.T, clk clock.Clock, d snmp.Dialer, ifaces ...snmp.Iface) *snmp.Collector {
	t.Helper()
	col, err := snmp.New(snmp.Options{
		Name: "router",
		Target: snmp.Target{
			Address:   "192.0.2.10",
			Port:      161,
			Version:   "2c",
			Community: "public",
			Timeout:   time.Second,
			Retries:   1,
		},
		Interfaces: ifaces,
		Dialer:     d,
		Clock:      clk,
	})
	if err != nil {
		t.Fatal(err)
	}
	return col
}

func snap(index int, name string, in, out, inErr, outErr uint64) fake.Snapshot {
	return fake.Snapshot{
		IfName:    map[int]string{index: name},
		InOctets:  map[int]uint64{index: in},
		OutOctets: map[int]uint64{index: out},
		InErrors:  map[int]uint64{index: inErr},
		OutErrors: map[int]uint64{index: outErr},
	}
}

func walked(walks []string, oid string) bool {
	for _, walk := range walks {
		if walk == oid {
			return true
		}
	}
	return false
}

func sample(t *testing.T, samples []model.Sample, name string) model.Sample {
	t.Helper()
	for _, s := range samples {
		if s.Series.Name == name {
			return s
		}
	}
	t.Fatalf("missing %s in %+v", name, samples)
	return model.Sample{}
}

func hasRate(samples []model.Sample) bool {
	for _, s := range samples {
		if s.Series.Name != model.MetricSNMPOK {
			return true
		}
	}
	return false
}

func okValue(t *testing.T, samples []model.Sample, iface string) float64 {
	t.Helper()
	for _, s := range samples {
		if s.Series.Name != model.MetricSNMPOK {
			continue
		}
		if len(s.Series.Labels) > 1 && s.Series.Labels[1].Value == iface {
			return s.Value
		}
	}
	t.Fatalf("missing snmp_ok for %s in %+v", iface, samples)
	return 0
}
