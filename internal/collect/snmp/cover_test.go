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
	"strings"
	"testing"
	"time"

	"github.com/seanmcadam/barnacle/internal/clock"
	"github.com/seanmcadam/barnacle/internal/collect/snmp"
	"github.com/seanmcadam/barnacle/internal/collect/snmp/fake"
	"github.com/seanmcadam/barnacle/internal/model"
)

func TestNewRequiresNameAddressAndInterface(t *testing.T) {
	if _, err := snmp.New(snmp.Options{Target: snmp.Target{Address: "192.0.2.10"}, Interfaces: []snmp.Iface{{Name: "eth0"}}}); err == nil {
		t.Fatal("empty name accepted")
	}
	if _, err := snmp.New(snmp.Options{Name: "router", Interfaces: []snmp.Iface{{Name: "eth0"}}}); err == nil {
		t.Fatal("empty address accepted")
	}
	if _, err := snmp.New(snmp.Options{Name: "router", Target: snmp.Target{Address: "192.0.2.10"}}); err == nil {
		t.Fatal("missing interface accepted")
	}
	col, err := snmp.New(snmp.Options{
		Name:       "router",
		Target:     snmp.Target{Address: "192.0.2.10"},
		Interfaces: []snmp.Iface{{Name: "eth0", Index: 1}},
		Dialer:     fake.New(snap(1, "eth0", 1, 1, 0, 0)),
	})
	if err != nil {
		t.Fatal(err)
	}
	res, err := col.Collect(context.Background())
	if err != nil || res.Problem != nil || okValue(t, res.Samples, "eth0") != 1 {
		t.Fatalf("default clock collect = %+v err=%v", res, err)
	}
}

func TestCollectWithoutDialer(t *testing.T) {
	col, err := snmp.New(snmp.Options{
		Name:       "router",
		Target:     snmp.Target{Address: "192.0.2.10"},
		Interfaces: []snmp.Iface{{Name: "eth0"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := col.Collect(context.Background()); err == nil {
		t.Fatal("collect without a dialer succeeded")
	}
}

func TestCollectUnresolvedHostnameWritesNoSamples(t *testing.T) {
	col, err := snmp.New(snmp.Options{
		Name: "router",
		Target: snmp.Target{
			Address: "[]",
			Timeout: 200 * time.Millisecond,
		},
		Interfaces: []snmp.Iface{{Name: "eth0", Index: 1}},
		Dialer:     fake.New(snap(1, "eth0", 1, 1, 0, 0)),
		Clock:      clock.NewFake(time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)),
	})
	if err != nil {
		t.Fatal(err)
	}
	res, err := col.Collect(context.Background())
	if err != nil || !res.Success || res.Problem == nil {
		t.Fatalf("result = %+v err=%v", res, err)
	}
	if len(res.Samples) != 0 {
		t.Fatalf("unresolved hostname wrote %+v", res.Samples)
	}
}

func TestCollectDialCanceled(t *testing.T) {
	live, stop := context.WithCancel(context.Background())
	col := newCol(t, clock.NewFake(time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)), "eth0", cancelAfterDial{cancel: stop})
	if _, err := col.Collect(live); !errors.Is(err, context.Canceled) {
		t.Fatalf("dial cancel err = %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	col = newIfaces(t, clock.NewFake(time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)), cancelOnWalk{cancel: cancel}, snmp.Iface{Name: "eth0"})
	if _, err := col.Collect(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("walk cancel err = %v", err)
	}

	ctx, cancel = context.WithCancel(context.Background())
	col = newIfaces(t, clock.NewFake(time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)), cancelOnGet{cancel: cancel}, snmp.Iface{Name: "eth0", Index: 1})
	if _, err := col.Collect(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("get cancel err = %v", err)
	}
}

func TestCollectGetErrorAndMissingCounters(t *testing.T) {
	now := time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)
	clk := clock.NewFake(now)
	col := newIfaces(t, clk, getFailDialer{err: errors.New("snmp: get failed")}, snmp.Iface{Name: "eth0", Index: 1})
	res, err := col.Collect(context.Background())
	if err != nil || !res.Success || res.Problem == nil || hasRate(res.Samples) {
		t.Fatalf("get error = %+v err=%v", res, err)
	}
	if okValue(t, res.Samples, "eth0") != 0 {
		t.Fatalf("snmp_ok = %+v", res.Samples)
	}

	d := fake.New(fake.Snapshot{
		IfName:    map[int]string{1: "eth0"},
		InOctets:  map[int]uint64{1: 1000},
		OutOctets: map[int]uint64{1: 0},
		InErrors:  map[int]uint64{1: 0},
	})
	col = newCol(t, clk, "eth0", d)
	res, err = col.Collect(context.Background())
	if err != nil || !res.Success || res.Problem == nil {
		t.Fatalf("missing counter = %+v err=%v", res, err)
	}
	if !strings.Contains(res.Problem.Error(), "outErr") {
		t.Fatalf("problem = %v", res.Problem)
	}
	if okValue(t, res.Samples, "eth0") != 0 {
		t.Fatalf("partial snmp_ok = %+v", res.Samples)
	}
}

func TestCollectZeroIntervalKeepsPrevious(t *testing.T) {
	now := time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)
	clk := clock.NewFake(now)
	col := newCol(t, clk, "eth0", fake.New(
		snap(1, "eth0", 1000, 0, 0, 0),
		snap(1, "eth0", 2500, 0, 0, 0),
		snap(1, "eth0", 4000, 0, 0, 0),
	))
	if _, err := col.Collect(context.Background()); err != nil {
		t.Fatal(err)
	}
	same, err := col.Collect(context.Background())
	if err != nil || hasRate(same.Samples) {
		t.Fatalf("zero interval = %+v err=%v", same, err)
	}
	clk.Advance(10 * time.Second)
	later, err := col.Collect(context.Background())
	if err != nil || later.Problem != nil {
		t.Fatalf("later = %+v err=%v", later, err)
	}
	got := sample(t, later.Samples, model.MetricIfInOctets)
	if got.Value != 300 {
		t.Fatalf("rate after skipped interval = %v", got.Value)
	}
}

func TestCollectEmptyOIDFallsBackToRequest(t *testing.T) {
	now := time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)
	clk := clock.NewFake(now)
	col := newIfaces(t, clk, blankOIDDialer{}, snmp.Iface{Name: "eth0", Index: 1})
	first, err := col.Collect(context.Background())
	if err != nil || first.Problem != nil || okValue(t, first.Samples, "eth0") != 1 {
		t.Fatalf("blank oid = %+v err=%v", first, err)
	}
}

func TestNameTableSkipsUnusableWalkRows(t *testing.T) {
	d := walkRowsDialer{rows: []snmp.Var{
		{OID: snmp.OIDIfName + ".1", Text: "eth0", OK: true, IsText: true},
		{OID: snmp.OIDIfName + ".2", Text: "skip", OK: false, IsText: true},
		{OID: snmp.OIDIfName + ".3", Uint: 3, OK: true},
		{OID: "1.2.3.4", Text: "other", OK: true, IsText: true},
		{OID: snmp.OIDIfName + ".0", Text: "zero", OK: true, IsText: true},
		{OID: snmp.OIDIfName + ".x", Text: "bad", OK: true, IsText: true},
		{OID: snmp.OIDIfName + ".4.1", Text: "nested", OK: true, IsText: true},
		{OID: snmp.OIDIfName + ".", Text: "empty", OK: true, IsText: true},
		{OID: "." + snmp.OIDIfName + ".1", Text: "eth0", OK: true, IsText: true},
	}}
	col := newCol(t, clock.NewFake(time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)), "eth0", d)
	res, err := col.Collect(context.Background())
	if err != nil || res.Problem != nil || okValue(t, res.Samples, "eth0") != 1 {
		t.Fatalf("result = %+v err=%v", res, err)
	}
}

func TestReadCountersErrors(t *testing.T) {
	if _, err := snmp.ReadCounters(context.Background(), nil, []snmp.Iface{{Name: "eth0", Index: 1}}); err == nil {
		t.Fatal("nil client accepted")
	}
	client := stubClient{}
	got, err := snmp.ReadCounters(context.Background(), client, nil)
	if err != nil || got != nil {
		t.Fatalf("empty ifaces = %+v err=%v", got, err)
	}
	if _, err := snmp.ReadCounters(context.Background(), client, []snmp.Iface{{Name: "eth0"}, {Name: "  ", Index: 1}}); err == nil {
		t.Fatal("ifaces without an index succeeded")
	}
	if _, err := snmp.ReadCounters(context.Background(), getFailClient{err: errors.New("get")}, []snmp.Iface{{Name: "eth0", Index: 1}}); err == nil {
		t.Fatal("get error ignored")
	}
	if _, err := snmp.ReadCounters(context.Background(), stubClient{}, []snmp.Iface{{Name: "eth0", Index: 1}}); err == nil {
		t.Fatal("missing counters succeeded")
	}
}

func TestRatesFromCountersEdges(t *testing.T) {
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	curr := []snmp.IfaceCounters{{Name: "eth0", Index: 1, HasIn: true, InOctets: 10, InWidth: 64}}
	samples, rates := snmp.RatesFromCounters("", curr, curr, time.Second, now)
	if samples != nil || len(rates) != 1 || rates[0].Name != "eth0" {
		t.Fatalf("empty identity samples=%+v rates=%+v", samples, rates)
	}
	samples, rates = snmp.RatesFromCounters("192.0.2.1", nil, curr, time.Second, now)
	if len(samples) != 0 || len(rates) != 1 || rates[0].OK {
		t.Fatalf("missing previous samples=%+v rates=%+v", samples, rates)
	}
	prev := []snmp.IfaceCounters{{Name: "eth0", HasIn: true, InOctets: 1, InWidth: 32}}
	samples, rates = snmp.RatesFromCounters("192.0.2.1", prev, curr, time.Second, now)
	if len(samples) != 0 || rates[0].OK {
		t.Fatalf("width change samples=%+v rates=%+v", samples, rates)
	}
}

func TestCounterHoldAndSampleDetail(t *testing.T) {
	var hold *snmp.CounterHold
	hold.Put("192.0.2.1", time.Now(), nil)
	if _, _, ok := hold.Previous("192.0.2.1", time.Now()); ok {
		t.Fatal("nil hold returned a snapshot")
	}
	h := &snmp.CounterHold{}
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	h.Put("", now, []snmp.IfaceCounters{{Name: "eth0"}})
	h.Put("192.0.2.1", now, []snmp.IfaceCounters{{Name: "eth0", Index: 1}})
	if _, _, ok := h.Previous("", now.Add(time.Second)); ok {
		t.Fatal("empty ip returned a snapshot")
	}
	if _, _, ok := h.Previous("192.0.2.1", now); ok {
		t.Fatal("zero age snapshot was fresh")
	}
	if _, _, ok := h.Previous("192.0.2.1", now.Add(snmp.HoldMaxAge+time.Second)); ok {
		t.Fatal("expired snapshot was fresh")
	}
	got, at, ok := h.Previous("192.0.2.1", now.Add(time.Second))
	if !ok || !at.Equal(now) || len(got) != 1 || got[0].Name != "eth0" {
		t.Fatalf("previous = %+v at=%v ok=%t", got, at, ok)
	}

	if snmp.SampleDetail(nil) != "no interface counters" {
		t.Fatalf("empty detail = %q", snmp.SampleDetail(nil))
	}
	held := snmp.SampleDetail([]snmp.IfaceRate{{Name: "eth0"}, {Name: ""}, {Name: "wan0", Label: "WAN"}})
	if held != "2 interfaces held" {
		t.Fatalf("held detail = %q", held)
	}
	okDetail := snmp.SampleDetail([]snmp.IfaceRate{{Name: "eth0", OK: true}, {Name: "wan0", Label: "WAN", OK: true}})
	if okDetail != "2 interfaces: eth0, WAN" {
		t.Fatalf("ok detail = %q", okDetail)
	}
}

func TestCounterRateRejectsBadWidthAndInterval(t *testing.T) {
	if _, ok := snmp.CounterRate(1, 2, 0, 64); ok {
		t.Fatal("zero interval accepted")
	}
	if _, ok := snmp.CounterRate(1, 2, time.Second, 16); ok {
		t.Fatal("width 16 accepted")
	}
}

type cancelAfterDial struct {
	cancel context.CancelFunc
}

func (d cancelAfterDial) Dial(context.Context, snmp.Target) (snmp.Client, error) {
	d.cancel()
	return nil, context.Canceled
}

type getFailDialer struct {
	err error
}

func (d getFailDialer) Dial(context.Context, snmp.Target) (snmp.Client, error) {
	return getFailClient(d), nil
}

type getFailClient struct {
	err error
}

func (c getFailClient) Walk(context.Context, string) ([]snmp.Var, error) { return nil, nil }
func (c getFailClient) Get(context.Context, []string) ([]snmp.Var, error) {
	return nil, c.err
}
func (c getFailClient) Close() error { return nil }

type blankOIDDialer struct{}

func (blankOIDDialer) Dial(context.Context, snmp.Target) (snmp.Client, error) {
	return blankOIDClient{}, nil
}

type blankOIDClient struct{}

func (blankOIDClient) Walk(context.Context, string) ([]snmp.Var, error) { return nil, nil }
func (blankOIDClient) Get(_ context.Context, oids []string) ([]snmp.Var, error) {
	out := make([]snmp.Var, len(oids))
	for i := range oids {
		out[i] = snmp.Var{OK: true, Uint: 10}
	}
	return out, nil
}
func (blankOIDClient) Close() error { return nil }

type walkRowsDialer struct {
	rows []snmp.Var
}

func (d walkRowsDialer) Dial(context.Context, snmp.Target) (snmp.Client, error) {
	return walkRowsClient(d), nil
}

type walkRowsClient struct {
	rows []snmp.Var
}

func (c walkRowsClient) Walk(_ context.Context, oid string) ([]snmp.Var, error) {
	if oid == snmp.OIDIfName {
		return c.rows, nil
	}
	return nil, nil
}
func (c walkRowsClient) Get(_ context.Context, oids []string) ([]snmp.Var, error) {
	out := make([]snmp.Var, len(oids))
	for i, oid := range oids {
		out[i] = snmp.Var{OID: oid, OK: true, Uint: 1}
	}
	return out, nil
}
func (c walkRowsClient) Close() error { return nil }

type cancelOnWalk struct {
	cancel context.CancelFunc
}

func (d cancelOnWalk) Dial(context.Context, snmp.Target) (snmp.Client, error) {
	return cancelWalkClient(d), nil
}

type cancelWalkClient struct {
	cancel context.CancelFunc
}

func (c cancelWalkClient) Walk(context.Context, string) ([]snmp.Var, error) {
	c.cancel()
	return nil, context.Canceled
}
func (c cancelWalkClient) Get(context.Context, []string) ([]snmp.Var, error) {
	return nil, errors.New("get after cancel")
}
func (c cancelWalkClient) Close() error { return nil }

type cancelOnGet struct {
	cancel context.CancelFunc
}

func (d cancelOnGet) Dial(context.Context, snmp.Target) (snmp.Client, error) {
	return cancelGetClient(d), nil
}

type cancelGetClient struct {
	cancel context.CancelFunc
}

func (c cancelGetClient) Walk(context.Context, string) ([]snmp.Var, error) { return nil, nil }
func (c cancelGetClient) Get(context.Context, []string) ([]snmp.Var, error) {
	c.cancel()
	return nil, context.Canceled
}
func (c cancelGetClient) Close() error { return nil }

type stubClient struct{}

func (stubClient) Walk(context.Context, string) ([]snmp.Var, error) { return nil, nil }
func (stubClient) Get(_ context.Context, oids []string) ([]snmp.Var, error) {
	return make([]snmp.Var, len(oids)), nil
}
func (stubClient) Close() error { return nil }
