// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

// Package storagetest is the conformance suite for storage.Store.
//
// It lives outside internal/storage so the production package does not
// import testing. mem and pebble both run Conformance. Durability tests
// that assert opposite things of the two backends stay next to each backend.
package storagetest

import (
	"context"
	"math"
	"testing"
	"time"

	"github.com/seanmcadam/barnacle/internal/model"
	"github.com/seanmcadam/barnacle/internal/storage"
)

// Conformance runs the shared Store tests. open returns a fresh store;
// the suite closes it.
func Conformance(t *testing.T, open func(t *testing.T) storage.Store) {
	t.Helper()
	tests := []struct {
		name string
		fn   func(*testing.T, storage.Store)
	}{
		{"store: identical labels return the same series id; different labels do not", testSeriesID},
		{"store: a Gorilla chunk round-trips its samples", testChunkRoundTrip},
		{"store: the newest sample is the latest point before end", testLatestSample},
		{"store: the oldest sample is the earliest point in the series", testEarliestSample},
		{"store: a 5-minute bucket stores that bucket's min, avg, and max", testRollup5m},
		{"store: a 1-hour bucket stores that bucket's min, avg, and max", testRollup1h},
		{"store: a NaN sample does not poison rollup min, avg, or max", testRollupSkipsNaN},
		{"store: DeleteRange removes samples older than the horizon and keeps newer ones", testDeleteRange},
		{"store: Retain keeps metrics and events on independent horizons", testRetain},
		{"store: a log is fetched by host and severity", testLogs},
		{"store: ListLogsTail returns the newest events in time order", testListLogsTail},
		{"store: scans visit logs, alerts, and traps in time order", testScan},
		{"store: an outage with start, end, and duration is listed for its target", testOutage},
		{"store: an alert and a trap round-trip", testAlertAndTrap},
		{"trap index: a source lookup returns traps for that IP", testTrapSourceIndex},
		{"store: concurrent appends keep every sample", testConcurrent},
		{"store: a blob round-trips and retention drops old payloads", testBlob},
		{"conformance: a new store writes the schema marker and accepts IP-labeled series", testSchemaAndIPSeries},
		{"conformance: rename of display-name metadata leaves series ids unchanged", testTargetMetaRename},
		{"outage: ListOutages on a canonical IP returns that IP's rows", testOutageCanonicalIP},
		{"store: Retain keeps an open IP outage and DeleteRanges time-ordered events", testRetainIPKeyed},
		{"store: check-labeled series roll up, retain, and keep separate outages", testCheckLabeledSeries},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s := open(t)
			t.Cleanup(func() {
				if err := s.Close(); err != nil {
					t.Errorf("close: %v", err)
				}
			})
			tc.fn(t, s)
		})
	}
}

func testSeriesID(t *testing.T, s storage.Store) {
	ctx := context.Background()
	a := model.Series{Name: "latency", Labels: []model.Label{
		{Name: "target", Value: "wan"},
		{Name: "host", Value: "pi"},
	}}
	b := model.Series{Name: "latency", Labels: []model.Label{
		{Name: "host", Value: "pi"},
		{Name: "target", Value: "wan"},
	}}
	c := model.Series{Name: "latency", Labels: []model.Label{
		{Name: "host", Value: "nas"},
		{Name: "target", Value: "wan"},
	}}
	otherName := model.Series{Name: "loss", Labels: a.Labels}
	idA, err := s.SeriesID(ctx, a)
	if err != nil {
		t.Fatal(err)
	}
	idB, err := s.SeriesID(ctx, b)
	if err != nil {
		t.Fatal(err)
	}
	idC, err := s.SeriesID(ctx, c)
	if err != nil {
		t.Fatal(err)
	}
	idName, err := s.SeriesID(ctx, otherName)
	if err != nil {
		t.Fatal(err)
	}
	if idA == 0 || idA != idB {
		t.Fatalf("ids a=%d b=%d", idA, idB)
	}
	if idA == idC || idA == idName || idC == idName {
		t.Fatalf("ids collided a=%d c=%d name=%d", idA, idC, idName)
	}
	again, err := s.SeriesID(ctx, a)
	if err != nil {
		t.Fatal(err)
	}
	if again != idA {
		t.Fatalf("id changed from %d to %d", idA, again)
	}
}

func testChunkRoundTrip(t *testing.T, s storage.Store) {
	ctx := context.Background()
	series := model.Series{Name: "latency", Labels: []model.Label{{Name: "host", Value: "pi"}}}
	base := at(17, 16, 5)
	zone := time.FixedZone("UTC+2", 2*60*60)
	local := time.Date(2026, 12, 10, 19, 16, 5, 0, zone) // same instant as 17:16:05 UTC
	samples := []model.Sample{
		{Series: series, Time: local, Value: 1},
		{Series: series, Time: base.Add(30 * time.Second), Value: 1},
		{Series: series, Time: base.Add(time.Minute), Value: 0},
		{Series: series, Time: base.Add(90 * time.Second), Value: -1.5},
		{Series: series, Time: base.Add(2 * time.Minute), Value: math.NaN()},
	}
	if err := s.AppendSamples(ctx, samples); err != nil {
		t.Fatal(err)
	}
	// Same timestamp, later value wins.
	replaced := model.Sample{Series: series, Time: base.Add(2 * time.Minute), Value: 4}
	if err := s.AppendSamples(ctx, []model.Sample{replaced}); err != nil {
		t.Fatal(err)
	}
	got, err := s.QuerySamples(ctx, series, base.Add(-time.Hour), base.Add(24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	want := []model.Sample{
		{Time: base, Value: 1},
		{Time: base.Add(30 * time.Second), Value: 1},
		{Time: base.Add(time.Minute), Value: 0},
		{Time: base.Add(90 * time.Second), Value: -1.5},
		{Time: base.Add(2 * time.Minute), Value: 4},
	}
	if len(got) != len(want) {
		t.Fatalf("got %d samples, want %d", len(got), len(want))
	}
	for i := range want {
		if !got[i].Time.Equal(want[i].Time) || got[i].Value != want[i].Value {
			t.Fatalf("sample %d = {%s %v}", i, got[i].Time, got[i].Value)
		}
		if got[i].Series.Name != series.Name {
			t.Fatalf("series name %q", got[i].Series.Name)
		}
	}
}

func testLatestSample(t *testing.T, s storage.Store) {
	ctx := context.Background()
	series := model.Series{Name: "target_ip", Labels: []model.Label{
		{Name: "target", Value: "gw"},
		{Name: "ip", Value: "192.0.2.50"},
	}}
	base := at(1, 0, 0)
	samples := []model.Sample{
		{Series: series, Time: base, Value: 1},
		{Series: series, Time: base.Add(time.Minute), Value: 2},
		{Series: series, Time: base.Add(3 * time.Hour), Value: 3},
		{Series: series, Time: base.Add(6 * time.Hour), Value: 4},
	}
	if err := s.AppendSamples(ctx, samples); err != nil {
		t.Fatal(err)
	}
	got, ok, err := s.LatestSample(ctx, series, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if !ok || got.Value != 4 || !got.Time.Equal(samples[3].Time) || got.Series.Name != series.Name {
		t.Fatalf("latest = %+v ok %v", got, ok)
	}
	// end is exclusive, including across a chunk boundary and inside one chunk.
	bounded, ok, err := s.LatestSample(ctx, series, samples[3].Time)
	if err != nil {
		t.Fatal(err)
	}
	if !ok || bounded.Value != 3 || !bounded.Time.Equal(samples[2].Time) {
		t.Fatalf("chunk bound = %+v ok %v", bounded, ok)
	}
	inside, ok, err := s.LatestSample(ctx, series, samples[1].Time)
	if err != nil {
		t.Fatal(err)
	}
	if !ok || inside.Value != 1 || !inside.Time.Equal(samples[0].Time) {
		t.Fatalf("same chunk = %+v ok %v", inside, ok)
	}
	before, ok, err := s.LatestSample(ctx, series, samples[0].Time)
	if err != nil {
		t.Fatal(err)
	}
	if ok {
		t.Fatalf("before first = %+v", before)
	}
	missing, ok, err := s.LatestSample(ctx, model.Series{Name: "absent"}, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if ok {
		t.Fatalf("missing series = %+v", missing)
	}
}

func testEarliestSample(t *testing.T, s storage.Store) {
	ctx := context.Background()
	series := model.Series{Name: "target_ip", Labels: []model.Label{
		{Name: "target", Value: "gw"},
		{Name: "ip", Value: "192.0.2.50"},
	}}
	base := at(1, 0, 0)
	samples := []model.Sample{
		{Series: series, Time: base, Value: 1},
		{Series: series, Time: base.Add(time.Minute), Value: 2},
		{Series: series, Time: base.Add(3 * time.Hour), Value: 3},
		{Series: series, Time: base.Add(6 * time.Hour), Value: 4},
	}
	if err := s.AppendSamples(ctx, samples); err != nil {
		t.Fatal(err)
	}
	got, ok, err := s.EarliestSample(ctx, series)
	if err != nil {
		t.Fatal(err)
	}
	if !ok || got.Value != 1 || !got.Time.Equal(samples[0].Time) || got.Series.Name != series.Name {
		t.Fatalf("earliest = %+v ok %v", got, ok)
	}
	missing, ok, err := s.EarliestSample(ctx, model.Series{Name: "absent"})
	if err != nil {
		t.Fatal(err)
	}
	if ok {
		t.Fatalf("missing series = %+v", missing)
	}
}

func testRollup5m(t *testing.T, s storage.Store) {
	ctx := context.Background()
	series := model.Series{Name: "latency", Labels: []model.Label{{Name: "host", Value: "pi"}}}
	first := []model.Sample{
		{Series: series, Time: at(17, 16, 5), Value: 10},
		{Series: series, Time: at(17, 17, 0), Value: 30},
		{Series: series, Time: at(17, 20, 0), Value: 100},
	}
	if err := s.AppendSamples(ctx, first); err != nil {
		t.Fatal(err)
	}
	second := []model.Sample{{Series: series, Time: at(17, 19, 0), Value: 20}}
	if err := s.AppendSamples(ctx, second); err != nil {
		t.Fatal(err)
	}
	if _, err := s.QueryRollup(ctx, series, at(17, 15, 0), at(17, 25, 0), time.Minute); err == nil {
		t.Fatal("width of one minute was accepted")
	}
	got, err := s.QueryRollup(ctx, series, at(17, 15, 0), at(17, 25, 0), storage.Rollup5m)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("buckets = %+v", got)
	}
	assertRollup(t, got[0], at(17, 15, 0), at(17, 20, 0), 10, 20, 30, 3)
	assertRollup(t, got[1], at(17, 20, 0), at(17, 25, 0), 100, 100, 100, 1)
}

func testRollup1h(t *testing.T, s storage.Store) {
	ctx := context.Background()
	series := model.Series{Name: "latency", Labels: []model.Label{{Name: "host", Value: "pi"}}}
	if err := s.AppendSamples(ctx, []model.Sample{
		{Series: series, Time: at(17, 10, 0), Value: 5},
		{Series: series, Time: at(18, 10, 0), Value: 100},
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.AppendSamples(ctx, []model.Sample{
		{Series: series, Time: at(17, 50, 0), Value: 15},
	}); err != nil {
		t.Fatal(err)
	}
	got, err := s.QueryRollup(ctx, series, at(17, 0, 0), at(19, 0, 0), storage.Rollup1h)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("buckets = %+v", got)
	}
	assertRollup(t, got[0], at(17, 0, 0), at(18, 0, 0), 5, 10, 15, 2)
	assertRollup(t, got[1], at(18, 0, 0), at(19, 0, 0), 100, 100, 100, 1)
}

func testRollupSkipsNaN(t *testing.T, s storage.Store) {
	ctx := context.Background()
	series := model.Series{Name: "latency", Labels: []model.Label{{Name: "host", Value: "pi"}}}
	if err := s.AppendSamples(ctx, []model.Sample{
		{Series: series, Time: at(17, 16, 5), Value: 10},
		{Series: series, Time: at(17, 17, 0), Value: math.NaN()},
		{Series: series, Time: at(17, 18, 0), Value: 30},
	}); err != nil {
		t.Fatal(err)
	}
	got, err := s.QueryRollup(ctx, series, at(17, 15, 0), at(17, 20, 0), storage.Rollup5m)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("buckets = %+v", got)
	}
	assertRollup(t, got[0], at(17, 15, 0), at(17, 20, 0), 10, 20, 30, 2)
	hour, err := s.QueryRollup(ctx, series, at(17, 0, 0), at(18, 0, 0), storage.Rollup1h)
	if err != nil {
		t.Fatal(err)
	}
	if len(hour) != 1 {
		t.Fatalf("hour buckets = %+v", hour)
	}
	assertRollup(t, hour[0], at(17, 0, 0), at(18, 0, 0), 10, 20, 30, 2)

	onlyNaN := model.Series{Name: "loss", Labels: []model.Label{{Name: "host", Value: "pi"}}}
	if err := s.AppendSamples(ctx, []model.Sample{
		{Series: onlyNaN, Time: at(17, 16, 5), Value: math.NaN()},
	}); err != nil {
		t.Fatal(err)
	}
	empty, err := s.QueryRollup(ctx, onlyNaN, at(17, 15, 0), at(17, 20, 0), storage.Rollup5m)
	if err != nil {
		t.Fatal(err)
	}
	if len(empty) != 0 {
		t.Fatalf("NaN-only bucket = %+v", empty)
	}
}

func testDeleteRange(t *testing.T, s storage.Store) {
	ctx := context.Background()
	series := model.Series{Name: "latency", Labels: []model.Label{{Name: "host", Value: "pi"}}}
	if err := s.AppendSamples(ctx, []model.Sample{
		{Series: series, Time: at(16, 0, 0), Value: 1},
		{Series: series, Time: at(17, 0, 0), Value: 2},
		{Series: series, Time: at(17, 30, 0), Value: 3},
		{Series: series, Time: at(18, 0, 0), Value: 4},
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.AppendLogs(ctx, []model.LogEvent{
		{Time: at(16, 0, 0), Host: "pi", Severity: 3, Message: "old"},
		{Time: at(18, 0, 0), Host: "pi", Severity: 3, Message: "new"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.AppendAlerts(ctx, []model.Alert{
		{Time: at(16, 0, 0), Target: "pi", Name: "latency", State: model.StateWarn, Message: "old"},
		{Time: at(18, 0, 0), Target: "pi", Name: "latency", State: model.StateWarn, Message: "new"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.AppendTraps(ctx, []model.TrapEvent{
		{Time: at(16, 0, 0), Source: "10.0.0.1", OID: "1.3.6.1.6.3.1.1.5.3", Name: "linkDown"},
		{Time: at(18, 0, 0), Source: "10.0.0.1", OID: "1.3.6.1.6.3.1.1.5.4", Name: "linkUp"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.PutOutage(ctx, model.Outage{Target: "pi", Start: at(15, 0, 0), End: at(16, 0, 0)}); err != nil {
		t.Fatal(err)
	}
	if err := s.PutOutage(ctx, model.Outage{Target: "pi", Start: at(16, 30, 0)}); err != nil {
		t.Fatal(err)
	}
	horizon := at(17, 30, 0)
	if err := s.DeleteRange(ctx, horizon); err != nil {
		t.Fatal(err)
	}
	got, err := s.QuerySamples(ctx, series, at(15, 0, 0), at(19, 0, 0))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || !got[0].Time.Equal(horizon) || got[0].Value != 3 || !got[1].Time.Equal(at(18, 0, 0)) || got[1].Value != 4 {
		t.Fatalf("samples = %+v", got)
	}
	rolls, err := s.QueryRollup(ctx, series, at(16, 0, 0), at(19, 0, 0), storage.Rollup1h)
	if err != nil {
		t.Fatal(err)
	}
	// 16:00 was the only sample in the 16:00 hour. 17:00 keeps 17:30. 18:00 keeps 18:00.
	if len(rolls) != 2 {
		t.Fatalf("rollups = %+v", rolls)
	}
	assertRollup(t, rolls[0], at(17, 0, 0), at(18, 0, 0), 3, 3, 3, 1)
	assertRollup(t, rolls[1], at(18, 0, 0), at(19, 0, 0), 4, 4, 4, 1)
	logs, err := s.QueryLogs(ctx, "pi", 3, time.Time{}, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if len(logs) != 1 || logs[0].Message != "new" {
		t.Fatalf("logs = %+v", logs)
	}
	alerts, err := s.QueryAlerts(ctx, time.Time{}, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if len(alerts) != 1 || alerts[0].Message != "new" {
		t.Fatalf("alerts = %+v", alerts)
	}
	traps, err := s.QueryTraps(ctx, time.Time{}, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if len(traps) != 1 || traps[0].Name != "linkUp" {
		t.Fatalf("traps = %+v", traps)
	}
	outages, err := s.ListOutages(ctx, "pi")
	if err != nil {
		t.Fatal(err)
	}
	if len(outages) != 1 || !outages[0].Start.Equal(at(16, 30, 0)) || !outages[0].End.IsZero() {
		t.Fatalf("outages = %+v", outages)
	}
}

func testRetain(t *testing.T, s storage.Store) {
	ctx := context.Background()
	series := model.Series{Name: "latency", Labels: []model.Label{{Name: "host", Value: "pi"}}}
	if err := s.AppendSamples(ctx, []model.Sample{
		{Series: series, Time: at(10, 0, 0), Value: 1},
		{Series: series, Time: at(16, 0, 0), Value: 2},
		{Series: series, Time: at(18, 0, 0), Value: 3},
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.AppendLogs(ctx, []model.LogEvent{
		{Time: at(10, 0, 0), Host: "pi", Severity: 3, Message: "old"},
		{Time: at(16, 0, 0), Host: "pi", Severity: 3, Message: "mid"},
		{Time: at(18, 0, 0), Host: "pi", Severity: 3, Message: "new"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.AppendAlerts(ctx, []model.Alert{
		{Time: at(10, 0, 0), Target: "pi", Name: "latency", State: model.StateWarn, Message: "old"},
		{Time: at(18, 0, 0), Target: "pi", Name: "latency", State: model.StateWarn, Message: "new"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.AppendTraps(ctx, []model.TrapEvent{
		{Time: at(10, 0, 0), Source: "10.0.0.1", OID: "1.3.6.1.6.3.1.1.5.3", Name: "linkDown"},
		{Time: at(18, 0, 0), Source: "10.0.0.1", OID: "1.3.6.1.6.3.1.1.5.4", Name: "linkUp"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.Retain(ctx, at(12, 0, 0), at(17, 0, 0)); err != nil {
		t.Fatal(err)
	}
	got, err := s.QuerySamples(ctx, series, time.Time{}, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].Value != 2 || got[1].Value != 3 {
		t.Fatalf("samples = %+v", got)
	}
	logs, err := s.QueryLogs(ctx, "pi", 3, time.Time{}, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if len(logs) != 1 || logs[0].Message != "new" {
		t.Fatalf("logs = %+v", logs)
	}
	alerts, err := s.QueryAlerts(ctx, time.Time{}, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if len(alerts) != 1 || alerts[0].Message != "new" {
		t.Fatalf("alerts = %+v", alerts)
	}
	traps, err := s.QueryTraps(ctx, time.Time{}, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if len(traps) != 1 || traps[0].Name != "linkUp" {
		t.Fatalf("traps = %+v", traps)
	}
}

func testLogs(t *testing.T, s storage.Store) {
	ctx := context.Background()
	events := []model.LogEvent{
		{Time: at(17, 1, 0), Host: "pi", Facility: 16, Severity: 3, Message: "down"},
		{Time: at(17, 2, 0), Host: "pi", Facility: 16, Severity: 4, Message: "warn"},
		{Time: at(17, 1, 30), Host: "nas", Facility: 1, Severity: 3, Message: "other"},
	}
	if err := s.AppendLogs(ctx, events); err != nil {
		t.Fatal(err)
	}
	got, err := s.QueryLogs(ctx, "pi", 3, time.Time{}, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Message != "down" || got[0].Facility != 16 || got[0].Host != "pi" || !got[0].Time.Equal(at(17, 1, 0)) {
		t.Fatalf("logs = %+v", got)
	}
	listed, err := s.ListLogs(ctx, time.Time{}, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if len(listed) != 3 || listed[0].Message != "down" || listed[1].Host != "nas" || listed[2].Message != "warn" {
		t.Fatalf("list = %+v", listed)
	}
	ranged, err := s.QueryLogs(ctx, "pi", 4, at(17, 0, 0), at(17, 3, 0))
	if err != nil {
		t.Fatal(err)
	}
	if len(ranged) != 1 || ranged[0].Message != "warn" {
		t.Fatalf("ranged = %+v", ranged)
	}
}

func testListLogsTail(t *testing.T, s storage.Store) {
	ctx := context.Background()
	start := at(17, 0, 0)
	var events []model.LogEvent
	for i := 0; i < 10; i++ {
		events = append(events, model.LogEvent{
			Time: start.Add(time.Duration(i) * time.Second), Host: "pi", Severity: 6,
			Message: "m" + string(rune('0'+i)),
		})
	}
	if err := s.AppendLogs(ctx, events); err != nil {
		t.Fatal(err)
	}
	got, err := s.ListLogsTail(ctx, start, start.Add(time.Minute), 3)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 || got[0].Message != "m7" || got[1].Message != "m8" || got[2].Message != "m9" {
		t.Fatalf("tail = %+v", got)
	}
	all, err := s.ListLogsTail(ctx, start, start.Add(time.Minute), 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 10 || all[0].Message != "m0" || all[9].Message != "m9" {
		t.Fatalf("unbounded tail = %+v", all)
	}
	ranged, err := s.ListLogsTail(ctx, start.Add(2*time.Second), start.Add(5*time.Second), 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(ranged) != 3 || ranged[0].Message != "m2" || ranged[2].Message != "m4" {
		t.Fatalf("ranged tail = %+v", ranged)
	}
}

func testScan(t *testing.T, s storage.Store) {
	ctx := context.Background()
	logs := []model.LogEvent{
		{Time: at(17, 1, 0), Host: "pi", Facility: 16, Severity: 3, Message: "down"},
		{Time: at(17, 2, 0), Host: "nas", Facility: 1, Severity: 4, Message: "warn"},
	}
	if err := s.AppendLogs(ctx, logs); err != nil {
		t.Fatal(err)
	}
	alerts := []model.Alert{
		{Time: at(17, 3, 0), Target: "pi", Name: "latency", State: model.StateWarn, Message: "high"},
		{Time: at(17, 4, 0), Target: "pi", Name: "latency", State: model.StateRecovered, Message: "ok"},
	}
	if err := s.AppendAlerts(ctx, alerts); err != nil {
		t.Fatal(err)
	}
	traps := []model.TrapEvent{
		{Time: at(17, 5, 0), Source: "10.0.0.1", OID: "1.3.6.1.6.3.1.1.5.3", Name: "linkDown"},
		{Time: at(17, 6, 0), Source: "10.0.0.1", OID: "1.3.6.1.6.3.1.1.5.4", Name: "linkUp"},
	}
	if err := s.AppendTraps(ctx, traps); err != nil {
		t.Fatal(err)
	}

	var gotLogs []model.LogEvent
	if err := s.ScanLogs(ctx, time.Time{}, time.Time{}, func(event model.LogEvent) error {
		gotLogs = append(gotLogs, event)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	listed, err := s.ListLogs(ctx, time.Time{}, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if len(gotLogs) != len(listed) || len(gotLogs) != 2 || gotLogs[0].Message != "down" || gotLogs[1].Host != "nas" {
		t.Fatalf("scan logs = %+v list = %+v", gotLogs, listed)
	}

	var gotAlerts []model.Alert
	if err := s.ScanAlerts(ctx, time.Time{}, time.Time{}, func(alert model.Alert) error {
		gotAlerts = append(gotAlerts, alert)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	queried, err := s.QueryAlerts(ctx, time.Time{}, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if len(gotAlerts) != 2 || len(queried) != 2 || gotAlerts[0] != queried[0] || gotAlerts[1] != queried[1] {
		t.Fatalf("scan alerts = %+v query = %+v", gotAlerts, queried)
	}

	var gotTraps []model.TrapEvent
	if err := s.ScanTraps(ctx, time.Time{}, time.Time{}, func(trap model.TrapEvent) error {
		gotTraps = append(gotTraps, trap)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	listedTraps, err := s.QueryTraps(ctx, time.Time{}, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if len(gotTraps) != 2 || len(listedTraps) != 2 || gotTraps[0].Name != "linkDown" || gotTraps[1].Name != "linkUp" {
		t.Fatalf("scan traps = %+v query = %+v", gotTraps, listedTraps)
	}

	stop := errString("stop")
	seen := 0
	err = s.ScanLogs(ctx, time.Time{}, time.Time{}, func(model.LogEvent) error {
		seen++
		return stop
	})
	if err != stop || seen != 1 {
		t.Fatalf("aborted scan: seen %d err %v", seen, err)
	}
	if err := s.ScanAlerts(ctx, time.Time{}, time.Time{}, nil); err == nil {
		t.Fatal("nil alert scan succeeded")
	}
	if err := s.ScanLogs(ctx, time.Time{}, time.Time{}, nil); err == nil {
		t.Fatal("nil log scan succeeded")
	}
	if err := s.ScanTraps(ctx, time.Time{}, time.Time{}, nil); err == nil {
		t.Fatal("nil trap scan succeeded")
	}
}

type errString string

func (e errString) Error() string { return string(e) }

func testOutage(t *testing.T, s storage.Store) {
	ctx := context.Background()
	start := at(17, 0, 0)
	end := start.Add(3 * time.Minute)
	if err := s.PutOutage(ctx, model.Outage{Target: "pi", Start: start}); err != nil {
		t.Fatal(err)
	}
	open, err := s.ListOutages(ctx, "pi")
	if err != nil {
		t.Fatal(err)
	}
	if len(open) != 1 || !open[0].End.IsZero() || open[0].Duration() != 0 {
		t.Fatalf("open = %+v duration %s", open, open[0].Duration())
	}
	if err := s.PutOutage(ctx, model.Outage{Target: "pi", Start: start, End: end}); err != nil {
		t.Fatal(err)
	}
	if err := s.PutOutage(ctx, model.Outage{Target: "nas", Start: start, End: end}); err != nil {
		t.Fatal(err)
	}
	got, err := s.ListOutages(ctx, "pi")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("outages = %+v", got)
	}
	if !got[0].Start.Equal(start) || !got[0].End.Equal(end) || got[0].Duration() != 3*time.Minute || got[0].Target != "pi" {
		t.Fatalf("outage = %+v duration %s", got[0], got[0].Duration())
	}
	other, err := s.ListOutages(ctx, "edge")
	if err != nil {
		t.Fatal(err)
	}
	if len(other) != 0 {
		t.Fatalf("other = %+v", other)
	}
}

func testAlertAndTrap(t *testing.T, s storage.Store) {
	ctx := context.Background()
	alert := model.Alert{
		Time: at(17, 4, 0), Target: "pi", Name: "latency", State: model.StateWarn, Message: "high",
	}
	trap := model.TrapEvent{
		Time: at(17, 5, 0), Source: "10.0.0.1", OID: "1.3.6.1.6.3.1.1.5.3", Name: "linkDown",
		VarBinds: []model.VarBind{{OID: "1.3.6.1.2.1.2.2.1.1.2", Value: "2"}},
	}
	if err := s.AppendAlerts(ctx, []model.Alert{alert}); err != nil {
		t.Fatal(err)
	}
	if err := s.AppendTraps(ctx, []model.TrapEvent{trap}); err != nil {
		t.Fatal(err)
	}
	gotA, err := s.QueryAlerts(ctx, time.Time{}, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if len(gotA) != 1 || gotA[0] != alert {
		t.Fatalf("alert = %+v", gotA)
	}
	gotT, err := s.QueryTraps(ctx, at(17, 5, 0), at(17, 6, 0))
	if err != nil {
		t.Fatal(err)
	}
	if len(gotT) != 1 || gotT[0].Name != "linkDown" || gotT[0].OID != trap.OID || len(gotT[0].VarBinds) != 1 || gotT[0].VarBinds[0] != trap.VarBinds[0] {
		t.Fatalf("trap = %+v", gotT)
	}
}

func testTrapSourceIndex(t *testing.T, s storage.Store) {
	ctx := context.Background()
	if err := s.AppendTraps(ctx, []model.TrapEvent{
		{Time: at(17, 1, 0), Source: "192.0.2.1", OID: "1.3.6.1.6.3.1.1.5.3", Name: "linkDown"},
		{Time: at(17, 2, 0), Source: "198.51.100.20", OID: "1.3.6.1.6.3.1.1.5.1", Name: "coldStart"},
		{Time: at(17, 3, 0), Source: "::ffff:192.0.2.1", OID: "1.3.6.1.6.3.1.1.5.4", Name: "linkUp"},
		{Time: at(17, 4, 0), Source: "192.0.2.1", OID: "1.3.6.1.6.3.1.1.5.3", Name: "linkDown"},
	}); err != nil {
		t.Fatal(err)
	}
	got, err := s.QueryTrapsBySource(ctx, "192.0.2.1", time.Time{}, time.Time{}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 || got[0].Name != "linkDown" || got[1].Name != "linkUp" || got[2].Name != "linkDown" {
		t.Fatalf("source traps = %+v", got)
	}
	if got[0].Source != "192.0.2.1" || got[1].Source != "192.0.2.1" {
		t.Fatalf("canonical source = %+v", got)
	}
	limited, err := s.QueryTrapsBySource(ctx, "::ffff:192.0.2.1", time.Time{}, time.Time{}, 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(limited) != 2 || limited[0].Time != at(17, 4, 0) || limited[1].Time != at(17, 3, 0) {
		t.Fatalf("limited = %+v", limited)
	}
	other, err := s.QueryTrapsBySource(ctx, "198.51.100.20", time.Time{}, time.Time{}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(other) != 1 || other[0].Name != "coldStart" {
		t.Fatalf("other = %+v", other)
	}
	if err := s.Retain(ctx, at(17, 3, 0), at(17, 3, 0)); err != nil {
		t.Fatal(err)
	}
	kept, err := s.QueryTrapsBySource(ctx, "192.0.2.1", time.Time{}, time.Time{}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(kept) != 2 || kept[0].Time != at(17, 4, 0) || kept[1].Time != at(17, 3, 0) {
		t.Fatalf("after retain = %+v", kept)
	}
}

func testConcurrent(t *testing.T, s storage.Store) {
	ctx := context.Background()
	const n = 8
	errc := make(chan error, n)
	for i := 0; i < n; i++ {
		i := i
		go func() {
			series := model.Series{Name: "up", Labels: []model.Label{{Name: "i", Value: string(rune('a' + i))}}}
			errc <- s.AppendSamples(ctx, []model.Sample{{
				Series: series,
				Time:   at(17, 0, 0),
				Value:  float64(i),
			}})
		}()
	}
	for i := 0; i < n; i++ {
		if err := <-errc; err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < n; i++ {
		series := model.Series{Name: "up", Labels: []model.Label{{Name: "i", Value: string(rune('a' + i))}}}
		got, err := s.QuerySamples(ctx, series, time.Time{}, time.Time{})
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != 1 || got[0].Value != float64(i) {
			t.Fatalf("series %d = %+v", i, got)
		}
	}
}

func testBlob(t *testing.T, s storage.Store) {
	ctx := context.Background()
	old := model.Blob{Target: "dish", Kind: model.BlobStarlinkMap, Time: at(10, 0, 0), Data: []byte("old")}
	newer := model.Blob{Target: "dish", Kind: model.BlobStarlinkMap, Time: at(12, 0, 0), Data: []byte("new")}
	if err := s.PutBlob(ctx, old); err != nil {
		t.Fatal(err)
	}
	if err := s.PutBlob(ctx, newer); err != nil {
		t.Fatal(err)
	}
	got, ok, err := s.LatestBlob(ctx, "dish", model.BlobStarlinkMap)
	if err != nil || !ok {
		t.Fatalf("latest: ok=%v err=%v", ok, err)
	}
	if string(got.Data) != "new" || !got.Time.Equal(newer.Time) {
		t.Fatalf("latest = %+v", got)
	}
	if err := s.Retain(ctx, at(11, 0, 0), at(11, 0, 0)); err != nil {
		t.Fatal(err)
	}
	got, ok, err = s.LatestBlob(ctx, "dish", model.BlobStarlinkMap)
	if err != nil || !ok || string(got.Data) != "new" {
		t.Fatalf("after retain latest = %+v ok=%v err=%v", got, ok, err)
	}
	if err := s.Retain(ctx, at(13, 0, 0), at(13, 0, 0)); err != nil {
		t.Fatal(err)
	}
	_, ok, err = s.LatestBlob(ctx, "dish", model.BlobStarlinkMap)
	if err != nil || ok {
		t.Fatalf("expired blob still present ok=%v err=%v", ok, err)
	}
}

func testSchemaAndIPSeries(t *testing.T, s storage.Store) {
	ctx := context.Background()
	got, err := s.SchemaVersion(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if got != storage.SchemaVersion {
		t.Fatalf("schema = %q, want %q", got, storage.SchemaVersion)
	}
	series := model.Series{Name: model.MetricPingRTTAvg, Labels: []model.Label{
		{Name: model.LabelTarget, Value: "192.0.2.1"},
	}}
	id, err := s.SeriesID(ctx, series)
	if err != nil {
		t.Fatal(err)
	}
	if id == 0 {
		t.Fatal("IP-labeled series id is zero")
	}
	when := at(17, 0, 0)
	if err := s.AppendSamples(ctx, []model.Sample{{Series: series, Time: when, Value: 12}}); err != nil {
		t.Fatal(err)
	}
	samples, err := s.QuerySamples(ctx, series, time.Time{}, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if len(samples) != 1 || samples[0].Value != 12 {
		t.Fatalf("samples = %+v", samples)
	}
	listed, err := s.ListSeries(ctx)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, item := range listed {
		if model.SameSeries(item, series) {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("ListSeries missing IP-labeled series: %+v", listed)
	}
}

func testTargetMetaRename(t *testing.T, s storage.Store) {
	ctx := context.Background()
	series := model.Series{Name: model.MetricPingRTTAvg, Labels: []model.Label{
		{Name: model.LabelTarget, Value: "192.0.2.1"},
	}}
	id, err := s.SeriesID(ctx, series)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.PutTargetMeta(ctx, model.TargetMeta{IP: "192.0.2.1", Name: "gateway"}); err != nil {
		t.Fatal(err)
	}
	meta, ok, err := s.GetTargetMeta(ctx, "192.0.2.1")
	if err != nil || !ok {
		t.Fatalf("get: ok=%v err=%v", ok, err)
	}
	if meta.IP != "192.0.2.1" || meta.Name != "gateway" {
		t.Fatalf("meta = %+v", meta)
	}
	if err := s.PutTargetMeta(ctx, model.TargetMeta{IP: "::ffff:192.0.2.1", Name: "gateway.example"}); err != nil {
		t.Fatal(err)
	}
	renamed, ok, err := s.GetTargetMeta(ctx, "192.0.2.1")
	if err != nil || !ok {
		t.Fatalf("renamed get: ok=%v err=%v", ok, err)
	}
	if renamed.Name != "gateway.example" || renamed.IP != "192.0.2.1" {
		t.Fatalf("renamed = %+v", renamed)
	}
	again, err := s.SeriesID(ctx, series)
	if err != nil {
		t.Fatal(err)
	}
	if again != id {
		t.Fatalf("series id changed from %d to %d after rename", id, again)
	}
	if err := s.PutTargetMeta(ctx, model.TargetMeta{IP: "gateway", Name: "nope"}); err == nil {
		t.Fatal("hostname was accepted as target metadata")
	}
}

func testOutageCanonicalIP(t *testing.T, s storage.Store) {
	ctx := context.Background()
	start := at(17, 0, 0)
	end := start.Add(2 * time.Minute)
	if err := s.PutOutage(ctx, model.Outage{Target: "192.0.2.1", Start: start, End: end}); err != nil {
		t.Fatal(err)
	}
	if err := s.PutOutage(ctx, model.Outage{Target: "192.0.2.2", Start: start, End: end}); err != nil {
		t.Fatal(err)
	}
	if err := s.PutOutage(ctx, model.Outage{Target: model.LinkTarget("192.0.2.1", "eth0"), Start: start}); err != nil {
		t.Fatal(err)
	}
	got, err := s.ListOutages(ctx, "192.0.2.1")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Target != "192.0.2.1" || !got[0].Start.Equal(start) || !got[0].End.Equal(end) {
		t.Fatalf("device outages = %+v", got)
	}
	mapped, err := s.ListOutages(ctx, "::ffff:192.0.2.1")
	if err != nil {
		t.Fatal(err)
	}
	if len(mapped) != 1 || mapped[0].Target != "192.0.2.1" {
		t.Fatalf("mapped list = %+v", mapped)
	}
	link, err := s.ListOutages(ctx, model.LinkTarget("192.0.2.1", "eth0"))
	if err != nil {
		t.Fatal(err)
	}
	if len(link) != 1 || link[0].Target != "192.0.2.1/eth0" || !link[0].End.IsZero() {
		t.Fatalf("interface outages = %+v", link)
	}
	v6start := at(18, 0, 0)
	if err := s.PutOutage(ctx, model.Outage{Target: "2001:db8::1", Start: v6start}); err != nil {
		t.Fatal(err)
	}
	if err := s.PutOutage(ctx, model.Outage{Target: model.LinkTarget("2001:0db8::1", "eth0"), Start: v6start}); err != nil {
		t.Fatal(err)
	}
	device, err := s.ListOutages(ctx, "2001:db8::1")
	if err != nil {
		t.Fatal(err)
	}
	if len(device) != 1 || device[0].Target != "2001:db8::1" {
		t.Fatalf("ipv6 device = %+v", device)
	}
	iface, err := s.ListOutages(ctx, model.LinkTarget("2001:db8::1", "eth0"))
	if err != nil {
		t.Fatal(err)
	}
	if len(iface) != 1 || iface[0].Target != "2001:db8::1/eth0" {
		t.Fatalf("ipv6 interface = %+v", iface)
	}
	slashStart := at(19, 0, 0)
	slash := model.LinkTarget("192.0.2.1", "GigabitEthernet1/0/1")
	if err := s.PutOutage(ctx, model.Outage{Target: slash, Start: slashStart}); err != nil {
		t.Fatal(err)
	}
	slashGot, err := s.ListOutages(ctx, slash)
	if err != nil {
		t.Fatal(err)
	}
	if len(slashGot) != 1 || slashGot[0].Target != "192.0.2.1/GigabitEthernet1/0/1" || !slashGot[0].Start.Equal(slashStart) {
		t.Fatalf("slash interface outages = %+v", slashGot)
	}
	deviceOnly, err := s.ListOutages(ctx, "192.0.2.1")
	if err != nil {
		t.Fatal(err)
	}
	if len(deviceOnly) != 1 || deviceOnly[0].Target != "192.0.2.1" {
		t.Fatalf("slash interface leaked into device outages = %+v", deviceOnly)
	}
}

func testRetainIPKeyed(t *testing.T, s storage.Store) {
	ctx := context.Background()
	if err := s.PutTargetMeta(ctx, model.TargetMeta{IP: "192.0.2.1", Name: "gateway"}); err != nil {
		t.Fatal(err)
	}
	if err := s.PutOutage(ctx, model.Outage{Target: "192.0.2.1", Start: at(15, 0, 0), End: at(16, 0, 0)}); err != nil {
		t.Fatal(err)
	}
	if err := s.PutOutage(ctx, model.Outage{Target: "192.0.2.1", Start: at(16, 30, 0)}); err != nil {
		t.Fatal(err)
	}
	if err := s.AppendLogs(ctx, []model.LogEvent{
		{Time: at(16, 0, 0), Host: "pi", Severity: 3, Message: "old"},
		{Time: at(18, 0, 0), Host: "pi", Severity: 3, Message: "new"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.AppendAlerts(ctx, []model.Alert{
		{Time: at(16, 0, 0), Target: "192.0.2.1", Name: "latency", State: model.StateWarn, Message: "old"},
		{Time: at(18, 0, 0), Target: "::ffff:192.0.2.1", Name: "latency", State: model.StateWarn, Message: "new"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.AppendTraps(ctx, []model.TrapEvent{
		{Time: at(16, 0, 0), Source: "192.0.2.1", OID: "1.3.6.1.6.3.1.1.5.3", Name: "linkDown"},
		{Time: at(18, 0, 0), Source: "::ffff:192.0.2.1", OID: "1.3.6.1.6.3.1.1.5.4", Name: "linkUp"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.Retain(ctx, at(17, 0, 0), at(17, 0, 0)); err != nil {
		t.Fatal(err)
	}
	outages, err := s.ListOutages(ctx, "192.0.2.1")
	if err != nil {
		t.Fatal(err)
	}
	if len(outages) != 1 || !outages[0].Start.Equal(at(16, 30, 0)) || !outages[0].End.IsZero() {
		t.Fatalf("outages = %+v", outages)
	}
	logs, err := s.ListLogs(ctx, time.Time{}, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if len(logs) != 1 || logs[0].Message != "new" {
		t.Fatalf("logs = %+v", logs)
	}
	alerts, err := s.QueryAlerts(ctx, time.Time{}, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if len(alerts) != 1 || alerts[0].Message != "new" || alerts[0].Target != "192.0.2.1" {
		t.Fatalf("alerts = %+v", alerts)
	}
	traps, err := s.QueryTraps(ctx, time.Time{}, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if len(traps) != 1 || traps[0].Name != "linkUp" || traps[0].Source != "192.0.2.1" {
		t.Fatalf("traps = %+v", traps)
	}
	bySource, err := s.QueryTrapsBySource(ctx, "192.0.2.1", time.Time{}, time.Time{}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(bySource) != 1 || bySource[0].Name != "linkUp" {
		t.Fatalf("source index after retain = %+v", bySource)
	}
	meta, ok, err := s.GetTargetMeta(ctx, "192.0.2.1")
	if err != nil || !ok || meta.Name != "gateway" {
		t.Fatalf("metadata after retain = %+v ok=%v err=%v", meta, ok, err)
	}
}

func testCheckLabeledSeries(t *testing.T, s storage.Store) {
	ctx := context.Background()
	admin := model.Series{Name: model.MetricHTTPOK, Labels: []model.Label{
		{Name: model.LabelTarget, Value: "192.0.2.1"},
		{Name: model.LabelCheck, Value: "admin"},
	}}
	docs := model.Series{Name: model.MetricHTTPOK, Labels: []model.Label{
		{Name: model.LabelTarget, Value: "192.0.2.1"},
		{Name: model.LabelCheck, Value: "docs"},
	}}
	if err := s.AppendSamples(ctx, []model.Sample{
		{Series: admin, Time: at(16, 0, 0), Value: 1},
		{Series: admin, Time: at(18, 0, 0), Value: 1},
		{Series: docs, Time: at(16, 0, 0), Value: 0},
		{Series: docs, Time: at(18, 0, 0), Value: 0},
	}); err != nil {
		t.Fatal(err)
	}
	adminID, err := s.SeriesID(ctx, admin)
	if err != nil {
		t.Fatal(err)
	}
	docsID, err := s.SeriesID(ctx, docs)
	if err != nil {
		t.Fatal(err)
	}
	if adminID == 0 || docsID == 0 || adminID == docsID {
		t.Fatalf("series ids admin=%d docs=%d", adminID, docsID)
	}
	rolls, err := s.QueryRollup(ctx, docs, at(16, 0, 0), at(19, 0, 0), storage.Rollup1h)
	if err != nil {
		t.Fatal(err)
	}
	if len(rolls) == 0 {
		t.Fatal("check-labeled series wrote no rollup")
	}
	if err := s.PutOutage(ctx, model.Outage{Target: model.CheckTarget("192.0.2.1", "docs"), Start: at(16, 30, 0)}); err != nil {
		t.Fatal(err)
	}
	if err := s.Retain(ctx, at(17, 0, 0), at(17, 0, 0)); err != nil {
		t.Fatal(err)
	}
	got, err := s.QuerySamples(ctx, admin, at(15, 0, 0), at(19, 0, 0))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Value != 1 {
		t.Fatalf("admin after retain = %+v", got)
	}
	other, err := s.QuerySamples(ctx, docs, at(15, 0, 0), at(19, 0, 0))
	if err != nil {
		t.Fatal(err)
	}
	if len(other) != 1 || other[0].Value != 0 {
		t.Fatalf("docs after retain = %+v", other)
	}
	outages, err := s.ListOutages(ctx, model.CheckTarget("192.0.2.1", "docs"))
	if err != nil {
		t.Fatal(err)
	}
	if len(outages) != 1 || !outages[0].End.IsZero() {
		t.Fatalf("open check outage = %+v", outages)
	}
	device, err := s.ListOutages(ctx, "192.0.2.1")
	if err != nil {
		t.Fatal(err)
	}
	if len(device) != 0 {
		t.Fatalf("device outages = %+v", device)
	}
}

func at(hour, min, sec int) time.Time {
	return time.Date(2026, 12, 10, hour, min, sec, 0, time.UTC)
}

func assertRollup(t *testing.T, got storage.Rollup, start, end time.Time, min, avg, max float64, count int) {
	t.Helper()
	if !got.Start.Equal(start) || !got.End.Equal(end) || got.Min != min || got.Avg != avg || got.Max != max || got.Count != count {
		t.Fatalf("rollup = {%s %s min %v avg %v max %v count %d}", got.Start, got.End, got.Min, got.Avg, got.Max, got.Count)
	}
}
