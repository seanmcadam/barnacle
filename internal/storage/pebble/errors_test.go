// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package pebble

import (
	"context"
	"errors"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cockroachdb/pebble/v2"
	"github.com/cockroachdb/pebble/v2/vfs"
	"github.com/seanmcadam/barnacle/internal/model"
	"github.com/seanmcadam/barnacle/internal/storage"
)

func TestCancelledContext(t *testing.T) {
	db := openTestDB(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	series := model.Series{Name: "latency"}
	when := time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)

	if _, err := db.SeriesID(ctx, series); !errors.Is(err, context.Canceled) {
		t.Fatalf("SeriesID: %v", err)
	}
	if _, err := db.ListSeries(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("ListSeries: %v", err)
	}
	if err := db.AppendSamples(ctx, []model.Sample{{Series: series, Time: when, Value: 1}}); !errors.Is(err, context.Canceled) {
		t.Fatalf("AppendSamples: %v", err)
	}
	if _, err := db.QuerySamples(ctx, series, time.Time{}, time.Time{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("QuerySamples: %v", err)
	}
	if _, _, err := db.LatestSample(ctx, series, time.Time{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("LatestSample: %v", err)
	}
	if _, _, err := db.EarliestSample(ctx, series); !errors.Is(err, context.Canceled) {
		t.Fatalf("EarliestSample: %v", err)
	}
	if _, err := db.QueryRollup(ctx, series, time.Time{}, time.Time{}, storage.Rollup5m); !errors.Is(err, context.Canceled) {
		t.Fatalf("QueryRollup: %v", err)
	}
	if err := db.DeleteRange(ctx, when); !errors.Is(err, context.Canceled) {
		t.Fatalf("DeleteRange: %v", err)
	}
	if err := db.Retain(ctx, when, when); !errors.Is(err, context.Canceled) {
		t.Fatalf("Retain: %v", err)
	}
	if err := db.AppendLogs(ctx, []model.LogEvent{{Time: when, Host: "pi", Message: "x"}}); !errors.Is(err, context.Canceled) {
		t.Fatalf("AppendLogs: %v", err)
	}
	if _, err := db.QueryLogs(ctx, "pi", 3, time.Time{}, time.Time{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("QueryLogs: %v", err)
	}
	if _, err := db.ListLogs(ctx, time.Time{}, time.Time{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("ListLogs: %v", err)
	}
	if _, err := db.ListLogsTail(ctx, time.Time{}, time.Time{}, 1); !errors.Is(err, context.Canceled) {
		t.Fatalf("ListLogsTail: %v", err)
	}
	if err := db.ScanLogs(ctx, time.Time{}, time.Time{}, func(model.LogEvent) error { return nil }); !errors.Is(err, context.Canceled) {
		t.Fatalf("ScanLogs: %v", err)
	}
	if err := db.PutOutage(ctx, model.Outage{Target: "pi", Start: when}); !errors.Is(err, context.Canceled) {
		t.Fatalf("PutOutage: %v", err)
	}
	if _, err := db.ListOutages(ctx, "pi"); !errors.Is(err, context.Canceled) {
		t.Fatalf("ListOutages: %v", err)
	}
	if err := db.AppendAlerts(ctx, []model.Alert{{Time: when, Target: "pi", Name: "latency"}}); !errors.Is(err, context.Canceled) {
		t.Fatalf("AppendAlerts: %v", err)
	}
	if _, err := db.QueryAlerts(ctx, time.Time{}, time.Time{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("QueryAlerts: %v", err)
	}
	if err := db.ScanAlerts(ctx, time.Time{}, time.Time{}, func(model.Alert) error { return nil }); !errors.Is(err, context.Canceled) {
		t.Fatalf("ScanAlerts: %v", err)
	}
	if err := db.AppendTraps(ctx, []model.TrapEvent{{Time: when, Source: "192.0.2.1", OID: "1.3.6"}}); !errors.Is(err, context.Canceled) {
		t.Fatalf("AppendTraps: %v", err)
	}
	if _, err := db.QueryTraps(ctx, time.Time{}, time.Time{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("QueryTraps: %v", err)
	}
	if _, err := db.QueryTrapsBySource(ctx, "192.0.2.1", time.Time{}, time.Time{}, 0); !errors.Is(err, context.Canceled) {
		t.Fatalf("QueryTrapsBySource: %v", err)
	}
	if err := db.ScanTraps(ctx, time.Time{}, time.Time{}, func(model.TrapEvent) error { return nil }); !errors.Is(err, context.Canceled) {
		t.Fatalf("ScanTraps: %v", err)
	}
	if err := db.PutBlob(ctx, model.Blob{Target: "dish", Kind: model.BlobStarlinkMap, Time: when, Data: []byte("x")}); !errors.Is(err, context.Canceled) {
		t.Fatalf("PutBlob: %v", err)
	}
	if _, _, err := db.LatestBlob(ctx, "dish", model.BlobStarlinkMap); !errors.Is(err, context.Canceled) {
		t.Fatalf("LatestBlob: %v", err)
	}
	if _, err := db.SchemaVersion(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("SchemaVersion: %v", err)
	}
	if err := db.PutTargetMeta(ctx, model.TargetMeta{IP: "192.0.2.1", Name: "gw"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("PutTargetMeta: %v", err)
	}
	if _, _, err := db.GetTargetMeta(ctx, "192.0.2.1"); !errors.Is(err, context.Canceled) {
		t.Fatalf("GetTargetMeta: %v", err)
	}
}

func TestClosedStoreRejectsEveryMethod(t *testing.T) {
	db, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	series := model.Series{Name: "latency"}
	when := time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)

	checkClosed := func(op string, err error) {
		t.Helper()
		if !errors.Is(err, errClosed) {
			t.Fatalf("%s: %v", op, err)
		}
	}
	_, err = db.SeriesID(ctx, series)
	checkClosed("SeriesID", err)
	_, err = db.ListSeries(ctx)
	checkClosed("ListSeries", err)
	checkClosed("AppendSamples", db.AppendSamples(ctx, []model.Sample{{Series: series, Time: when, Value: 1}}))
	_, err = db.QuerySamples(ctx, series, time.Time{}, time.Time{})
	checkClosed("QuerySamples", err)
	_, _, err = db.LatestSample(ctx, series, time.Time{})
	checkClosed("LatestSample", err)
	_, _, err = db.EarliestSample(ctx, series)
	checkClosed("EarliestSample", err)
	_, err = db.QueryRollup(ctx, series, time.Time{}, time.Time{}, storage.Rollup5m)
	checkClosed("QueryRollup", err)
	checkClosed("Retain", db.Retain(ctx, when, when))
	checkClosed("AppendLogs", db.AppendLogs(ctx, []model.LogEvent{{Time: when, Host: "pi"}}))
	_, err = db.QueryLogs(ctx, "pi", 3, time.Time{}, time.Time{})
	checkClosed("QueryLogs", err)
	_, err = db.ListLogsTail(ctx, time.Time{}, time.Time{}, 1)
	checkClosed("ListLogsTail", err)
	checkClosed("ScanLogs", db.ScanLogs(ctx, time.Time{}, time.Time{}, func(model.LogEvent) error { return nil }))
	checkClosed("PutOutage", db.PutOutage(ctx, model.Outage{Target: "pi", Start: when}))
	_, err = db.ListOutages(ctx, "pi")
	checkClosed("ListOutages", err)
	checkClosed("AppendAlerts", db.AppendAlerts(ctx, []model.Alert{{Time: when, Target: "pi"}}))
	checkClosed("ScanAlerts", db.ScanAlerts(ctx, time.Time{}, time.Time{}, func(model.Alert) error { return nil }))
	checkClosed("AppendTraps", db.AppendTraps(ctx, []model.TrapEvent{{Time: when, Source: "192.0.2.1"}}))
	checkClosed("ScanTraps", db.ScanTraps(ctx, time.Time{}, time.Time{}, func(model.TrapEvent) error { return nil }))
	_, err = db.QueryTrapsBySource(ctx, "192.0.2.1", time.Time{}, time.Time{}, 0)
	checkClosed("QueryTrapsBySource", err)
	checkClosed("PutBlob", db.PutBlob(ctx, model.Blob{Target: "dish", Kind: "map", Time: when}))
	_, _, err = db.LatestBlob(ctx, "dish", "map")
	checkClosed("LatestBlob", err)
	_, err = db.SchemaVersion(ctx)
	checkClosed("SchemaVersion", err)
	checkClosed("PutTargetMeta", db.PutTargetMeta(ctx, model.TargetMeta{IP: "192.0.2.1"}))
	_, _, err = db.GetTargetMeta(ctx, "192.0.2.1")
	checkClosed("GetTargetMeta", err)
}

func TestEmptyAndInvalidWrites(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	when := time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)
	series := model.Series{Name: "latency", Labels: []model.Label{{Name: "host", Value: "pi"}}}

	if err := db.AppendLogs(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if err := db.AppendAlerts(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if err := db.AppendTraps(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if err := db.AppendSamples(ctx, []model.Sample{
		{Series: series, Time: when, Value: math.NaN()},
		{Series: series, Time: when.Add(time.Second), Value: math.NaN()},
	}); err != nil {
		t.Fatal(err)
	}
	got, err := db.QuerySamples(ctx, series, time.Time{}, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || !math.IsNaN(got[0].Value) || !math.IsNaN(got[1].Value) {
		t.Fatalf("NaN samples = %+v", got)
	}
	rolls, err := db.QueryRollup(ctx, series, time.Time{}, time.Time{}, storage.Rollup5m)
	if err != nil {
		t.Fatal(err)
	}
	if len(rolls) != 0 {
		t.Fatalf("NaN-only rollup = %+v", rolls)
	}

	tooLong := strings.Repeat("n", maxString+1)
	if err := db.AppendSamples(ctx, []model.Sample{{
		Series: model.Series{Name: tooLong}, Time: when, Value: 1,
	}}); err == nil {
		t.Fatal("oversized series name was stored")
	}
	if _, err := db.SeriesID(ctx, model.Series{Name: tooLong}); err == nil {
		t.Fatal("oversized series name got an id")
	}
	labels := make([]model.Label, maxLabels+1)
	for i := range labels {
		labels[i] = model.Label{Name: "l" + strings.Repeat("x", 0), Value: "v"}
		labels[i].Name = "l" + itoa(i)
	}
	if err := db.AppendSamples(ctx, []model.Sample{{
		Series: model.Series{Name: "many", Labels: labels}, Time: when, Value: 1,
	}}); err == nil {
		t.Fatal("too many labels were stored")
	}

	if err := db.AppendLogs(ctx, []model.LogEvent{{
		Time: when, Host: "pi", Facility: math.MaxInt32 + 1, Severity: 3, Message: "x",
	}}); err == nil {
		t.Fatal("out-of-range facility was stored")
	}
	if err := db.AppendLogs(ctx, []model.LogEvent{{
		Time: when, Host: "pi", Facility: 1, Severity: math.MaxInt32 + 1, Message: "x",
	}}); err == nil {
		t.Fatal("out-of-range severity was stored")
	}
	if err := db.AppendLogs(ctx, []model.LogEvent{{
		Time: when, Host: tooLong, Severity: 3, Message: "x",
	}}); err == nil {
		t.Fatal("oversized host was stored")
	}
	if _, err := db.QueryLogs(ctx, "pi", math.MaxInt32+1, time.Time{}, time.Time{}); err == nil {
		t.Fatal("out-of-range query severity succeeded")
	}
	if _, err := db.QueryLogs(ctx, tooLong, 3, time.Time{}, time.Time{}); err == nil {
		t.Fatal("oversized query host succeeded")
	}

	if err := db.AppendAlerts(ctx, []model.Alert{{
		Time: when, Target: tooLong, Name: "latency", Message: "x",
	}}); err == nil {
		t.Fatal("oversized alert target was stored")
	}
	if err := db.AppendTraps(ctx, []model.TrapEvent{{
		Time: when, Source: tooLong, OID: "1.3.6",
	}}); err == nil {
		t.Fatal("oversized trap source was stored")
	}
	binds := make([]model.VarBind, maxLabels+1)
	if err := db.AppendTraps(ctx, []model.TrapEvent{{
		Time: when, Source: "192.0.2.1", OID: "1.3.6", VarBinds: binds,
	}}); err == nil {
		t.Fatal("too many trap varbinds were stored")
	}

	if err := db.PutBlob(ctx, model.Blob{Kind: "map", Time: when}); err == nil {
		t.Fatal("blob without a target was stored")
	}
	if err := db.PutBlob(ctx, model.Blob{Target: "dish", Time: when}); err == nil {
		t.Fatal("blob without a kind was stored")
	}
	if err := db.PutBlob(ctx, model.Blob{Target: "dish", Kind: "map"}); err == nil {
		t.Fatal("blob without a time was stored")
	}
	if err := db.PutBlob(ctx, model.Blob{
		Target: "dish", Kind: "map", Time: when, Data: make([]byte, maxBlob+1),
	}); err == nil {
		t.Fatal("oversized blob was stored")
	}
	if err := db.PutBlob(ctx, model.Blob{
		Target: tooLong, Kind: "map", Time: when, Data: []byte("x"),
	}); err == nil {
		t.Fatal("oversized blob target was stored")
	}
	if _, _, err := db.LatestBlob(ctx, "", "map"); err == nil {
		t.Fatal("LatestBlob without a target succeeded")
	}
	if _, _, err := db.LatestBlob(ctx, "dish", ""); err == nil {
		t.Fatal("LatestBlob without a kind succeeded")
	}
	if _, _, err := db.LatestBlob(ctx, tooLong, "map"); err == nil {
		t.Fatal("LatestBlob with an oversized target succeeded")
	}
	_, ok, err := db.LatestBlob(ctx, "dish", "missing")
	if err != nil || ok {
		t.Fatalf("missing blob ok=%v err=%v", ok, err)
	}

	if err := db.PutTargetMeta(ctx, model.TargetMeta{IP: "not-an-ip", Name: "x"}); err == nil {
		t.Fatal("hostname metadata was stored")
	}
	if err := db.PutTargetMeta(ctx, model.TargetMeta{IP: "192.0.2.1", Name: tooLong}); err == nil {
		t.Fatal("oversized metadata name was stored")
	}
	if _, _, err := db.GetTargetMeta(ctx, "not-an-ip"); err == nil {
		t.Fatal("hostname metadata lookup succeeded")
	}
	_, ok, err = db.GetTargetMeta(ctx, "192.0.2.9")
	if err != nil || ok {
		t.Fatalf("missing metadata ok=%v err=%v", ok, err)
	}

	if err := db.PutOutage(ctx, model.Outage{Target: tooLong, Start: when}); err == nil {
		t.Fatal("oversized outage target was stored")
	}
	if _, err := db.ListOutages(ctx, tooLong); err == nil {
		t.Fatal("oversized outage list succeeded")
	}
	if _, err := db.QueryTrapsBySource(ctx, tooLong, time.Time{}, time.Time{}, 0); err == nil {
		t.Fatal("oversized trap source query succeeded")
	}
}

func TestInvertedAndMissingQueries(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	series := model.Series{Name: "latency", Labels: []model.Label{{Name: "host", Value: "pi"}}}
	start := time.Date(2026, 12, 10, 18, 0, 0, 0, time.UTC)
	end := start.Add(-time.Hour)

	got, err := db.QuerySamples(ctx, series, start, end)
	if err != nil || got != nil {
		t.Fatalf("inverted samples = %+v err=%v", got, err)
	}
	missing, err := db.QuerySamples(ctx, series, time.Time{}, time.Time{})
	if err != nil || missing != nil {
		t.Fatalf("missing series samples = %+v err=%v", missing, err)
	}
	rolls, err := db.QueryRollup(ctx, series, start, end, storage.Rollup5m)
	if err != nil || rolls != nil {
		t.Fatalf("inverted rollup = %+v err=%v", rolls, err)
	}
	missingRolls, err := db.QueryRollup(ctx, series, time.Time{}, time.Time{}, storage.Rollup1h)
	if err != nil || missingRolls != nil {
		t.Fatalf("missing series rollup = %+v err=%v", missingRolls, err)
	}
	logs, err := db.ListLogsTail(ctx, start, end, 3)
	if err != nil || logs != nil {
		t.Fatalf("inverted logs = %+v err=%v", logs, err)
	}
	qlogs, err := db.QueryLogs(ctx, "pi", 3, start, end)
	if err != nil || qlogs != nil {
		t.Fatalf("inverted query logs = %+v err=%v", qlogs, err)
	}
	if err := db.ScanLogs(ctx, start, end, func(model.LogEvent) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if err := db.ScanAlerts(ctx, start, end, func(model.Alert) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if err := db.ScanTraps(ctx, start, end, func(model.TrapEvent) error { return nil }); err != nil {
		t.Fatal(err)
	}
	traps, err := db.QueryTrapsBySource(ctx, "192.0.2.1", start, end, 0)
	if err != nil || traps != nil {
		t.Fatalf("inverted source traps = %+v err=%v", traps, err)
	}

	if err := db.AppendSamples(ctx, []model.Sample{
		{Series: series, Time: start, Value: 1},
	}); err != nil {
		t.Fatal(err)
	}
	hour, err := db.QueryRollup(ctx, series, time.Time{}, time.Time{}, storage.Rollup1h)
	if err != nil || len(hour) != 1 {
		t.Fatalf("hour rollup = %+v err=%v", hour, err)
	}
	_, ok, err := db.LatestSample(ctx, model.Series{Name: "absent"}, time.Time{})
	if err != nil || ok {
		t.Fatalf("missing latest ok=%v err=%v", ok, err)
	}
	_, ok, err = db.EarliestSample(ctx, model.Series{Name: "absent"})
	if err != nil || ok {
		t.Fatalf("missing earliest ok=%v err=%v", ok, err)
	}

	if err := db.AppendTraps(ctx, []model.TrapEvent{
		{Time: start.Add(-2 * time.Hour), Source: "192.0.2.1", OID: "1.3.6", Name: "old"},
		{Time: start, Source: "192.0.2.1", OID: "1.3.6", Name: "mid"},
		{Time: start.Add(time.Hour), Source: "192.0.2.1", OID: "1.3.6", Name: "new"},
		{Time: start, Source: "switch.local", OID: "1.3.6", Name: "named"},
	}); err != nil {
		t.Fatal(err)
	}
	bounded, err := db.QueryTrapsBySource(ctx, "192.0.2.1", start, start.Add(time.Hour), 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(bounded) != 1 || bounded[0].Name != "mid" {
		t.Fatalf("bounded source traps = %+v", bounded)
	}
	named, err := db.QueryTrapsBySource(ctx, "switch.local", time.Time{}, time.Time{}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(named) != 1 || named[0].Name != "named" {
		t.Fatalf("named source traps = %+v", named)
	}
	fromStart, err := db.QueryTrapsBySource(ctx, "192.0.2.1", start, time.Time{}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(fromStart) != 2 || fromStart[0].Name != "new" || fromStart[1].Name != "mid" {
		t.Fatalf("start-bounded source traps = %+v", fromStart)
	}

	if err := db.AppendLogs(ctx, []model.LogEvent{
		{Time: start, Host: "pi", Severity: 3, Message: "a"},
		{Time: start.Add(time.Second), Host: "pi", Severity: 3, Message: "b"},
	}); err != nil {
		t.Fatal(err)
	}
	tail, err := db.ListLogsTail(ctx, time.Time{}, time.Time{}, 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(tail) != 1 || tail[0].Message != "b" {
		t.Fatalf("unbounded tail = %+v", tail)
	}
	from, err := db.ListLogsTail(ctx, start.Add(time.Second), time.Time{}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(from) != 1 || from[0].Message != "b" {
		t.Fatalf("start-only tail = %+v", from)
	}
	until, err := db.QueryLogs(ctx, "pi", 3, time.Time{}, start.Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if len(until) != 1 || until[0].Message != "a" {
		t.Fatalf("end-only query logs = %+v", until)
	}
}

func TestListSeriesOrdersByNameAndLabels(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	series := []model.Series{
		{Name: "loss", Labels: []model.Label{{Name: "host", Value: "pi"}}},
		{Name: "latency", Labels: []model.Label{{Name: "host", Value: "pi"}, {Name: "zone", Value: "a"}}},
		{Name: "latency", Labels: []model.Label{{Name: "host", Value: "nas"}}},
		{Name: "latency", Labels: []model.Label{{Name: "host", Value: "pi"}}},
		{Name: "latency", Labels: []model.Label{{Name: "if", Value: "eth0"}}},
	}
	for _, item := range series {
		if _, err := db.SeriesID(ctx, item); err != nil {
			t.Fatal(err)
		}
	}
	got, err := db.ListSeries(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 5 {
		t.Fatalf("listed %d series", len(got))
	}
	want := []model.Series{
		{Name: "latency", Labels: []model.Label{{Name: "host", Value: "nas"}}},
		{Name: "latency", Labels: []model.Label{{Name: "host", Value: "pi"}}},
		{Name: "latency", Labels: []model.Label{{Name: "host", Value: "pi"}, {Name: "zone", Value: "a"}}},
		{Name: "latency", Labels: []model.Label{{Name: "if", Value: "eth0"}}},
		{Name: "loss", Labels: []model.Label{{Name: "host", Value: "pi"}}},
	}
	for i := range want {
		if !model.SameSeries(got[i], want[i]) {
			t.Fatalf("series %d = %+v, want %+v", i, got[i], want[i])
		}
	}
}

func TestOpenPathErrors(t *testing.T) {
	if _, err := OpenReadOnly(""); err == nil {
		t.Fatal("empty read-only path opened")
	}
	if _, err := OpenFS(vfs.NewMem(), ""); err == nil {
		t.Fatal("empty OpenFS path opened")
	}
	file := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(filepath.Join(file, "db")); err == nil {
		t.Fatal("Open through a file succeeded")
	}
	if _, err := OpenFS(vfs.Default, file); err == nil {
		t.Fatal("OpenFS of a file succeeded")
	}

	dir := t.TempDir()
	db, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	raw, err := pebble.Open(dir, options(vfs.Default))
	if err != nil {
		t.Fatal(err)
	}
	if err := raw.Delete(metaKey(metaSchema), pebble.Sync); err != nil {
		t.Fatal(err)
	}
	if err := raw.Set(metaKey(metaSeries), encodeU64(1), pebble.Sync); err != nil {
		t.Fatal(err)
	}
	if err := raw.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir); err == nil {
		t.Fatal("store with keys and no schema marker opened")
	}
}

func TestRetainEdgeCases(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	if err := db.Retain(ctx, time.Time{}, time.Time{}); err != nil {
		t.Fatal(err)
	}

	series := model.Series{Name: "latency"}
	chunk := time.Date(2026, 12, 10, 16, 0, 0, 0, time.UTC)
	if err := db.AppendSamples(ctx, []model.Sample{
		{Series: series, Time: chunk.Add(10 * time.Minute), Value: 1},
		{Series: series, Time: chunk.Add(20 * time.Minute), Value: 2},
		{Series: series, Time: chunk.Add(2 * time.Hour), Value: 3},
	}); err != nil {
		t.Fatal(err)
	}
	// Horizon on the next chunk start deletes the whole first window and
	// leaves the later sample. rebuildBoundary sees h <= bucket.
	if err := db.Retain(ctx, chunk.Add(2*time.Hour), chunk.Add(2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	got, err := db.QuerySamples(ctx, series, time.Time{}, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Value != 3 {
		t.Fatalf("chunk-boundary retain = %+v", got)
	}

	if err := db.AppendSamples(ctx, []model.Sample{
		{Series: series, Time: chunk.Add(3 * time.Hour), Value: 4},
		{Series: series, Time: chunk.Add(3*time.Hour + time.Minute), Value: math.NaN()},
	}); err != nil {
		t.Fatal(err)
	}
	// Keep only the NaN so the straddling 5-minute rollup is deleted.
	if err := db.Retain(ctx, chunk.Add(3*time.Hour+time.Minute), chunk.Add(3*time.Hour+time.Minute)); err != nil {
		t.Fatal(err)
	}
	kept, err := db.QuerySamples(ctx, series, time.Time{}, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if len(kept) != 1 || !math.IsNaN(kept[0].Value) {
		t.Fatalf("NaN retain = %+v", kept)
	}
	rolls, err := db.QueryRollup(ctx, series, chunk.Add(3*time.Hour), chunk.Add(4*time.Hour), storage.Rollup5m)
	if err != nil {
		t.Fatal(err)
	}
	if len(rolls) != 0 {
		t.Fatalf("NaN boundary rollup remained: %+v", rolls)
	}

	if err := db.AppendSamples(ctx, []model.Sample{
		{Series: series, Time: chunk.Add(30 * time.Minute), Value: 9},
	}); err != nil {
		t.Fatal(err)
	}
	replaced := []model.Sample{{Series: series, Time: chunk.Add(30 * time.Minute), Value: math.NaN()}}
	if err := db.AppendSamples(ctx, replaced); err != nil {
		t.Fatal(err)
	}
	after, err := db.QueryRollup(ctx, series, chunk, chunk.Add(time.Hour), storage.Rollup5m)
	if err != nil {
		t.Fatal(err)
	}
	if len(after) != 0 {
		t.Fatalf("rollup survived a NaN replacement: %+v", after)
	}

	if err := db.PutOutage(ctx, model.Outage{
		Target: "pi",
		Start:  chunk,
		End:    chunk.Add(time.Minute),
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.PutBlob(ctx, model.Blob{
		Target: "dish", Kind: model.BlobStarlinkInfo, Time: chunk, Data: []byte("info"),
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.Retain(ctx, chunk.Add(time.Hour), chunk.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	outages, err := db.ListOutages(ctx, "pi")
	if err != nil {
		t.Fatal(err)
	}
	if len(outages) != 0 {
		t.Fatalf("closed outage remained: %+v", outages)
	}
	_, ok, err := db.LatestBlob(ctx, "dish", model.BlobStarlinkInfo)
	if err != nil || ok {
		t.Fatalf("expired blob ok=%v err=%v", ok, err)
	}
}

func TestScanCallbackErrors(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	when := time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)
	if err := db.AppendLogs(ctx, []model.LogEvent{{Time: when, Host: "pi", Message: "x"}}); err != nil {
		t.Fatal(err)
	}
	if err := db.AppendAlerts(ctx, []model.Alert{{Time: when, Target: "pi", Name: "n"}}); err != nil {
		t.Fatal(err)
	}
	if err := db.AppendTraps(ctx, []model.TrapEvent{{Time: when, Source: "192.0.2.1", OID: "1"}}); err != nil {
		t.Fatal(err)
	}
	stop := errors.New("stop")
	if err := db.ScanLogs(ctx, time.Time{}, time.Time{}, func(model.LogEvent) error { return stop }); !errors.Is(err, stop) {
		t.Fatalf("ScanLogs: %v", err)
	}
	if err := db.ScanAlerts(ctx, time.Time{}, time.Time{}, func(model.Alert) error { return stop }); !errors.Is(err, stop) {
		t.Fatalf("ScanAlerts: %v", err)
	}
	if err := db.ScanTraps(ctx, time.Time{}, time.Time{}, func(model.TrapEvent) error { return stop }); !errors.Is(err, stop) {
		t.Fatalf("ScanTraps: %v", err)
	}
}

func TestReadOnlySchemaAndTrapIndex(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	db, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	when := time.Date(2026, 12, 10, 18, 0, 0, 0, time.UTC)
	if err := db.AppendTraps(ctx, []model.TrapEvent{
		{Time: when, Source: "192.0.2.1", OID: "1.3.6", Name: "linkDown"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	raw, err := pebble.Open(dir, options(vfs.Default))
	if err != nil {
		t.Fatal(err)
	}
	if err := raw.Delete(metaKey(metaTrapIndex), pebble.Sync); err != nil {
		t.Fatal(err)
	}
	if err := raw.Close(); err != nil {
		t.Fatal(err)
	}
	ro, err := OpenReadOnly(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := ro.Close(); err != nil {
			t.Error(err)
		}
	}()
	got, err := ro.QueryTraps(ctx, time.Time{}, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Name != "linkDown" {
		t.Fatalf("read-only traps = %+v", got)
	}
}

func TestQuietLogger(t *testing.T) {
	quietLogger{}.Infof("ignored %s", "info")
	quietLogger{}.Errorf("logger check")
}

func TestCanonicalStoreTargetFallbacks(t *testing.T) {
	if got := canonicalStoreTarget("pi"); got != "pi" {
		t.Fatalf("name = %q", got)
	}
	if got := canonicalStoreTarget(model.CheckTarget("pi", "docs")); got != model.CheckTarget("pi", "docs") {
		t.Fatalf("named check = %q", got)
	}
	if got := canonicalStoreTarget(model.LinkTarget("pi", "eth0")); got != model.LinkTarget("pi", "eth0") {
		t.Fatalf("named link = %q", got)
	}
	if got := canonicalStoreTarget(model.CheckTarget("192.0.2.1", "docs")); got != model.CheckTarget("192.0.2.1", "docs") {
		t.Fatalf("ip check = %q", got)
	}
}

func openTestDB(t *testing.T) *DB {
	t.Helper()
	db, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Error(err)
		}
	})
	return db
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [12]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}
