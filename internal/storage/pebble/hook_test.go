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
	"testing"
	"time"

	"github.com/seanmcadam/barnacle/internal/model"
	"github.com/seanmcadam/barnacle/internal/storage"
)

func TestInjectedReadIterAndCommitErrors(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	series := model.Series{Name: "latency"}
	when := time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)
	if err := db.AppendSamples(ctx, []model.Sample{{Series: series, Time: when, Value: 1}}); err != nil {
		t.Fatal(err)
	}
	if err := db.AppendLogs(ctx, []model.LogEvent{{Time: when, Host: "pi", Severity: 3, Message: "x"}}); err != nil {
		t.Fatal(err)
	}
	if err := db.AppendAlerts(ctx, []model.Alert{{Time: when, Target: "pi", Name: "n"}}); err != nil {
		t.Fatal(err)
	}
	if err := db.AppendTraps(ctx, []model.TrapEvent{{Time: when, Source: "192.0.2.1", OID: "1"}}); err != nil {
		t.Fatal(err)
	}
	if err := db.PutBlob(ctx, model.Blob{Target: "dish", Kind: "map", Time: when, Data: []byte("x")}); err != nil {
		t.Fatal(err)
	}
	if err := db.PutOutage(ctx, model.Outage{Target: "pi", Start: when, End: when.Add(time.Minute)}); err != nil {
		t.Fatal(err)
	}
	if err := db.PutTargetMeta(ctx, model.TargetMeta{IP: "192.0.2.1", Name: "gw"}); err != nil {
		t.Fatal(err)
	}

	readErr := errors.New("read failed")
	db.getErr = readErr
	if _, err := db.SchemaVersion(ctx); !errors.Is(err, readErr) {
		t.Fatalf("SchemaVersion read: %v", err)
	}
	if _, err := db.SeriesID(ctx, series); !errors.Is(err, readErr) {
		t.Fatalf("SeriesID read: %v", err)
	}
	if err := db.AppendSamples(ctx, []model.Sample{{Series: series, Time: when.Add(time.Second), Value: 2}}); !errors.Is(err, readErr) {
		t.Fatalf("AppendSamples read: %v", err)
	}
	if err := db.AppendLogs(ctx, []model.LogEvent{{Time: when, Host: "pi"}}); !errors.Is(err, readErr) {
		t.Fatalf("AppendLogs read: %v", err)
	}
	if _, _, err := db.GetTargetMeta(ctx, "192.0.2.1"); !errors.Is(err, readErr) {
		t.Fatalf("GetTargetMeta read: %v", err)
	}
	if err := db.ensureSchema("barnacle", true); !errors.Is(err, readErr) {
		t.Fatalf("ensureSchema read: %v", err)
	}
	if err := db.ensureTrapIndex(); !errors.Is(err, readErr) {
		t.Fatalf("ensureTrapIndex read: %v", err)
	}
	db.getErr = nil

	iterErr := errors.New("iter failed")
	db.iterErr = iterErr
	if _, err := db.ListSeries(ctx); !errors.Is(err, iterErr) {
		t.Fatalf("ListSeries iter: %v", err)
	}
	if _, err := db.QuerySamples(ctx, series, time.Time{}, time.Time{}); !errors.Is(err, iterErr) {
		t.Fatalf("QuerySamples iter: %v", err)
	}
	if _, _, err := db.LatestSample(ctx, series, time.Time{}); !errors.Is(err, iterErr) {
		t.Fatalf("LatestSample iter: %v", err)
	}
	if _, _, err := db.EarliestSample(ctx, series); !errors.Is(err, iterErr) {
		t.Fatalf("EarliestSample iter: %v", err)
	}
	if _, err := db.QueryRollup(ctx, series, time.Time{}, time.Time{}, storage.Rollup5m); !errors.Is(err, iterErr) {
		t.Fatalf("QueryRollup iter: %v", err)
	}
	if _, err := db.ListLogsTail(ctx, time.Time{}, time.Time{}, 1); !errors.Is(err, iterErr) {
		t.Fatalf("ListLogsTail iter: %v", err)
	}
	if err := db.ScanLogs(ctx, time.Time{}, time.Time{}, func(model.LogEvent) error { return nil }); !errors.Is(err, iterErr) {
		t.Fatalf("ScanLogs iter: %v", err)
	}
	if _, err := db.QueryLogs(ctx, "pi", 3, time.Time{}, time.Time{}); !errors.Is(err, iterErr) {
		t.Fatalf("QueryLogs iter: %v", err)
	}
	if _, err := db.ListOutages(ctx, "pi"); !errors.Is(err, iterErr) {
		t.Fatalf("ListOutages iter: %v", err)
	}
	if err := db.ScanAlerts(ctx, time.Time{}, time.Time{}, func(model.Alert) error { return nil }); !errors.Is(err, iterErr) {
		t.Fatalf("ScanAlerts iter: %v", err)
	}
	if err := db.ScanTraps(ctx, time.Time{}, time.Time{}, func(model.TrapEvent) error { return nil }); !errors.Is(err, iterErr) {
		t.Fatalf("ScanTraps iter: %v", err)
	}
	if _, err := db.QueryTrapsBySource(ctx, "192.0.2.1", time.Time{}, time.Time{}, 0); !errors.Is(err, iterErr) {
		t.Fatalf("QueryTrapsBySource iter: %v", err)
	}
	if _, _, err := db.LatestBlob(ctx, "dish", "map"); !errors.Is(err, iterErr) {
		t.Fatalf("LatestBlob iter: %v", err)
	}
	if err := db.Retain(ctx, when.Add(time.Hour), when.Add(time.Hour)); !errors.Is(err, iterErr) {
		t.Fatalf("Retain iter: %v", err)
	}
	if _, err := db.empty(); !errors.Is(err, iterErr) {
		t.Fatalf("empty iter: %v", err)
	}
	if err := db.ensureTrapIndex(); err == nil {
		// trap index marker is present, so ensureTrapIndex returns before iterating.
	} else if !errors.Is(err, iterErr) && !errors.Is(err, readErr) {
		t.Fatalf("ensureTrapIndex iter: %v", err)
	}
	db.iterErr = nil

	commitErr := errors.New("commit failed")
	db.commitErr = commitErr
	if _, err := db.SeriesID(ctx, model.Series{Name: "fresh"}); !errors.Is(err, commitErr) {
		t.Fatalf("SeriesID commit: %v", err)
	}
	if err := db.AppendSamples(ctx, []model.Sample{{Series: model.Series{Name: "other"}, Time: when, Value: 1}}); !errors.Is(err, commitErr) {
		t.Fatalf("AppendSamples commit: %v", err)
	}
	if err := db.AppendLogs(ctx, []model.LogEvent{{Time: when.Add(time.Second), Host: "pi"}}); !errors.Is(err, commitErr) {
		t.Fatalf("AppendLogs commit: %v", err)
	}
	if err := db.AppendAlerts(ctx, []model.Alert{{Time: when.Add(time.Second), Target: "pi"}}); !errors.Is(err, commitErr) {
		t.Fatalf("AppendAlerts commit: %v", err)
	}
	if err := db.AppendTraps(ctx, []model.TrapEvent{{Time: when.Add(time.Second), Source: "192.0.2.1", OID: "1"}}); !errors.Is(err, commitErr) {
		t.Fatalf("AppendTraps commit: %v", err)
	}
	if err := db.PutOutage(ctx, model.Outage{Target: "nas", Start: when}); !errors.Is(err, commitErr) {
		t.Fatalf("PutOutage commit: %v", err)
	}
	if err := db.PutBlob(ctx, model.Blob{Target: "dish", Kind: "info", Time: when, Data: []byte("y")}); !errors.Is(err, commitErr) {
		t.Fatalf("PutBlob commit: %v", err)
	}
	if err := db.PutTargetMeta(ctx, model.TargetMeta{IP: "192.0.2.2", Name: "edge"}); !errors.Is(err, commitErr) {
		t.Fatalf("PutTargetMeta commit: %v", err)
	}
	if err := db.Retain(ctx, when.Add(-time.Hour), when.Add(-time.Hour)); !errors.Is(err, commitErr) {
		t.Fatalf("Retain commit: %v", err)
	}
	if err := db.writeSchema(); !errors.Is(err, commitErr) {
		t.Fatalf("writeSchema commit: %v", err)
	}
	db.commitErr = nil
}

func TestEnsureTrapIndexIterError(t *testing.T) {
	db := openTestDB(t)
	db.mu.Lock()
	err := db.pdb.Delete(metaKey(metaTrapIndex), nil)
	db.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	iterErr := errors.New("iter failed")
	db.iterErr = iterErr
	if err := db.ensureTrapIndex(); !errors.Is(err, iterErr) {
		t.Fatalf("ensureTrapIndex: %v", err)
	}
}
