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
	"fmt"
	"testing"
	"time"

	"github.com/cockroachdb/pebble/v2/vfs"
	"github.com/seanmcadam/barnacle/internal/model"
)

func TestDeleteLogIndexBatches(t *testing.T) {
	ctx := context.Background()
	db, err := OpenFS(vfs.NewMem(), "barnacle")
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := db.Close(); err != nil {
			t.Error(err)
		}
	}()
	base := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	n := logIndexDeleteBatch*2 + 10
	events := make([]model.LogEvent, 0, n+2)
	for i := 0; i < n; i++ {
		events = append(events, model.LogEvent{
			Time:     base.Add(time.Duration(i) * time.Second),
			Host:     fmt.Sprintf("host-%d", i%3),
			Severity: i % 4,
			Message:  fmt.Sprintf("old-%d", i),
		})
	}
	keepAt := base.Add(time.Duration(n+5) * time.Second)
	events = append(events,
		model.LogEvent{Time: keepAt, Host: "host-0", Severity: 0, Message: "keep-a"},
		model.LogEvent{Time: keepAt.Add(time.Second), Host: "host-1", Severity: 1, Message: "keep-b"},
	)
	if err := db.AppendLogs(ctx, events); err != nil {
		t.Fatal(err)
	}
	if err := db.DeleteRange(ctx, keepAt); err != nil {
		t.Fatal(err)
	}
	listed, err := db.ListLogs(ctx, time.Time{}, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if len(listed) != 2 || listed[0].Message != "keep-a" || listed[1].Message != "keep-b" {
		t.Fatalf("listed = %+v", listed)
	}
	for _, host := range []string{"host-0", "host-1", "host-2"} {
		for sev := 0; sev < 4; sev++ {
			got, err := db.QueryLogs(ctx, host, sev, time.Time{}, time.Time{})
			if err != nil {
				t.Fatal(err)
			}
			for _, event := range got {
				if event.Time.Before(keepAt) {
					t.Fatalf("expired index entry remained: %+v", event)
				}
			}
		}
	}
	kept, err := db.QueryLogs(ctx, "host-0", 0, time.Time{}, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if len(kept) != 1 || kept[0].Message != "keep-a" {
		t.Fatalf("kept index = %+v", kept)
	}
}

func TestChunkSplitPastMaxPoints(t *testing.T) {
	ctx := context.Background()
	db, err := OpenFS(vfs.NewMem(), "barnacle")
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := db.Close(); err != nil {
			t.Error(err)
		}
	}()
	series := model.Series{Name: "latency", Labels: []model.Label{{Name: "host", Value: "pi"}}}
	t0 := time.Date(2026, 12, 10, 16, 0, 0, 0, time.UTC)
	const n = maxPoints + 1
	samples := make([]model.Sample, n)
	for i := 0; i < n; i++ {
		samples[i] = model.Sample{
			Series: series,
			Time:   t0.Add(time.Duration(i) * 100 * time.Millisecond),
			Value:  float64(i),
		}
	}
	if err := db.AppendSamples(ctx, samples); err != nil {
		t.Fatal(err)
	}
	got, err := db.QuerySamples(ctx, series, t0, t0.Add(2*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != n {
		t.Fatalf("samples = %d, want %d", len(got), n)
	}
	if got[0].Value != 0 || got[n-1].Value != float64(n-1) || !got[n-1].Time.Equal(samples[n-1].Time) {
		t.Fatalf("boundary samples = %+v ... %+v", got[0], got[n-1])
	}
	latest, ok, err := db.LatestSample(ctx, series, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if !ok || latest.Value != float64(n-1) {
		t.Fatalf("latest = %+v ok %v", latest, ok)
	}

	db.mu.Lock()
	id, _, found, err := db.lookupSeries(series)
	if err != nil || !found {
		db.mu.Unlock()
		t.Fatalf("series found %v err %v", found, err)
	}
	_, keys, err := db.windowChunks(id, chunkStart(t0.UnixNano()))
	db.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) < 2 {
		t.Fatalf("window stored %d chunks, want a split", len(keys))
	}

	horizon := samples[maxPoints].Time
	if err := db.DeleteRange(ctx, horizon); err != nil {
		t.Fatal(err)
	}
	kept, err := db.QuerySamples(ctx, series, time.Time{}, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if len(kept) != 1 || kept[0].Value != float64(n-1) {
		t.Fatalf("kept = %+v", kept)
	}
}

func TestRetainIndependentHorizons(t *testing.T) {
	ctx := context.Background()
	db, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := db.Close(); err != nil {
			t.Error(err)
		}
	}()
	series := model.Series{Name: "cpu"}
	old := time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC)
	mid := time.Date(2026, 11, 20, 0, 0, 0, 0, time.UTC)
	recent := time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)
	if err := db.AppendSamples(ctx, []model.Sample{
		{Series: series, Time: old, Value: 1},
		{Series: series, Time: mid, Value: 2},
		{Series: series, Time: recent, Value: 3},
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.AppendLogs(ctx, []model.LogEvent{
		{Time: old, Host: "pi", Severity: 3, Message: "old"},
		{Time: mid, Host: "pi", Severity: 3, Message: "mid"},
		{Time: recent, Host: "pi", Severity: 3, Message: "new"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.AppendAlerts(ctx, []model.Alert{
		{Time: mid, Target: "pi", Name: "cpu", State: model.StateWarn, Message: "mid"},
		{Time: recent, Target: "pi", Name: "cpu", State: model.StateWarn, Message: "new"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.AppendTraps(ctx, []model.TrapEvent{
		{Time: mid, Source: "10.0.0.1", OID: "1.3.6.1.6.3.1.1.5.3", Name: "linkDown"},
		{Time: recent, Source: "10.0.0.1", OID: "1.3.6.1.6.3.1.1.5.4", Name: "linkUp"},
	}); err != nil {
		t.Fatal(err)
	}
	metricsHorizon := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
	eventsHorizon := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	if err := db.Retain(ctx, metricsHorizon, eventsHorizon); err != nil {
		t.Fatal(err)
	}
	samples, err := db.QuerySamples(ctx, series, time.Time{}, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if len(samples) != 2 || samples[0].Value != 2 || samples[1].Value != 3 {
		t.Fatalf("samples = %+v", samples)
	}
	logs, err := db.ListLogs(ctx, time.Time{}, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if len(logs) != 1 || logs[0].Message != "new" {
		t.Fatalf("logs = %+v", logs)
	}
	alerts, err := db.QueryAlerts(ctx, time.Time{}, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if len(alerts) != 1 || alerts[0].Message != "new" {
		t.Fatalf("alerts = %+v", alerts)
	}
	traps, err := db.QueryTraps(ctx, time.Time{}, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if len(traps) != 1 || traps[0].Name != "linkUp" {
		t.Fatalf("traps = %+v", traps)
	}
	bySource, err := db.QueryTrapsBySource(ctx, "10.0.0.1", time.Time{}, time.Time{}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(bySource) != 1 || bySource[0].Name != "linkUp" {
		t.Fatalf("trap index after retain = %+v", bySource)
	}
}

func TestRetainKeepsLogAndTrapViewsAligned(t *testing.T) {
	ctx := context.Background()
	db, err := OpenFS(vfs.NewMem(), "barnacle")
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := db.Close(); err != nil {
			t.Error(err)
		}
	}()
	base := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	n := logIndexDeleteBatch + 8
	logs := make([]model.LogEvent, 0, n+1)
	traps := make([]model.TrapEvent, 0, n+1)
	for i := 0; i < n; i++ {
		when := base.Add(time.Duration(i) * time.Second)
		logs = append(logs, model.LogEvent{
			Time: when, Host: "pi", Severity: 3, Message: fmt.Sprintf("old-%d", i),
		})
		traps = append(traps, model.TrapEvent{
			Time: when, Source: "10.0.0.1", OID: "1.3.6.1.6.3.1.1.5.3", Name: fmt.Sprintf("old-%d", i),
		})
	}
	keep := base.Add(time.Duration(n+5) * time.Second)
	logs = append(logs, model.LogEvent{Time: keep, Host: "pi", Severity: 3, Message: "keep"})
	traps = append(traps, model.TrapEvent{Time: keep, Source: "10.0.0.1", OID: "1.3.6.1.6.3.1.1.5.4", Name: "keep"})
	if err := db.AppendLogs(ctx, logs); err != nil {
		t.Fatal(err)
	}
	if err := db.AppendTraps(ctx, traps); err != nil {
		t.Fatal(err)
	}
	if err := db.Retain(ctx, keep, keep); err != nil {
		t.Fatal(err)
	}
	listed, err := db.ListLogs(ctx, time.Time{}, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	queried, err := db.QueryLogs(ctx, "pi", 3, time.Time{}, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if len(listed) != 1 || len(queried) != 1 || listed[0].Message != "keep" || queried[0].Message != "keep" {
		t.Fatalf("logs list=%+v query=%+v", listed, queried)
	}
	var scanned []model.TrapEvent
	if err := db.ScanTraps(ctx, time.Time{}, time.Time{}, func(trap model.TrapEvent) error {
		scanned = append(scanned, trap)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	bySource, err := db.QueryTrapsBySource(ctx, "10.0.0.1", time.Time{}, time.Time{}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(scanned) != 1 || len(bySource) != 1 || scanned[0].Name != "keep" || bySource[0].Name != "keep" {
		t.Fatalf("traps scan=%+v source=%+v", scanned, bySource)
	}
}

func TestRetainSyncsOnce(t *testing.T) {
	ctx := context.Background()
	db, err := OpenFS(vfs.NewMem(), "barnacle")
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := db.Close(); err != nil {
			t.Error(err)
		}
	}()
	base := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	n := logIndexDeleteBatch*2 + 10
	logs := make([]model.LogEvent, 0, n)
	traps := make([]model.TrapEvent, 0, n)
	for i := 0; i < n; i++ {
		when := base.Add(time.Duration(i) * time.Second)
		logs = append(logs, model.LogEvent{
			Time: when, Host: "pi", Severity: 3, Message: fmt.Sprintf("old-%d", i),
		})
		traps = append(traps, model.TrapEvent{
			Time: when, Source: "10.0.0.1", OID: "1.3.6.1.6.3.1.1.5.3", Name: fmt.Sprintf("old-%d", i),
		})
	}
	if err := db.AppendLogs(ctx, logs); err != nil {
		t.Fatal(err)
	}
	if err := db.AppendTraps(ctx, traps); err != nil {
		t.Fatal(err)
	}
	var syncs, nosyncs int
	db.commitHook = func(sync bool) {
		if sync {
			syncs++
			return
		}
		nosyncs++
	}
	keep := base.Add(time.Duration(n+5) * time.Second)
	if err := db.Retain(ctx, keep, keep); err != nil {
		t.Fatal(err)
	}
	if syncs != 1 {
		t.Fatalf("Retain synced %d times, want 1", syncs)
	}
	if nosyncs != 6 {
		t.Fatalf("Retain nosync commits = %d, want 6 paired log and trap batches", nosyncs)
	}
	listed, err := db.ListLogs(ctx, time.Time{}, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	queried, err := db.QueryLogs(ctx, "pi", 3, time.Time{}, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if len(listed) != 0 || len(queried) != 0 {
		t.Fatalf("large log sweep list=%d query=%d", len(listed), len(queried))
	}
	var scanned []model.TrapEvent
	if err := db.ScanTraps(ctx, time.Time{}, time.Time{}, func(trap model.TrapEvent) error {
		scanned = append(scanned, trap)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	bySource, err := db.QueryTrapsBySource(ctx, "10.0.0.1", time.Time{}, time.Time{}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(scanned) != 0 || len(bySource) != 0 {
		t.Fatalf("large trap sweep scan=%d source=%d", len(scanned), len(bySource))
	}
}

func TestRetainEmptySweep(t *testing.T) {
	ctx := context.Background()
	db, err := OpenFS(vfs.NewMem(), "barnacle")
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := db.Close(); err != nil {
			t.Error(err)
		}
	}()
	keep := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	if err := db.AppendLogs(ctx, []model.LogEvent{
		{Time: keep, Host: "pi", Severity: 3, Message: "keep"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.AppendTraps(ctx, []model.TrapEvent{
		{Time: keep, Source: "10.0.0.1", OID: "1.3.6.1.6.3.1.1.5.3", Name: "keep"},
	}); err != nil {
		t.Fatal(err)
	}
	var syncs, nosyncs int
	db.commitHook = func(sync bool) {
		if sync {
			syncs++
			return
		}
		nosyncs++
	}
	if err := db.Retain(ctx, keep, keep); err != nil {
		t.Fatal(err)
	}
	if syncs != 1 || nosyncs != 0 {
		t.Fatalf("empty sweep syncs=%d nosyncs=%d, want 1 and 0", syncs, nosyncs)
	}
	listed, err := db.ListLogs(ctx, time.Time{}, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	queried, err := db.QueryLogs(ctx, "pi", 3, time.Time{}, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if len(listed) != 1 || len(queried) != 1 || listed[0].Message != "keep" || queried[0].Message != "keep" {
		t.Fatalf("empty sweep logs list=%+v query=%+v", listed, queried)
	}
}

func TestRetainCommitErrorMidSweep(t *testing.T) {
	ctx := context.Background()
	db, err := OpenFS(vfs.NewMem(), "barnacle")
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := db.Close(); err != nil {
			t.Error(err)
		}
	}()
	base := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	n := logIndexDeleteBatch + 25
	logs := make([]model.LogEvent, 0, n)
	for i := 0; i < n; i++ {
		logs = append(logs, model.LogEvent{
			Time: base.Add(time.Duration(i) * time.Second), Host: "pi", Severity: 3, Message: fmt.Sprintf("old-%d", i),
		})
	}
	if err := db.AppendLogs(ctx, logs); err != nil {
		t.Fatal(err)
	}
	commitErr := errors.New("commit failed")
	var commits int
	db.commitHook = func(sync bool) {
		commits++
		if commits == 1 {
			db.commitErr = commitErr
		}
	}
	keep := base.Add(time.Duration(n+5) * time.Second)
	if err := db.Retain(ctx, keep, keep); !errors.Is(err, commitErr) {
		t.Fatalf("mid-sweep Retain: %v", err)
	}
	db.commitErr = nil
	db.commitHook = nil
	listed, err := db.ListLogs(ctx, time.Time{}, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	queried, err := db.QueryLogs(ctx, "pi", 3, time.Time{}, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if len(listed) != 25 || len(queried) != 25 {
		t.Fatalf("mid-sweep remainder list=%d query=%d, want 25", len(listed), len(queried))
	}
	wantFirst := fmt.Sprintf("old-%d", logIndexDeleteBatch)
	if listed[0].Message != wantFirst || queried[0].Message != wantFirst {
		t.Fatalf("mid-sweep first remainder list=%+v query=%+v", listed[0], queried[0])
	}
}

func TestRetainCrashKeepsPairedDeletes(t *testing.T) {
	ctx := context.Background()
	mem := vfs.NewCrashableMem()
	db, err := OpenFS(mem, "barnacle")
	if err != nil {
		t.Fatal(err)
	}
	base := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	n := logIndexDeleteBatch*2 + 10
	logs := make([]model.LogEvent, 0, n+1)
	traps := make([]model.TrapEvent, 0, n+1)
	for i := 0; i < n; i++ {
		when := base.Add(time.Duration(i) * time.Second)
		logs = append(logs, model.LogEvent{
			Time: when, Host: "pi", Severity: 3, Message: fmt.Sprintf("old-%d", i),
		})
		traps = append(traps, model.TrapEvent{
			Time: when, Source: "10.0.0.1", OID: "1.3.6.1.6.3.1.1.5.3", Name: fmt.Sprintf("old-%d", i),
		})
	}
	keep := base.Add(time.Duration(n+5) * time.Second)
	logs = append(logs, model.LogEvent{Time: keep, Host: "pi", Severity: 3, Message: "keep"})
	traps = append(traps, model.TrapEvent{Time: keep, Source: "10.0.0.1", OID: "1.3.6.1.6.3.1.1.5.4", Name: "keep"})
	if err := db.AppendLogs(ctx, logs); err != nil {
		t.Fatal(err)
	}
	if err := db.AppendTraps(ctx, traps); err != nil {
		t.Fatal(err)
	}
	if err := db.Retain(ctx, keep, keep); err != nil {
		t.Fatal(err)
	}
	crashed := mem.CrashClone(vfs.CrashCloneCfg{})
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	ok, err := vfs.Clone(crashed, vfs.Default, "barnacle", dir, vfs.CloneSync)
	if err != nil || !ok {
		t.Fatalf("clone ok=%v err=%v", ok, err)
	}
	reopened, err := Open(dir)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer func() {
		if err := reopened.Close(); err != nil {
			t.Error(err)
		}
	}()
	listed, err := reopened.ListLogs(ctx, time.Time{}, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	queried, err := reopened.QueryLogs(ctx, "pi", 3, time.Time{}, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if len(listed) != 1 || len(queried) != 1 || listed[0].Message != "keep" || queried[0].Message != "keep" {
		t.Fatalf("crash logs list=%+v query=%+v", listed, queried)
	}
	var scanned []model.TrapEvent
	if err := reopened.ScanTraps(ctx, time.Time{}, time.Time{}, func(trap model.TrapEvent) error {
		scanned = append(scanned, trap)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	bySource, err := reopened.QueryTrapsBySource(ctx, "10.0.0.1", time.Time{}, time.Time{}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(scanned) != 1 || len(bySource) != 1 || scanned[0].Name != "keep" || bySource[0].Name != "keep" {
		t.Fatalf("crash traps scan=%+v source=%+v", scanned, bySource)
	}
}
