// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package pebble

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"strings"
	"testing"
	"time"

	"github.com/cockroachdb/pebble/v2"
	"github.com/cockroachdb/pebble/v2/vfs"
	"github.com/seanmcadam/barnacle/internal/model"
)

func TestRetainCorruptExpiredLogDoesNotBlockSweep(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	old := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	later := old.Add(time.Minute)
	keep := old.Add(2 * time.Hour)
	series := model.Series{Name: "cpu"}
	if err := db.AppendLogs(ctx, []model.LogEvent{
		{Time: old, Host: "pi", Severity: 3, Message: "corrupt-me"},
		{Time: later, Host: "pi", Severity: 3, Message: "later-expired"},
		{Time: keep, Host: "pi", Severity: 3, Message: "keep"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.AppendSamples(ctx, []model.Sample{{Series: series, Time: old, Value: 1}}); err != nil {
		t.Fatal(err)
	}
	if err := db.AppendAlerts(ctx, []model.Alert{
		{Time: old, Target: "pi", Name: "cpu", State: model.StateWarn, Message: "old"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.PutBlob(ctx, model.Blob{Target: "dish", Kind: "map", Time: old, Data: []byte("old")}); err != nil {
		t.Fatal(err)
	}
	overwritePrimary(t, db, logKey(old.UnixNano(), 1), []byte{1})

	if err := db.Retain(ctx, keep, keep); err != nil {
		t.Fatalf("Retain after a corrupt expired log: %v", err)
	}

	logs, err := db.ListLogs(ctx, time.Time{}, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if len(logs) != 1 || logs[0].Message != "keep" {
		t.Fatalf("logs after corrupt retain = %+v", logs)
	}
	queried, err := db.QueryLogs(ctx, "pi", 3, time.Time{}, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if len(queried) != 1 || queried[0].Message != "keep" {
		t.Fatalf("log index after corrupt retain = %+v", queried)
	}
	samples, err := db.QuerySamples(ctx, series, time.Time{}, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if len(samples) != 0 {
		t.Fatalf("expired samples remained: %+v", samples)
	}
	alerts, err := db.QueryAlerts(ctx, time.Time{}, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if len(alerts) != 0 {
		t.Fatalf("expired alerts remained: %+v", alerts)
	}
	if _, ok, err := db.LatestBlob(ctx, "dish", "map"); err != nil {
		t.Fatal(err)
	} else if ok {
		t.Fatal("expired blob remained")
	}
}

func TestRetainCorruptExpiredTrapDoesNotBlockSweep(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	old := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	later := old.Add(time.Minute)
	keep := old.Add(2 * time.Hour)
	series := model.Series{Name: "cpu"}
	if err := db.AppendTraps(ctx, []model.TrapEvent{
		{Time: old, Source: "10.0.0.1", OID: "1.3.6.1.6.3.1.1.5.3", Name: "corrupt-me"},
		{Time: later, Source: "10.0.0.1", OID: "1.3.6.1.6.3.1.1.5.3", Name: "later-expired"},
		{Time: keep, Source: "10.0.0.1", OID: "1.3.6.1.6.3.1.1.5.4", Name: "keep"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.AppendLogs(ctx, []model.LogEvent{
		{Time: later, Host: "pi", Severity: 3, Message: "later-expired"},
		{Time: keep, Host: "pi", Severity: 3, Message: "keep"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.AppendSamples(ctx, []model.Sample{{Series: series, Time: old, Value: 1}}); err != nil {
		t.Fatal(err)
	}
	if err := db.AppendAlerts(ctx, []model.Alert{
		{Time: old, Target: "pi", Name: "cpu", State: model.StateWarn, Message: "old"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.PutBlob(ctx, model.Blob{Target: "dish", Kind: "map", Time: old, Data: []byte("old")}); err != nil {
		t.Fatal(err)
	}
	overwritePrimary(t, db, trapKey(old.UnixNano(), 1), []byte{1})

	if err := db.Retain(ctx, keep, keep); err != nil {
		t.Fatalf("Retain after a corrupt expired trap: %v", err)
	}

	var scanned []model.TrapEvent
	if err := db.ScanTraps(ctx, time.Time{}, time.Time{}, func(trap model.TrapEvent) error {
		scanned = append(scanned, trap)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(scanned) != 1 || scanned[0].Name != "keep" {
		t.Fatalf("traps after corrupt retain = %+v", scanned)
	}
	bySource, err := db.QueryTrapsBySource(ctx, "10.0.0.1", time.Time{}, time.Time{}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(bySource) != 1 || bySource[0].Name != "keep" {
		t.Fatalf("trap index after corrupt retain = %+v", bySource)
	}
	logs, err := db.ListLogs(ctx, time.Time{}, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if len(logs) != 1 || logs[0].Message != "keep" {
		t.Fatalf("logs after corrupt trap retain = %+v", logs)
	}
	samples, err := db.QuerySamples(ctx, series, time.Time{}, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if len(samples) != 0 {
		t.Fatalf("expired samples remained: %+v", samples)
	}
	alerts, err := db.QueryAlerts(ctx, time.Time{}, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if len(alerts) != 0 {
		t.Fatalf("expired alerts remained: %+v", alerts)
	}
	if _, ok, err := db.LatestBlob(ctx, "dish", "map"); err != nil {
		t.Fatal(err)
	} else if ok {
		t.Fatal("expired blob remained")
	}
}

func TestRetainCorruptAndGoodLogsInSameAndLaterBatches(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	base := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	n := logIndexDeleteBatch + 8
	events := make([]model.LogEvent, 0, n+1)
	for i := 0; i < n; i++ {
		events = append(events, model.LogEvent{
			Time: base.Add(time.Duration(i) * time.Second), Host: "pi", Severity: 3, Message: fmt.Sprintf("old-%d", i),
		})
	}
	keep := base.Add(time.Duration(n+5) * time.Second)
	events = append(events, model.LogEvent{Time: keep, Host: "pi", Severity: 3, Message: "keep"})
	if err := db.AppendLogs(ctx, events); err != nil {
		t.Fatal(err)
	}
	overwritePrimary(t, db, logKey(base.UnixNano(), 1), []byte{1})
	overwritePrimary(t, db, logKey(base.Add(time.Duration(logIndexDeleteBatch)*time.Second).UnixNano(), uint64(logIndexDeleteBatch+1)), []byte{1})

	var buf bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&buf)
	defer log.SetOutput(prev)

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
		t.Fatalf("mixed corrupt logs list=%+v query=%+v", listed, queried)
	}
	got := buf.String()
	if strings.Count(got, "corrupt expired") != 1 || !strings.Contains(got, "skipped 2 corrupt expired rows") {
		t.Fatalf("corrupt warning = %q", got)
	}
}

func TestRetainExactBatchCorruptLogs(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	base := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	n := logIndexDeleteBatch
	events := make([]model.LogEvent, 0, n)
	for i := 0; i < n; i++ {
		events = append(events, model.LogEvent{
			Time: base.Add(time.Duration(i) * time.Second), Host: "pi", Severity: 3, Message: fmt.Sprintf("old-%d", i),
		})
	}
	if err := db.AppendLogs(ctx, events); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < n; i++ {
		overwritePrimary(t, db, logKey(base.Add(time.Duration(i)*time.Second).UnixNano(), uint64(i+1)), []byte{1})
	}
	keep := base.Add(time.Duration(n+5) * time.Second)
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
	if len(listed) != 0 || len(queried) != 0 {
		t.Fatalf("exact-batch corrupt logs list=%d query=%d", len(listed), len(queried))
	}
}

func TestRetainAllCorruptExpiredLogsAndTraps(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	base := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	n := logIndexDeleteBatch + 3
	logs := make([]model.LogEvent, 0, n)
	traps := make([]model.TrapEvent, 0, n)
	for i := 0; i < n; i++ {
		when := base.Add(time.Duration(i) * time.Second)
		logs = append(logs, model.LogEvent{Time: when, Host: "pi", Severity: 3, Message: fmt.Sprintf("old-%d", i)})
		traps = append(traps, model.TrapEvent{Time: when, Source: "10.0.0.1", OID: "1", Name: fmt.Sprintf("old-%d", i)})
	}
	if err := db.AppendLogs(ctx, logs); err != nil {
		t.Fatal(err)
	}
	if err := db.AppendTraps(ctx, traps); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < n; i++ {
		when := base.Add(time.Duration(i) * time.Second)
		overwritePrimary(t, db, logKey(when.UnixNano(), uint64(i+1)), []byte{1})
		overwritePrimary(t, db, trapKey(when.UnixNano(), uint64(i+1)), []byte{1})
	}
	keep := base.Add(time.Duration(n+5) * time.Second)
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
	if len(listed) != 0 || len(queried) != 0 {
		t.Fatalf("all-corrupt logs list=%d query=%d", len(listed), len(queried))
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
		t.Fatalf("all-corrupt traps scan=%d source=%d", len(scanned), len(bySource))
	}
}

func TestRetainCorruptPrimaryLeavesNoIndex(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	old := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	keep := old.Add(2 * time.Hour)
	if err := db.AppendLogs(ctx, []model.LogEvent{
		{Time: old, Host: "pi", Severity: 3, Message: "corrupt-me"},
		{Time: keep, Host: "pi", Severity: 3, Message: "keep"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.AppendTraps(ctx, []model.TrapEvent{
		{Time: old, Source: "10.0.0.1", OID: "1", Name: "corrupt-me"},
		{Time: keep, Source: "10.0.0.1", OID: "1", Name: "keep"},
	}); err != nil {
		t.Fatal(err)
	}
	overwritePrimary(t, db, logKey(old.UnixNano(), 1), []byte{1})
	overwritePrimary(t, db, trapKey(old.UnixNano(), 1), []byte{1})
	if err := db.Retain(ctx, keep, keep); err != nil {
		t.Fatal(err)
	}
	queried, err := db.QueryLogs(ctx, "pi", 3, time.Time{}, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if len(queried) != 1 || queried[0].Message != "keep" {
		t.Fatalf("index after corrupt primary = %+v", queried)
	}
	bySource, err := db.QueryTrapsBySource(ctx, "10.0.0.1", time.Time{}, time.Time{}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(bySource) != 1 || bySource[0].Name != "keep" {
		t.Fatalf("trap index after corrupt primary = %+v", bySource)
	}

	logIdx, err := logIndexKey("pi", 3, old.UnixNano(), 99)
	if err != nil {
		t.Fatal(err)
	}
	trapIdx, err := trapIndexKey("10.0.0.1", old.UnixNano(), 99)
	if err != nil {
		t.Fatal(err)
	}
	val, err := encodeLog(model.LogEvent{Host: "pi", Severity: 3, Message: "orphan"})
	if err != nil {
		t.Fatal(err)
	}
	trapVal, err := encodeTrap(model.TrapEvent{Source: "10.0.0.1", OID: "1", Name: "orphan"})
	if err != nil {
		t.Fatal(err)
	}
	db.mu.Lock()
	err = db.pdb.Set(logIdx, val, pebble.Sync)
	if err == nil {
		err = db.pdb.Set(trapIdx, trapVal, pebble.Sync)
	}
	db.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Retain(ctx, keep, keep); err != nil {
		t.Fatal(err)
	}
	queried, err = db.QueryLogs(ctx, "pi", 3, time.Time{}, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if len(queried) != 1 || queried[0].Message != "keep" {
		t.Fatalf("index-only leftover remained: %+v", queried)
	}
	bySource, err = db.QueryTrapsBySource(ctx, "10.0.0.1", time.Time{}, time.Time{}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(bySource) != 1 || bySource[0].Name != "keep" {
		t.Fatalf("trap index-only leftover remained: %+v", bySource)
	}
}

func TestRetainCrashKeepsPairedDeletesWithCorruptRow(t *testing.T) {
	ctx := context.Background()
	mem := vfs.NewCrashableMem()
	db, err := OpenFS(mem, "barnacle")
	if err != nil {
		t.Fatal(err)
	}
	base := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	n := logIndexDeleteBatch + 4
	logs := make([]model.LogEvent, 0, n+1)
	traps := make([]model.TrapEvent, 0, n+1)
	for i := 0; i < n; i++ {
		when := base.Add(time.Duration(i) * time.Second)
		logs = append(logs, model.LogEvent{Time: when, Host: "pi", Severity: 3, Message: fmt.Sprintf("old-%d", i)})
		traps = append(traps, model.TrapEvent{Time: when, Source: "10.0.0.1", OID: "1", Name: fmt.Sprintf("old-%d", i)})
	}
	keep := base.Add(time.Duration(n+5) * time.Second)
	logs = append(logs, model.LogEvent{Time: keep, Host: "pi", Severity: 3, Message: "keep"})
	traps = append(traps, model.TrapEvent{Time: keep, Source: "10.0.0.1", OID: "1", Name: "keep"})
	if err := db.AppendLogs(ctx, logs); err != nil {
		t.Fatal(err)
	}
	if err := db.AppendTraps(ctx, traps); err != nil {
		t.Fatal(err)
	}
	overwritePrimary(t, db, logKey(base.UnixNano(), 1), []byte{1})
	overwritePrimary(t, db, trapKey(base.UnixNano(), 1), []byte{1})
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

func TestRetainCommitErrorAfterCorruptRow(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	old := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	later := old.Add(time.Minute)
	keep := old.Add(2 * time.Hour)
	series := model.Series{Name: "cpu"}
	if err := db.AppendLogs(ctx, []model.LogEvent{
		{Time: old, Host: "pi", Severity: 3, Message: "corrupt-me"},
		{Time: later, Host: "pi", Severity: 3, Message: "later-expired"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.AppendSamples(ctx, []model.Sample{{Series: series, Time: old, Value: 1}}); err != nil {
		t.Fatal(err)
	}
	overwritePrimary(t, db, logKey(old.UnixNano(), 1), []byte{1})
	commitErr := errors.New("commit failed")
	var commits int
	db.commitHook = func(sync bool) {
		commits++
		if commits == 1 {
			db.commitErr = commitErr
		}
	}
	if err := db.Retain(ctx, keep, keep); !errors.Is(err, commitErr) {
		t.Fatalf("Retain after corrupt row: %v", err)
	}
	db.commitErr = nil
	db.commitHook = nil
	samples, err := db.QuerySamples(ctx, series, time.Time{}, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if len(samples) != 1 {
		t.Fatalf("commit error still deleted samples: %+v", samples)
	}
	if err := db.Retain(ctx, keep, keep); err != nil {
		t.Fatal(err)
	}
	samples, err = db.QuerySamples(ctx, series, time.Time{}, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if len(samples) != 0 {
		t.Fatalf("retry retain left samples: %+v", samples)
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
		t.Fatalf("retry retain logs list=%d query=%d", len(listed), len(queried))
	}
}

func TestRetainCorruptSweepStillSyncsOnce(t *testing.T) {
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
	old := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	keep := old.Add(2 * time.Hour)
	if err := db.AppendLogs(ctx, []model.LogEvent{
		{Time: old, Host: "pi", Severity: 3, Message: "corrupt-me"},
	}); err != nil {
		t.Fatal(err)
	}
	overwritePrimary(t, db, logKey(old.UnixNano(), 1), []byte{1})
	var syncs int
	db.commitHook = func(sync bool) {
		if sync {
			syncs++
		}
	}
	if err := db.Retain(ctx, keep, keep); err != nil {
		t.Fatal(err)
	}
	if syncs != 1 {
		t.Fatalf("Retain synced %d times, want 1", syncs)
	}
}

func overwritePrimary(t *testing.T, db *DB, key, value []byte) {
	t.Helper()
	db.mu.Lock()
	err := db.pdb.Set(key, value, pebble.Sync)
	db.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
}
