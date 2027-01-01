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

	"github.com/cockroachdb/pebble/v2"
	"github.com/cockroachdb/pebble/v2/vfs"
	"github.com/seanmcadam/barnacle/internal/model"
	"github.com/seanmcadam/barnacle/internal/storage"
)

func TestCorruptReads(t *testing.T) {
	ctx := context.Background()
	when := time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)
	series := model.Series{Name: "latency", Labels: []model.Label{{Name: "host", Value: "pi"}}}

	t.Run("sample chunk", func(t *testing.T) {
		dir, db := openAndFill(t, series, when)
		id := mustSeriesID(t, db, series)
		if err := db.Close(); err != nil {
			t.Fatal(err)
		}
		overwrite(t, dir, sampleKey(uint64(id), chunkStart(when.UnixNano())), []byte("nope"))
		db = reopen(t, dir)
		if _, err := db.QuerySamples(ctx, series, time.Time{}, time.Time{}); err == nil {
			t.Fatal("corrupt chunk was queried")
		}
		if _, _, err := db.LatestSample(ctx, series, time.Time{}); err == nil {
			t.Fatal("corrupt chunk latest succeeded")
		}
		if _, _, err := db.EarliestSample(ctx, series); err == nil {
			t.Fatal("corrupt chunk earliest succeeded")
		}
		if err := db.Retain(ctx, when.Add(time.Minute), when.Add(time.Minute)); err == nil {
			t.Fatal("retain of a corrupt chunk succeeded")
		}
	})

	t.Run("rollup value", func(t *testing.T) {
		dir, db := openAndFill(t, series, when)
		id := mustSeriesID(t, db, series)
		if err := db.Close(); err != nil {
			t.Fatal(err)
		}
		overwrite(t, dir, rollupKey(prefixRollup5m, uint64(id), alignDown(when.UnixNano(), int64(storage.Rollup5m))), []byte("short"))
		db = reopen(t, dir)
		if _, err := db.QueryRollup(ctx, series, time.Time{}, time.Time{}, storage.Rollup5m); err == nil {
			t.Fatal("corrupt rollup was queried")
		}
	})

	t.Run("series id bytes", func(t *testing.T) {
		dir, db := openAndFill(t, series, when)
		key, err := seriesIndexKey(series)
		if err != nil {
			t.Fatal(err)
		}
		if err := db.Close(); err != nil {
			t.Fatal(err)
		}
		overwrite(t, dir, key, []byte{1, 2, 3})
		db = reopen(t, dir)
		if _, err := db.SeriesID(ctx, series); err == nil {
			t.Fatal("corrupt series id was read")
		}
		if err := db.AppendSamples(ctx, []model.Sample{{Series: series, Time: when, Value: 2}}); err == nil {
			t.Fatal("append with a corrupt series id succeeded")
		}
		if _, err := db.QuerySamples(ctx, series, time.Time{}, time.Time{}); err == nil {
			t.Fatal("query with a corrupt series id succeeded")
		}
	})

	t.Run("series reverse body", func(t *testing.T) {
		dir, db := openAndFill(t, series, when)
		id := mustSeriesID(t, db, series)
		if err := db.Close(); err != nil {
			t.Fatal(err)
		}
		overwrite(t, dir, seriesRevKey(uint64(id)), []byte{0xff})
		db = reopen(t, dir)
		if _, err := db.ListSeries(ctx); err == nil {
			t.Fatal("corrupt series body was listed")
		}
	})

	t.Run("log value", func(t *testing.T) {
		dir := t.TempDir()
		db, err := Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		if err := db.AppendLogs(ctx, []model.LogEvent{{Time: when, Host: "pi", Severity: 3, Message: "x"}}); err != nil {
			t.Fatal(err)
		}
		if err := db.Close(); err != nil {
			t.Fatal(err)
		}
		overwritePrefix(t, dir, prefixLog, []byte{1})
		idx, err := logIndexKey("pi", 3, when.UnixNano(), 1)
		if err != nil {
			t.Fatal(err)
		}
		overwrite(t, dir, idx, []byte{1})
		db = reopen(t, dir)
		if _, err := db.ListLogs(ctx, time.Time{}, time.Time{}); err == nil {
			t.Fatal("corrupt log was listed")
		}
		if err := db.ScanLogs(ctx, time.Time{}, time.Time{}, func(model.LogEvent) error { return nil }); err == nil {
			t.Fatal("corrupt log was scanned")
		}
		if _, err := db.QueryLogs(ctx, "pi", 3, time.Time{}, time.Time{}); err == nil {
			t.Fatal("corrupt log index value was queried")
		}
		if err := db.Retain(ctx, when.Add(time.Hour), when.Add(time.Hour)); err != nil {
			t.Fatalf("retain of a corrupt expired log: %v", err)
		}
		if logs, err := db.ListLogs(ctx, time.Time{}, time.Time{}); err != nil || len(logs) != 0 {
			t.Fatalf("corrupt expired log remained: %+v err=%v", logs, err)
		}
		if logs, err := db.QueryLogs(ctx, "pi", 3, time.Time{}, time.Time{}); err != nil || len(logs) != 0 {
			t.Fatalf("corrupt expired log index remained: %+v err=%v", logs, err)
		}
	})

	t.Run("alert value", func(t *testing.T) {
		dir := t.TempDir()
		db, err := Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		if err := db.AppendAlerts(ctx, []model.Alert{{Time: when, Target: "pi", Name: "n", Message: "x"}}); err != nil {
			t.Fatal(err)
		}
		if err := db.Close(); err != nil {
			t.Fatal(err)
		}
		overwritePrefix(t, dir, prefixAlert, []byte{1})
		db = reopen(t, dir)
		if err := db.ScanAlerts(ctx, time.Time{}, time.Time{}, func(model.Alert) error { return nil }); err == nil {
			t.Fatal("corrupt alert was scanned")
		}
	})

	t.Run("trap value", func(t *testing.T) {
		dir := t.TempDir()
		db, err := Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		if err := db.AppendTraps(ctx, []model.TrapEvent{{Time: when, Source: "192.0.2.1", OID: "1", Name: "n"}}); err != nil {
			t.Fatal(err)
		}
		if err := db.Close(); err != nil {
			t.Fatal(err)
		}
		overwritePrefix(t, dir, prefixTrap, []byte{1})
		idx, err := trapIndexKey("192.0.2.1", when.UnixNano(), 1)
		if err != nil {
			t.Fatal(err)
		}
		overwrite(t, dir, idx, []byte{1})
		db = reopen(t, dir)
		if err := db.ScanTraps(ctx, time.Time{}, time.Time{}, func(model.TrapEvent) error { return nil }); err == nil {
			t.Fatal("corrupt trap was scanned")
		}
		if _, err := db.QueryTrapsBySource(ctx, "192.0.2.1", time.Time{}, time.Time{}, 0); err == nil {
			t.Fatal("corrupt trap index value was queried")
		}
		if err := db.Retain(ctx, when.Add(time.Hour), when.Add(time.Hour)); err != nil {
			t.Fatalf("retain of a corrupt expired trap: %v", err)
		}
		if err := db.ScanTraps(ctx, time.Time{}, time.Time{}, func(model.TrapEvent) error { return nil }); err != nil {
			t.Fatalf("corrupt expired trap remained: %v", err)
		}
		if traps, err := db.QueryTrapsBySource(ctx, "192.0.2.1", time.Time{}, time.Time{}, 0); err != nil || len(traps) != 0 {
			t.Fatalf("corrupt expired trap index remained: %+v err=%v", traps, err)
		}
	})

	t.Run("outage value", func(t *testing.T) {
		dir := t.TempDir()
		db, err := Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		if err := db.PutOutage(ctx, model.Outage{Target: "pi", Start: when, End: when.Add(time.Minute)}); err != nil {
			t.Fatal(err)
		}
		if err := db.Close(); err != nil {
			t.Fatal(err)
		}
		overwritePrefix(t, dir, prefixOutage, []byte{9})
		db = reopen(t, dir)
		if _, err := db.ListOutages(ctx, "pi"); err == nil {
			t.Fatal("corrupt outage was listed")
		}
		if err := db.Retain(ctx, when.Add(time.Hour), when.Add(time.Hour)); err == nil {
			t.Fatal("retain of a corrupt outage succeeded")
		}
	})

	t.Run("blob key", func(t *testing.T) {
		dir := t.TempDir()
		db, err := Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		if err := db.PutBlob(ctx, model.Blob{Target: "dish", Kind: "map", Time: when, Data: []byte("x")}); err != nil {
			t.Fatal(err)
		}
		if err := db.Close(); err != nil {
			t.Fatal(err)
		}
		raw, err := pebble.Open(dir, options(vfs.Default))
		if err != nil {
			t.Fatal(err)
		}
		if err := raw.Set([]byte{prefixBlob, 0xff}, []byte("x"), pebble.Sync); err != nil {
			t.Fatal(err)
		}
		if err := raw.Close(); err != nil {
			t.Fatal(err)
		}
		db = reopen(t, dir)
		if err := db.Retain(ctx, when.Add(time.Hour), when.Add(time.Hour)); err == nil {
			t.Fatal("retain of a corrupt blob key succeeded")
		}
	})

	t.Run("target metadata", func(t *testing.T) {
		dir := t.TempDir()
		db, err := Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		if err := db.PutTargetMeta(ctx, model.TargetMeta{IP: "192.0.2.1", Name: "gw"}); err != nil {
			t.Fatal(err)
		}
		key, err := targetMetaKey("192.0.2.1")
		if err != nil {
			t.Fatal(err)
		}
		if err := db.Close(); err != nil {
			t.Fatal(err)
		}
		overwrite(t, dir, key, []byte{0xff})
		db = reopen(t, dir)
		if _, _, err := db.GetTargetMeta(ctx, "192.0.2.1"); err == nil {
			t.Fatal("corrupt metadata was read")
		}
	})

	t.Run("schema marker missing after open", func(t *testing.T) {
		db := openTestDB(t)
		db.mu.Lock()
		err := db.pdb.Delete(metaKey(metaSchema), pebble.Sync)
		db.mu.Unlock()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.SchemaVersion(ctx); !errors.Is(err, errCorrupt) {
			t.Fatalf("missing schema: %v", err)
		}
	})

	t.Run("series counter", func(t *testing.T) {
		db := openTestDB(t)
		db.mu.Lock()
		err := db.pdb.Set(metaKey(metaSeries), []byte{1}, pebble.Sync)
		db.mu.Unlock()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.SeriesID(ctx, series); err == nil {
			t.Fatal("corrupt series counter assigned an id")
		}
		if err := db.AppendSamples(ctx, []model.Sample{{Series: series, Time: when, Value: 1}}); err == nil {
			t.Fatal("append with a corrupt series counter succeeded")
		}
	})

	t.Run("log counter", func(t *testing.T) {
		db := openTestDB(t)
		db.mu.Lock()
		err := db.pdb.Set(metaKey(metaLog), []byte{1}, pebble.Sync)
		db.mu.Unlock()
		if err != nil {
			t.Fatal(err)
		}
		if err := db.AppendLogs(ctx, []model.LogEvent{{Time: when, Host: "pi"}}); err == nil {
			t.Fatal("append with a corrupt log counter succeeded")
		}
	})
}

func TestCorruptTrapIndexBackfill(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	db, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	when := time.Date(2026, 12, 10, 18, 0, 0, 0, time.UTC)
	if err := db.AppendTraps(ctx, []model.TrapEvent{
		{Time: when, Source: "192.0.2.1", OID: "1", Name: "n"},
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
	overwritePrefix(t, dir, prefixTrap, []byte{1})
	if _, err := Open(dir); err == nil {
		t.Fatal("open rebuilt the trap index from a corrupt trap")
	}
}

func TestCorruptIndexKeysDuringRetain(t *testing.T) {
	ctx := context.Background()
	when := time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)

	dir := t.TempDir()
	db, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AppendLogs(ctx, []model.LogEvent{{Time: when, Host: "pi", Severity: 3, Message: "keep"}}); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	raw, err := pebble.Open(dir, options(vfs.Default))
	if err != nil {
		t.Fatal(err)
	}
	if err := raw.Set([]byte{prefixLogIdx, 0xff}, []byte("x"), pebble.Sync); err != nil {
		t.Fatal(err)
	}
	if err := raw.Close(); err != nil {
		t.Fatal(err)
	}
	db = reopen(t, dir)
	if err := db.Retain(ctx, when.Add(-time.Hour), when.Add(-time.Hour)); err == nil {
		t.Fatal("retain accepted a corrupt log index key")
	}

	dir = t.TempDir()
	db, err = Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AppendTraps(ctx, []model.TrapEvent{{Time: when, Source: "192.0.2.1", OID: "1"}}); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	raw, err = pebble.Open(dir, options(vfs.Default))
	if err != nil {
		t.Fatal(err)
	}
	if err := raw.Set([]byte{prefixTrapIdx, 0xff}, []byte("x"), pebble.Sync); err != nil {
		t.Fatal(err)
	}
	if err := raw.Close(); err != nil {
		t.Fatal(err)
	}
	db = reopen(t, dir)
	if err := db.Retain(ctx, when.Add(-time.Hour), when.Add(-time.Hour)); err == nil {
		t.Fatal("retain accepted a corrupt trap index key")
	}
}

func TestEmptyChunksAreSkipped(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	series := model.Series{Name: "latency"}
	when := time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)
	if err := db.AppendSamples(ctx, []model.Sample{{Series: series, Time: when, Value: 1}}); err != nil {
		t.Fatal(err)
	}
	id := mustSeriesID(t, db, series)
	empty, err := encodeChunk(nil)
	if err != nil {
		t.Fatal(err)
	}
	later := when.Add(3 * time.Hour)
	db.mu.Lock()
	err = db.pdb.Set(sampleKey(uint64(id), chunkStart(when.Add(-3*time.Hour).UnixNano())), empty, pebble.Sync)
	if err == nil {
		err = db.pdb.Set(sampleKey(uint64(id), chunkStart(later.UnixNano())), empty, pebble.Sync)
	}
	db.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	got, ok, err := db.LatestSample(ctx, series, time.Time{})
	if err != nil || !ok || got.Value != 1 {
		t.Fatalf("latest = %+v ok=%v err=%v", got, ok, err)
	}
	first, ok, err := db.EarliestSample(ctx, series)
	if err != nil || !ok || first.Value != 1 {
		t.Fatalf("earliest = %+v ok=%v err=%v", first, ok, err)
	}
}

func TestOrphanIndexRowsAreRemoved(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	old := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	keep := time.Date(2026, 12, 10, 18, 0, 0, 0, time.UTC)
	if err := db.AppendLogs(ctx, []model.LogEvent{
		{Time: keep, Host: "pi", Severity: 3, Message: "keep"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.AppendTraps(ctx, []model.TrapEvent{
		{Time: keep, Source: "192.0.2.1", OID: "1", Name: "keep"},
	}); err != nil {
		t.Fatal(err)
	}
	logIdx, err := logIndexKey("pi", 3, old.UnixNano(), 99)
	if err != nil {
		t.Fatal(err)
	}
	trapIdx, err := trapIndexKey("192.0.2.1", old.UnixNano(), 99)
	if err != nil {
		t.Fatal(err)
	}
	val, err := encodeLog(model.LogEvent{Host: "pi", Severity: 3, Message: "orphan"})
	if err != nil {
		t.Fatal(err)
	}
	trapVal, err := encodeTrap(model.TrapEvent{Source: "192.0.2.1", OID: "1", Name: "orphan"})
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
	logs, err := db.QueryLogs(ctx, "pi", 3, time.Time{}, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if len(logs) != 1 || logs[0].Message != "keep" {
		t.Fatalf("logs after orphan cleanup = %+v", logs)
	}
	traps, err := db.QueryTrapsBySource(ctx, "192.0.2.1", time.Time{}, time.Time{}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(traps) != 1 || traps[0].Name != "keep" {
		t.Fatalf("traps after orphan cleanup = %+v", traps)
	}
}

func openAndFill(t *testing.T, series model.Series, when time.Time) (string, *DB) {
	t.Helper()
	dir := t.TempDir()
	db, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AppendSamples(context.Background(), []model.Sample{{Series: series, Time: when, Value: 1}}); err != nil {
		t.Fatal(err)
	}
	return dir, db
}

func mustSeriesID(t *testing.T, db *DB, series model.Series) storage.SeriesID {
	t.Helper()
	id, err := db.SeriesID(context.Background(), series)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func reopen(t *testing.T, dir string) *DB {
	t.Helper()
	db, err := Open(dir)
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

func overwrite(t *testing.T, dir string, key, value []byte) {
	t.Helper()
	raw, err := pebble.Open(dir, options(vfs.Default))
	if err != nil {
		t.Fatal(err)
	}
	if err := raw.Set(key, value, pebble.Sync); err != nil {
		_ = raw.Close()
		t.Fatal(err)
	}
	if err := raw.Close(); err != nil {
		t.Fatal(err)
	}
}

func overwritePrefix(t *testing.T, dir string, prefix byte, value []byte) {
	t.Helper()
	raw, err := pebble.Open(dir, options(vfs.Default))
	if err != nil {
		t.Fatal(err)
	}
	iter, err := raw.NewIter(&pebble.IterOptions{
		LowerBound: []byte{prefix},
		UpperBound: prefixSuccessor([]byte{prefix}),
	})
	if err != nil {
		_ = raw.Close()
		t.Fatal(err)
	}
	var keys [][]byte
	for valid := iter.First(); valid; valid = iter.Next() {
		keys = append(keys, append([]byte(nil), iter.Key()...))
	}
	if err := iter.Close(); err != nil {
		_ = raw.Close()
		t.Fatal(err)
	}
	if len(keys) == 0 {
		_ = raw.Close()
		t.Fatal("no keys to overwrite")
	}
	for _, key := range keys {
		if err := raw.Set(key, value, pebble.Sync); err != nil {
			_ = raw.Close()
			t.Fatal(err)
		}
	}
	if err := raw.Close(); err != nil {
		t.Fatal(err)
	}
}
