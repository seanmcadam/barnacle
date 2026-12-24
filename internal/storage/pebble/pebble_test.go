// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package pebble

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/cockroachdb/pebble/v2"
	"github.com/cockroachdb/pebble/v2/vfs"
	"github.com/seanmcadam/barnacle/internal/model"
	"github.com/seanmcadam/barnacle/internal/storage"
	"github.com/seanmcadam/barnacle/internal/storage/storagetest"
)

func TestConformance(t *testing.T) {
	storagetest.Conformance(t, func(t *testing.T) storage.Store {
		t.Helper()
		db, err := Open(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		return db
	})
}

func TestReopen(t *testing.T) {
	t.Run("store: on-disk Open of an existing directory returns the previous samples", func(t *testing.T) {
		ctx := context.Background()
		dir := t.TempDir()
		db, err := Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		series := model.Series{Name: "latency", Labels: []model.Label{{Name: "host", Value: "pi"}}}
		when := time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)
		if err := db.AppendSamples(ctx, []model.Sample{{Series: series, Time: when, Value: 7}}); err != nil {
			t.Fatal(err)
		}
		id, err := db.SeriesID(ctx, series)
		if err != nil {
			t.Fatal(err)
		}
		if err := db.Close(); err != nil {
			t.Fatal(err)
		}
		reopened, err := Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		defer func() {
			if err := reopened.Close(); err != nil {
				t.Error(err)
			}
		}()
		got, err := reopened.QuerySamples(ctx, series, time.Time{}, time.Time{})
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != 1 || !got[0].Time.Equal(when) || got[0].Value != 7 {
			t.Fatalf("samples = %+v", got)
		}
		id2, err := reopened.SeriesID(ctx, series)
		if err != nil {
			t.Fatal(err)
		}
		if id2 != id {
			t.Fatalf("series id changed from %d to %d", id, id2)
		}
	})
}

func TestOpenReadOnly(t *testing.T) {
	t.Run("store: OpenReadOnly of a missing directory does not create it", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "missing")
		if _, err := OpenReadOnly(dir); err == nil {
			t.Fatal("OpenReadOnly of a missing directory succeeded")
		}
		if _, err := os.Stat(dir); !os.IsNotExist(err) {
			t.Fatal("OpenReadOnly created a missing directory")
		}
	})
	t.Run("store: OpenReadOnly reads an existing database and leaves the directory unchanged", func(t *testing.T) {
		ctx := context.Background()
		dir := t.TempDir()
		db, err := Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		series := model.Series{Name: "latency", Labels: []model.Label{{Name: "host", Value: "pi"}}}
		when := time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)
		if err := db.AppendSamples(ctx, []model.Sample{{Series: series, Time: when, Value: 7}}); err != nil {
			t.Fatal(err)
		}
		if err := db.Close(); err != nil {
			t.Fatal(err)
		}
		before, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		ro, err := OpenReadOnly(dir)
		if err != nil {
			t.Fatal(err)
		}
		got, err := ro.QuerySamples(ctx, series, time.Time{}, time.Time{})
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != 1 || got[0].Value != 7 {
			t.Fatalf("samples = %+v", got)
		}
		if err := ro.AppendSamples(ctx, []model.Sample{{Series: series, Time: when.Add(time.Second), Value: 8}}); err == nil {
			t.Fatal("read-only store accepted a write")
		}
		if err := ro.Close(); err != nil {
			t.Fatal(err)
		}
		after, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		if names(before) != names(after) {
			t.Fatalf("read-only open changed the directory from %s to %s", names(before), names(after))
		}
	})
}

func names(entries []os.DirEntry) string {
	out := make([]string, len(entries))
	for i, entry := range entries {
		out[i] = entry.Name()
	}
	return strings.Join(out, ",")
}

func TestSchemaOpen(t *testing.T) {
	t.Run("open: an empty directory creates the new schema", func(t *testing.T) {
		dir := t.TempDir()
		db, err := Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		got, err := db.SchemaVersion(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if got != storage.SchemaVersion {
			t.Fatalf("schema = %q", got)
		}
		if err := db.Close(); err != nil {
			t.Fatal(err)
		}
		reopened, err := Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		defer func() {
			if err := reopened.Close(); err != nil {
				t.Error(err)
			}
		}()
		got, err = reopened.SchemaVersion(context.Background())
		if err != nil || got != storage.SchemaVersion {
			t.Fatalf("reopen schema = %q err=%v", got, err)
		}
	})
	t.Run("open: a v0.2.0 data directory fails the schema check with a clear error", func(t *testing.T) {
		dir := t.TempDir()
		writeUnmarkedStore(t, dir)
		_, err := Open(dir)
		if err == nil {
			t.Fatal("unmarked store opened")
		}
		if !strings.Contains(err.Error(), "pre-v0.3.0") || !strings.Contains(err.Error(), "schema marker") {
			t.Fatalf("error %q is not a clear schema refusal", err)
		}
		_, err = OpenReadOnly(dir)
		if err == nil {
			t.Fatal("read-only open of an unmarked store succeeded")
		}
		if !strings.Contains(err.Error(), "pre-v0.3.0") {
			t.Fatalf("read-only error %q", err)
		}
	})
	t.Run("open: a v0.3.0 development directory is refused so shared check series cannot mix", func(t *testing.T) {
		dir := t.TempDir()
		db, err := Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		if err := db.Close(); err != nil {
			t.Fatal(err)
		}
		overwriteSchema(t, dir, "v0.3.0")
		_, err = Open(dir)
		if err == nil {
			t.Fatal("v0.3.0 development store opened")
		}
		if !strings.Contains(err.Error(), "incompatible") || !strings.Contains(err.Error(), "v0.3.0") {
			t.Fatalf("error %q", err)
		}
	})
	t.Run("open: a different schema marker is refused", func(t *testing.T) {
		dir := t.TempDir()
		db, err := Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		if err := db.Close(); err != nil {
			t.Fatal(err)
		}
		overwriteSchema(t, dir, "v0.2.0")
		_, err = Open(dir)
		if err == nil {
			t.Fatal("incompatible schema opened")
		}
		if !strings.Contains(err.Error(), "incompatible") || !strings.Contains(err.Error(), "v0.2.0") {
			t.Fatalf("error %q", err)
		}
	})
}

func writeUnmarkedStore(t *testing.T, dir string) {
	t.Helper()
	pdb, err := pebble.Open(dir, options(vfs.Default))
	if err != nil {
		t.Fatal(err)
	}
	if err := pdb.Set(metaKey(metaSeries), encodeU64(1), pebble.Sync); err != nil {
		t.Fatal(err)
	}
	if err := pdb.Close(); err != nil {
		t.Fatal(err)
	}
}

func overwriteSchema(t *testing.T, dir, version string) {
	t.Helper()
	pdb, err := pebble.Open(dir, options(vfs.Default))
	if err != nil {
		t.Fatal(err)
	}
	if err := pdb.Set(metaKey(metaSchema), []byte(version), pebble.Sync); err != nil {
		t.Fatal(err)
	}
	if err := pdb.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestOpenEmptyDirectory(t *testing.T) {
	t.Run("store: Open of an empty directory creates the database", func(t *testing.T) {
		dir := t.TempDir()
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) != 0 {
			t.Fatalf("temp dir not empty: %d", len(entries))
		}
		db, err := Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		if err := db.Close(); err != nil {
			t.Fatal(err)
		}
		entries, err = os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		if !hasDatabase(entries) {
			names := make([]string, len(entries))
			for i, entry := range entries {
				names[i] = entry.Name()
			}
			t.Fatalf("Open did not create a database: %v", names)
		}
	})
}

func hasDatabase(entries []os.DirEntry) bool {
	for _, entry := range entries {
		name := entry.Name()
		// Pebble v2 records the manifest with an atomic marker file rather
		// than a CURRENT pointer.
		if strings.HasPrefix(name, "marker.") || strings.HasPrefix(name, "MANIFEST-") || name == "LOCK" {
			return true
		}
	}
	return false
}

func TestTargetMetaPersists(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	db, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.PutTargetMeta(ctx, model.TargetMeta{IP: "2001:db8::1", Name: "edge"}); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := reopened.Close(); err != nil {
			t.Error(err)
		}
	}()
	meta, ok, err := reopened.GetTargetMeta(ctx, "2001:0db8::1")
	if err != nil || !ok || meta.Name != "edge" || meta.IP != "2001:db8::1" {
		t.Fatalf("meta = %+v ok=%v err=%v", meta, ok, err)
	}
}

func TestClosedAndInvalid(t *testing.T) {
	ctx := context.Background()
	db, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	series := model.Series{Name: "latency"}
	if _, err := db.SeriesID(ctx, series); err == nil {
		t.Fatal("closed store accepted SeriesID")
	}
	db, err = Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := db.Close(); err != nil {
			t.Error(err)
		}
	}()
	if err := db.PutOutage(ctx, model.Outage{Start: time.Unix(0, 1).UTC()}); err == nil {
		t.Fatal("outage without a target was stored")
	}
	if err := db.PutOutage(ctx, model.Outage{
		Target: "pi",
		Start:  time.Unix(0, 10).UTC(),
		End:    time.Unix(0, 1).UTC(),
	}); err == nil {
		t.Fatal("outage that ends before it starts was stored")
	}
	if err := db.AppendSamples(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := db.QueryRollup(ctx, series, time.Time{}, time.Time{}, time.Minute); err == nil {
		t.Fatal("bad rollup width was accepted")
	}
}

func TestOpenRejectsEmptyPath(t *testing.T) {
	if _, err := Open(""); err == nil {
		t.Fatal("empty path opened")
	}
	if _, err := OpenFS(nil, "barnacle"); err == nil {
		t.Fatal("nil filesystem opened")
	}
}

func TestOpenCreatesPrivateDir(t *testing.T) {
	t.Run("store: Open creates the data directory mode 0700", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "store")
		db, err := Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := db.Close(); err != nil {
				t.Error(err)
			}
		})
		info, err := os.Stat(dir)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o700 {
			t.Fatalf("mode %o", info.Mode().Perm())
		}
	})
}

func TestCrashRestart(t *testing.T) {
	t.Run("store: close without a clean shutdown, then Open, returns the last synced batch", func(t *testing.T) {
		ctx := context.Background()
		mem := vfs.NewCrashableMem()
		db, err := OpenFS(mem, "barnacle")
		if err != nil {
			t.Fatal(err)
		}
		series := model.Series{Name: "latency", Labels: []model.Label{{Name: "host", Value: "pi"}}}
		syncedAt := time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)
		lostAt := syncedAt.Add(time.Minute)
		if err := db.appendSamples(ctx, []model.Sample{{
			Series: series, Time: syncedAt, Value: 1,
		}}, true); err != nil {
			t.Fatal(err)
		}
		if err := db.appendSamples(ctx, []model.Sample{{
			Series: series, Time: lostAt, Value: 2,
		}}, false); err != nil {
			t.Fatal(err)
		}
		// The clone is the filesystem as of the last fsync. Closing the
		// original afterwards cannot change it, and does not write a clean
		// shutdown into the clone.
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
		got, err := reopened.QuerySamples(ctx, series, time.Time{}, time.Time{})
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != 1 || !got[0].Time.Equal(syncedAt) || got[0].Value != 1 {
			t.Fatalf("recovered %+v", got)
		}
	})
}

func TestQueryRangeExcludesOutside(t *testing.T) {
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
	series := model.Series{Name: "latency", Labels: []model.Label{{Name: "host", Value: "pi"}}}
	// 16:30 and 17:45 share the 16:00 chunk with the in-range points.
	// 14:00 and 19:00 are the chunks on either side.
	at := func(hour, min int) time.Time {
		return time.Date(2026, 12, 10, hour, min, 0, 0, time.UTC)
	}
	start, end := at(17, 0), at(17, 40)
	if chunkStart(at(16, 30).UnixNano()) != chunkStart(start.UnixNano()) ||
		chunkStart(at(17, 45).UnixNano()) != chunkStart(start.UnixNano()) ||
		chunkStart(at(14, 0).UnixNano()) == chunkStart(start.UnixNano()) ||
		chunkStart(at(19, 0).UnixNano()) == chunkStart(end.UnixNano()) {
		t.Fatal("sample times do not straddle the chunk that holds the range")
	}
	samples := []model.Sample{
		{Series: series, Time: at(14, 0), Value: 1},
		{Series: series, Time: at(16, 30), Value: 2},
		{Series: series, Time: at(17, 0), Value: 3},
		{Series: series, Time: at(17, 12), Value: 4},
		{Series: series, Time: at(17, 30), Value: 5},
		{Series: series, Time: at(17, 40), Value: 6},
		{Series: series, Time: at(17, 45), Value: 7},
		{Series: series, Time: at(19, 0), Value: 8},
	}
	if err := db.AppendSamples(ctx, samples); err != nil {
		t.Fatal(err)
	}
	got, err := db.QuerySamples(ctx, series, start, end)
	if err != nil {
		t.Fatal(err)
	}
	want := []float64{3, 4, 5}
	if len(got) != len(want) {
		t.Fatalf("samples = %+v", got)
	}
	for i, value := range want {
		if !got[i].Time.Equal(samples[i+2].Time) || got[i].Value != value {
			t.Fatalf("sample %d = {%s %v}", i, got[i].Time, got[i].Value)
		}
	}
	openEnded, err := db.QuerySamples(ctx, series, start, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if len(openEnded) != 6 || !openEnded[0].Time.Equal(start) || !openEnded[5].Time.Equal(at(19, 0)) {
		t.Fatalf("open end = %+v", openEnded)
	}
	rolls, err := db.QueryRollup(ctx, series, at(17, 13), at(17, 32), storage.Rollup5m)
	if err != nil {
		t.Fatal(err)
	}
	if len(rolls) != 2 {
		t.Fatalf("rollups = %+v", rolls)
	}
	if !rolls[0].Start.Equal(at(17, 10)) || rolls[0].Count != 1 || rolls[0].Min != 4 || !rolls[1].Start.Equal(at(17, 30)) || rolls[1].Count != 1 || rolls[1].Min != 5 {
		t.Fatalf("rollups = %+v", rolls)
	}
	if err := db.AppendLogs(ctx, []model.LogEvent{
		{Time: at(16, 0), Host: "pi", Severity: 3, Message: "old"},
		{Time: start, Host: "pi", Severity: 3, Message: "start"},
		{Time: at(17, 20), Host: "pi", Severity: 3, Message: "mid"},
		{Time: end, Host: "pi", Severity: 3, Message: "end"},
		{Time: at(18, 0), Host: "pi", Severity: 3, Message: "new"},
	}); err != nil {
		t.Fatal(err)
	}
	logs, err := db.ListLogs(ctx, start, end)
	if err != nil {
		t.Fatal(err)
	}
	if len(logs) != 2 || logs[0].Message != "start" || logs[1].Message != "mid" {
		t.Fatalf("logs = %+v", logs)
	}
}

func TestLatestAndEarliestSampleReadOneChunk(t *testing.T) {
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
	base := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, n := range []int{2, 400} {
		series := model.Series{Name: model.MetricTargetIP, Labels: []model.Label{
			{Name: model.LabelTarget, Value: "gw"},
			{Name: model.LabelIP, Value: "192.0.2." + strconv.Itoa(n)},
		}}
		samples := make([]model.Sample, n)
		for i := 0; i < n; i++ {
			samples[i] = model.Sample{
				Series: series,
				Time:   base.Add(time.Duration(i) * chunkDuration),
				Value:  float64(i),
			}
		}
		if err := db.AppendSamples(ctx, samples); err != nil {
			t.Fatal(err)
		}
		db.mu.Lock()
		id, _, found, err := db.lookupSeries(series)
		if err != nil || !found {
			db.mu.Unlock()
			t.Fatalf("series: found %v err %v", found, err)
		}
		pt, ok, chunks, err := db.latestPoint(id, time.Time{})
		db.mu.Unlock()
		if err != nil {
			t.Fatal(err)
		}
		if !ok || pt.v != float64(n-1) {
			t.Fatalf("n=%d point %+v ok %v", n, pt, ok)
		}
		if chunks > 2 {
			t.Fatalf("n=%d decoded %d chunks; latest-point read scaled with history", n, chunks)
		}

		end := samples[n-1].Time
		db.mu.Lock()
		pt, ok, chunks, err = db.latestPoint(id, end)
		db.mu.Unlock()
		if err != nil {
			t.Fatal(err)
		}
		if !ok || pt.v != float64(n-2) || pt.t != samples[n-2].Time.UnixNano() {
			t.Fatalf("n=%d bounded point %+v ok %v", n, pt, ok)
		}
		if chunks > 2 {
			t.Fatalf("n=%d bounded read decoded %d chunks", n, chunks)
		}

		db.mu.Lock()
		pt, ok, chunks, err = db.earliestPoint(id)
		db.mu.Unlock()
		if err != nil {
			t.Fatal(err)
		}
		if !ok || pt.v != 0 || pt.t != samples[0].Time.UnixNano() {
			t.Fatalf("n=%d earliest point %+v ok %v", n, pt, ok)
		}
		if chunks > 2 {
			t.Fatalf("n=%d decoded %d chunks; earliest-point read scaled with history", n, chunks)
		}
	}
}

func TestTrapIndexBackfill(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	db, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	when := time.Date(2026, 12, 10, 18, 0, 0, 0, time.UTC)
	if err := db.AppendTraps(ctx, []model.TrapEvent{
		{Time: when, Source: "192.0.2.1", OID: "1.3.6.1.6.3.1.1.5.3", Name: "linkDown"},
		{Time: when.Add(time.Minute), Source: "198.51.100.20", OID: "1.3.6.1.6.3.1.1.5.1", Name: "coldStart"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	// Simulate a v0.3.0 development directory written before the source
	// index: keep the schema marker and the time-ordered traps, and drop
	// the index keys and the trapIndex marker.
	raw, err := pebble.Open(dir, options(vfs.Default))
	if err != nil {
		t.Fatal(err)
	}
	iter, err := raw.NewIter(&pebble.IterOptions{
		LowerBound: []byte{prefixTrapIdx},
		UpperBound: prefixSuccessor([]byte{prefixTrapIdx}),
	})
	if err != nil {
		t.Fatal(err)
	}
	var doomed [][]byte
	for valid := iter.First(); valid; valid = iter.Next() {
		doomed = append(doomed, append([]byte(nil), iter.Key()...))
	}
	if err := iter.Close(); err != nil {
		t.Fatal(err)
	}
	for _, key := range doomed {
		if err := raw.Delete(key, pebble.Sync); err != nil {
			t.Fatal(err)
		}
	}
	if err := raw.Delete(metaKey(metaTrapIndex), pebble.Sync); err != nil {
		t.Fatal(err)
	}
	if err := raw.Close(); err != nil {
		t.Fatal(err)
	}

	reopened, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := reopened.Close(); err != nil {
			t.Error(err)
		}
	}()
	got, err := reopened.QueryTrapsBySource(ctx, "192.0.2.1", time.Time{}, time.Time{}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Name != "linkDown" {
		t.Fatalf("backfill = %+v", got)
	}
	other, err := reopened.QueryTrapsBySource(ctx, "198.51.100.20", time.Time{}, time.Time{}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(other) != 1 || other[0].Name != "coldStart" {
		t.Fatalf("other backfill = %+v", other)
	}
}
