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
	"strings"
	"testing"
	"time"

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
