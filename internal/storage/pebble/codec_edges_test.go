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
	"encoding/binary"
	"errors"
	"math"
	"testing"
	"time"

	"github.com/cockroachdb/pebble/v2"
	"github.com/seanmcadam/barnacle/internal/model"
	"github.com/seanmcadam/barnacle/internal/storage"
)

func TestDODBitWidthsRoundTrip(t *testing.T) {
	cases := []struct {
		name string
		dod  int64
	}{
		{name: "zero", dod: 0},
		{name: "7-bit min", dod: -63},
		{name: "7-bit max", dod: 64},
		{name: "9-bit min", dod: -255},
		{name: "9-bit max", dod: 256},
		{name: "9-bit below 7", dod: -64},
		{name: "9-bit above 7", dod: 65},
		{name: "12-bit min", dod: -2047},
		{name: "12-bit max", dod: 2048},
		{name: "12-bit below 9", dod: -256},
		{name: "12-bit above 9", dod: 257},
		{name: "64-bit below 12", dod: -2048},
		{name: "64-bit above 12", dod: 2049},
		{name: "64-bit large", dod: 1 << 40},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			points := pointsForDOD(tc.dod)
			enc, err := encodeChunk(points)
			if err != nil {
				t.Fatal(err)
			}
			got, err := decodeChunk(enc)
			if err != nil {
				t.Fatal(err)
			}
			if !samePoints(got, points) {
				t.Fatalf("got %#v", got)
			}

			var w bitWriter
			if err := writeDOD(&w, tc.dod); err != nil {
				t.Fatal(err)
			}
			r := bitReader{buf: w.bytes()}
			dod, err := readDOD(&r)
			if err != nil {
				t.Fatal(err)
			}
			if dod != tc.dod {
				t.Fatalf("dod = %d, want %d", dod, tc.dod)
			}
		})
	}
}

func TestTruncatedDODAtEachWidth(t *testing.T) {
	cases := []struct {
		name    string
		prefix  string
		need    int
		payload int
	}{
		{name: "7-bit", prefix: "10", need: 7, payload: 1},
		{name: "9-bit", prefix: "110", need: 9, payload: 1},
		{name: "12-bit", prefix: "1110", need: 12, payload: 1},
		{name: "64-bit", prefix: "1111", need: 64, payload: 8},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for avail := 0; avail < tc.need; avail++ {
				r := readerExactBits(tc.prefix + zeros(avail))
				if _, err := readDOD(&r); err == nil {
					t.Fatalf("truncated %s DOD with %d payload bits decoded", tc.name, avail)
				}
			}
			enc := chunkPayload(t, 2, point{t: 1, v: 1}, make([]byte, tc.payload))
			if _, err := decodeChunk(enc); err == nil {
				t.Fatalf("chunk with truncated %s DOD decoded", tc.name)
			}
		})
	}

	r := readerExactBits("1")
	if _, err := readDOD(&r); err == nil {
		t.Fatal("DOD with a missing second control bit decoded")
	}
	r = readerExactBits("11")
	if _, err := readDOD(&r); err == nil {
		t.Fatal("DOD with a missing third control bit decoded")
	}
	r = readerExactBits("111")
	if _, err := readDOD(&r); err == nil {
		t.Fatal("DOD with a missing fourth control bit decoded")
	}
}

func TestXORLeadingZeroClampAndReuse(t *testing.T) {
	// xor=1 has 63 leading zeros. The encoder stores at most 31.
	points := []point{
		{t: 1, v: math.Float64frombits(0)},
		{t: 2, v: math.Float64frombits(1)},
		{t: 3, v: math.Float64frombits(3)},
	}
	enc, err := encodeChunk(points)
	if err != nil {
		t.Fatal(err)
	}
	got, err := decodeChunk(enc)
	if err != nil {
		t.Fatal(err)
	}
	if !samePoints(got, points) {
		t.Fatalf("clamped xor = %#v", got)
	}

	var w bitWriter
	lead, trail := uint8(0xff), uint8(0)
	if err := writeXOR(&w, 1, &lead, &trail); err != nil {
		t.Fatal(err)
	}
	if lead != 31 {
		t.Fatalf("lead = %d, want 31", lead)
	}
	r := bitReader{buf: w.bytes()}
	lead, trail = 0xff, 0
	xor, err := readXOR(&r, &lead, &trail)
	if err != nil {
		t.Fatal(err)
	}
	if xor != 1 {
		t.Fatalf("xor = %d, want 1", xor)
	}

	lead, trail = 0xff, 0
	var reuse bitWriter
	if err := writeXOR(&reuse, 1, &lead, &trail); err != nil {
		t.Fatal(err)
	}
	if err := writeXOR(&reuse, 2, &lead, &trail); err != nil {
		t.Fatal(err)
	}
	r = bitReader{buf: reuse.bytes()}
	lead, trail = 0xff, 0
	first, err := readXOR(&r, &lead, &trail)
	if err != nil {
		t.Fatal(err)
	}
	second, err := readXOR(&r, &lead, &trail)
	if err != nil {
		t.Fatal(err)
	}
	if first != 1 || second != 2 {
		t.Fatalf("reused xor = %d, %d", first, second)
	}
}

func TestTruncatedXOR(t *testing.T) {
	lead, trail := uint8(0xff), uint8(0)
	r := bitReader{}
	if _, err := readXOR(&r, &lead, &trail); err == nil {
		t.Fatal("empty XOR decoded")
	}

	r = readerExactBits("1")
	lead, trail = 0xff, 0
	if _, err := readXOR(&r, &lead, &trail); err == nil {
		t.Fatal("XOR with a missing control bit decoded")
	}

	r = readerExactBits("11")
	lead, trail = 0xff, 0
	if _, err := readXOR(&r, &lead, &trail); err == nil {
		t.Fatal("XOR with a truncated leading-zero field decoded")
	}

	r = readerExactBits("11" + "00000")
	lead, trail = 0xff, 0
	if _, err := readXOR(&r, &lead, &trail); err == nil {
		t.Fatal("XOR with a truncated width decoded")
	}

	// New window: lead=0, width=8, then only 3 body bits.
	r = readerExactBits("11" + "00000" + "001000" + "101")
	lead, trail = 0xff, 0
	if _, err := readXOR(&r, &lead, &trail); err == nil {
		t.Fatal("XOR with a truncated body decoded")
	}

	// Width 0 means 64 significant bits. Stop before the body.
	r = readerExactBits("11" + "00000" + "000000")
	lead, trail = 0xff, 0
	if _, err := readXOR(&r, &lead, &trail); err == nil {
		t.Fatal("XOR with a missing 64-bit body decoded")
	}

	// lead=31, width=63 => trailing zeros negative.
	r = readerExactBits("11" + "11111" + "111111")
	lead, trail = 0xff, 0
	if _, err := readXOR(&r, &lead, &trail); err == nil {
		t.Fatal("XOR with a negative trailing-zero count decoded")
	}

	r = readerExactBits("10")
	lead, trail = 4, 4
	if _, err := readXOR(&r, &lead, &trail); err == nil {
		t.Fatal("reused XOR with a truncated body decoded")
	}

	enc := chunkPayload(t, 2, point{t: 1, v: 1}, []byte{0x00})
	if _, err := decodeChunk(enc); err == nil {
		t.Fatal("chunk with a missing XOR control bit decoded")
	}
}

func TestDeleteExpiredIndexedEmptyAndCorruptKeys(t *testing.T) {
	db := openTestDB(t)
	db.mu.Lock()
	defer db.mu.Unlock()

	lower := []byte{prefixLog}
	for _, h := range []int64{math.MinInt64, 0, math.MaxInt64} {
		upper := keyTimeSeq(prefixLog, h, 0)
		if bytes.Compare(lower, upper) >= 0 {
			t.Fatalf("log range [%x, %x) is empty", lower, upper)
		}
	}

	called := false
	if err := db.deleteExpiredIndexed(prefixLog, math.MinInt64, func([]byte, []byte) ([]byte, error) {
		called = true
		return nil, nil
	}); err != nil {
		t.Fatal(err)
	}
	if called {
		t.Fatal("empty expired-log range invoked the index callback")
	}

	if err := db.pdb.Set([]byte{prefixLog, 0x01}, []byte("x"), pebble.Sync); err != nil {
		t.Fatal(err)
	}
	err := db.deleteExpiredIndexed(prefixLog, 1, func(k, v []byte) ([]byte, error) {
		_, _, err := parseTimeSeq(prefixLog, k)
		return nil, err
	})
	if err == nil {
		t.Fatal("corrupt log key was accepted")
	}
}

func TestCorruptKeysDuringReadsAndRetain(t *testing.T) {
	ctx := context.Background()
	when := time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)

	t.Run("query logs index key", func(t *testing.T) {
		db := openTestDB(t)
		if err := db.AppendLogs(ctx, []model.LogEvent{{Time: when, Host: "pi", Severity: 3, Message: "x"}}); err != nil {
			t.Fatal(err)
		}
		prefix, err := logIndexPrefix("pi", 3)
		if err != nil {
			t.Fatal(err)
		}
		db.mu.Lock()
		err = db.pdb.Set(append(append([]byte(nil), prefix...), 0x01), []byte("x"), pebble.Sync)
		db.mu.Unlock()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.QueryLogs(ctx, "pi", 3, time.Time{}, time.Time{}); err == nil {
			t.Fatal("corrupt log index key was queried")
		}
	})

	t.Run("retain log primary key", func(t *testing.T) {
		db := openTestDB(t)
		if err := db.AppendLogs(ctx, []model.LogEvent{{Time: when, Host: "pi", Severity: 3, Message: "x"}}); err != nil {
			t.Fatal(err)
		}
		db.mu.Lock()
		err := db.pdb.Set([]byte{prefixLog, 0x01}, []byte("x"), pebble.Sync)
		db.mu.Unlock()
		if err != nil {
			t.Fatal(err)
		}
		if err := db.Retain(ctx, when.Add(time.Hour), when.Add(time.Hour)); err == nil {
			t.Fatal("retain accepted a corrupt log key")
		}
	})

	t.Run("list logs primary key", func(t *testing.T) {
		db := openTestDB(t)
		if err := db.AppendLogs(ctx, []model.LogEvent{{Time: when, Host: "pi", Severity: 3, Message: "x"}}); err != nil {
			t.Fatal(err)
		}
		db.mu.Lock()
		err := db.pdb.Set([]byte{prefixLog, 0x01}, []byte("x"), pebble.Sync)
		db.mu.Unlock()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.ListLogsTail(ctx, time.Time{}, time.Time{}, 0); err == nil {
			t.Fatal("corrupt log key was listed")
		}
		if err := db.ScanLogs(ctx, time.Time{}, time.Time{}, func(model.LogEvent) error { return nil }); err == nil {
			t.Fatal("corrupt log key was scanned")
		}
	})

	t.Run("trap source index key", func(t *testing.T) {
		db := openTestDB(t)
		if err := db.AppendTraps(ctx, []model.TrapEvent{{Time: when, Source: "192.0.2.1", OID: "1", Name: "n"}}); err != nil {
			t.Fatal(err)
		}
		prefix, err := trapIndexPrefix("192.0.2.1")
		if err != nil {
			t.Fatal(err)
		}
		db.mu.Lock()
		err = db.pdb.Set(append(append([]byte(nil), prefix...), 0x01), []byte("x"), pebble.Sync)
		db.mu.Unlock()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.QueryTrapsBySource(ctx, "192.0.2.1", time.Time{}, time.Time{}, 0); err == nil {
			t.Fatal("corrupt trap index key was queried")
		}
	})

	t.Run("retain trap primary key", func(t *testing.T) {
		db := openTestDB(t)
		if err := db.AppendTraps(ctx, []model.TrapEvent{{Time: when, Source: "192.0.2.1", OID: "1"}}); err != nil {
			t.Fatal(err)
		}
		db.mu.Lock()
		err := db.pdb.Set([]byte{prefixTrap, 0x01}, []byte("x"), pebble.Sync)
		db.mu.Unlock()
		if err != nil {
			t.Fatal(err)
		}
		if err := db.Retain(ctx, when.Add(time.Hour), when.Add(time.Hour)); err == nil {
			t.Fatal("retain accepted a corrupt trap key")
		}
	})

	t.Run("series reverse key", func(t *testing.T) {
		db := openTestDB(t)
		series := model.Series{Name: "latency"}
		if err := db.AppendSamples(ctx, []model.Sample{{Series: series, Time: when, Value: 1}}); err != nil {
			t.Fatal(err)
		}
		db.mu.Lock()
		err := db.pdb.Set([]byte{prefixSeriesID, 0x01}, []byte("x"), pebble.Sync)
		db.mu.Unlock()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.ListSeries(ctx); err == nil {
			t.Fatal("corrupt series reverse key was listed")
		}
		if err := db.Retain(ctx, when.Add(time.Hour), when.Add(time.Hour)); err == nil {
			t.Fatal("retain accepted a corrupt series reverse key")
		}
	})

	t.Run("outage key", func(t *testing.T) {
		db := openTestDB(t)
		if err := db.PutOutage(ctx, model.Outage{Target: "pi", Start: when, End: when.Add(time.Minute)}); err != nil {
			t.Fatal(err)
		}
		prefix, err := outagePrefix("pi", "")
		if err != nil {
			t.Fatal(err)
		}
		db.mu.Lock()
		err = db.pdb.Set(append(append([]byte(nil), prefix...), 0x01), encodeOutageEnd(when.Add(time.Minute)), pebble.Sync)
		db.mu.Unlock()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.ListOutages(ctx, "pi"); err == nil {
			t.Fatal("corrupt outage key was listed")
		}
	})

	t.Run("blob key", func(t *testing.T) {
		db := openTestDB(t)
		if err := db.PutBlob(ctx, model.Blob{Target: "dish", Kind: "map", Time: when, Data: []byte("x")}); err != nil {
			t.Fatal(err)
		}
		prefix, err := blobPrefix("dish", "map")
		if err != nil {
			t.Fatal(err)
		}
		db.mu.Lock()
		key, err := blobKey("dish", "map", when.UnixNano())
		if err == nil {
			err = db.pdb.Delete(key, pebble.Sync)
		}
		if err == nil {
			err = db.pdb.Set(append(append([]byte(nil), prefix...), 0x01), []byte("x"), pebble.Sync)
		}
		db.mu.Unlock()
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := db.LatestBlob(ctx, "dish", "map"); err == nil {
			t.Fatal("corrupt blob key was read")
		}
	})

	t.Run("rollup key", func(t *testing.T) {
		db := openTestDB(t)
		series := model.Series{Name: "latency"}
		if err := db.AppendSamples(ctx, []model.Sample{{Series: series, Time: when, Value: 1}}); err != nil {
			t.Fatal(err)
		}
		id := mustSeriesID(t, db, series)
		db.mu.Lock()
		err := db.pdb.Set(append(idPrefix(prefixRollup5m, uint64(id)), 0x01), encodeRollup(1, 1, 1, 1), pebble.Sync)
		db.mu.Unlock()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.QueryRollup(ctx, series, time.Time{}, time.Time{}, storage.Rollup5m); err == nil {
			t.Fatal("corrupt rollup key was queried")
		}
	})
}

func TestEnsureTrapIndexCorruptPrimaryKey(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	when := time.Date(2026, 12, 10, 18, 0, 0, 0, time.UTC)
	if err := db.AppendTraps(ctx, []model.TrapEvent{{Time: when, Source: "192.0.2.1", OID: "1"}}); err != nil {
		t.Fatal(err)
	}
	db.mu.Lock()
	err := db.pdb.Delete(metaKey(metaTrapIndex), pebble.Sync)
	if err == nil {
		err = db.pdb.Set([]byte{prefixTrap, 0x01}, []byte("x"), pebble.Sync)
	}
	db.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if err := db.ensureTrapIndex(); err == nil {
		t.Fatal("trap index rebuilt from a corrupt trap key")
	}
}

func TestEmptySeriesLatestAndEarliest(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	series := model.Series{Name: "latency"}
	if _, err := db.SeriesID(ctx, series); err != nil {
		t.Fatal(err)
	}
	_, ok, err := db.LatestSample(ctx, series, time.Time{})
	if err != nil || ok {
		t.Fatalf("empty latest ok=%v err=%v", ok, err)
	}
	_, ok, err = db.EarliestSample(ctx, series)
	if err != nil || ok {
		t.Fatalf("empty earliest ok=%v err=%v", ok, err)
	}

	when := time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)
	if err := db.AppendSamples(ctx, []model.Sample{{Series: series, Time: when, Value: 1}}); err != nil {
		t.Fatal(err)
	}
	_, ok, err = db.LatestSample(ctx, series, when)
	if err != nil || ok {
		t.Fatalf("latest before the only sample ok=%v err=%v", ok, err)
	}
}

func TestListSeriesShorterLabelListSortsFirst(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	series := []model.Series{
		{Name: "latency", Labels: []model.Label{{Name: "host", Value: "pi"}, {Name: "zone", Value: "a"}}},
		{Name: "latency"},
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
	if len(got) != 4 || len(got[0].Labels) != 0 || len(got[1].Labels) != 1 || got[1].Labels[0].Name != "host" || len(got[2].Labels) != 2 {
		t.Fatalf("listed = %+v", got)
	}
}

func TestOrphanLogIndexBatches(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	keep := time.Date(2026, 12, 10, 18, 0, 0, 0, time.UTC)
	old := keep.Add(-time.Hour)
	if err := db.AppendLogs(ctx, []model.LogEvent{{Time: keep, Host: "pi", Severity: 3, Message: "keep"}}); err != nil {
		t.Fatal(err)
	}
	val, err := encodeLog(model.LogEvent{Host: "pi", Severity: 3, Message: "orphan"})
	if err != nil {
		t.Fatal(err)
	}
	db.mu.Lock()
	for i := 0; i < logIndexDeleteBatch+3; i++ {
		key, err := logIndexKey("pi", 3, old.UnixNano(), uint64(1000+i))
		if err != nil {
			db.mu.Unlock()
			t.Fatal(err)
		}
		if err := db.pdb.Set(key, val, pebble.Sync); err != nil {
			db.mu.Unlock()
			t.Fatal(err)
		}
	}
	db.mu.Unlock()
	if err := db.Retain(ctx, keep, keep); err != nil {
		t.Fatal(err)
	}
	got, err := db.QueryLogs(ctx, "pi", 3, time.Time{}, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Message != "keep" {
		t.Fatalf("logs after orphan batches = %+v", got)
	}
}

func TestAppendAndRetainHookErrors(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	series := model.Series{Name: "latency"}
	when := time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)
	if err := db.AppendSamples(ctx, []model.Sample{{Series: series, Time: when, Value: 1}}); err != nil {
		t.Fatal(err)
	}

	iterErr := errors.New("iter failed")
	db.iterErr = iterErr
	if err := db.AppendSamples(ctx, []model.Sample{{Series: series, Time: when.Add(time.Second), Value: 2}}); !errors.Is(err, iterErr) {
		t.Fatalf("AppendSamples iter: %v", err)
	}
	db.iterErr = nil

	if err := db.AppendLogs(ctx, []model.LogEvent{{Time: when, Host: "pi", Severity: 3, Message: "old"}}); err != nil {
		t.Fatal(err)
	}
	commitErr := errors.New("commit failed")
	db.commitErr = commitErr
	if err := db.Retain(ctx, when.Add(time.Hour), when.Add(time.Hour)); !errors.Is(err, commitErr) {
		t.Fatalf("Retain expired logs commit: %v", err)
	}
	db.commitErr = nil

	readErr := errors.New("read failed")
	db.getErr = readErr
	if err := db.AppendAlerts(ctx, []model.Alert{{Time: when, Target: "pi", Name: "n"}}); !errors.Is(err, readErr) {
		t.Fatalf("AppendAlerts read: %v", err)
	}
	if err := db.AppendTraps(ctx, []model.TrapEvent{{Time: when, Source: "192.0.2.1", OID: "1"}}); !errors.Is(err, readErr) {
		t.Fatalf("AppendTraps read: %v", err)
	}
	db.getErr = nil

	db.mu.Lock()
	err := db.pdb.Delete(metaKey(metaTrapIndex), pebble.Sync)
	db.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	db.commitErr = commitErr
	if err := db.ensureTrapIndex(); !errors.Is(err, commitErr) {
		t.Fatalf("ensureTrapIndex commit: %v", err)
	}
	db.commitErr = nil

	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	if err := db.ensureTrapIndex(); err == nil {
		t.Fatal("ensureTrapIndex on a closed store succeeded")
	}
}

func TestOrphanLogIndexCommitError(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	keep := time.Date(2026, 12, 10, 18, 0, 0, 0, time.UTC)
	old := keep.Add(-time.Hour)
	if err := db.AppendLogs(ctx, []model.LogEvent{{Time: keep, Host: "pi", Severity: 3, Message: "keep"}}); err != nil {
		t.Fatal(err)
	}
	val, err := encodeLog(model.LogEvent{Host: "pi", Severity: 3, Message: "orphan"})
	if err != nil {
		t.Fatal(err)
	}
	key, err := logIndexKey("pi", 3, old.UnixNano(), 99)
	if err != nil {
		t.Fatal(err)
	}
	db.mu.Lock()
	err = db.pdb.Set(key, val, pebble.Sync)
	db.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	commitErr := errors.New("commit failed")
	db.commitErr = commitErr
	if err := db.Retain(ctx, keep, keep); !errors.Is(err, commitErr) {
		t.Fatalf("orphan index commit: %v", err)
	}
}

func TestEnsureSchemaEmptyIterError(t *testing.T) {
	db := openTestDB(t)
	db.mu.Lock()
	err := db.pdb.Delete(metaKey(metaSchema), pebble.Sync)
	db.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	iterErr := errors.New("iter failed")
	db.iterErr = iterErr
	if err := db.ensureSchema("barnacle", true); !errors.Is(err, iterErr) {
		t.Fatalf("ensureSchema empty: %v", err)
	}
}

func TestParseOutageKeyMissingIface(t *testing.T) {
	key, err := outagePrefix("pi", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := parseOutageKey(key[:len(key)-1]); err == nil {
		t.Fatal("outage key without an interface field parsed")
	}
	if _, _, err := parseOutageKey([]byte{prefixOutage}); err == nil {
		t.Fatal("outage key without an IP field parsed")
	}
}

func TestAppendSamplesCorruptExistingChunk(t *testing.T) {
	db := openTestDB(t)
	ctx := context.Background()
	series := model.Series{Name: "latency"}
	when := time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)
	if err := db.AppendSamples(ctx, []model.Sample{{Series: series, Time: when, Value: 1}}); err != nil {
		t.Fatal(err)
	}
	id := mustSeriesID(t, db, series)
	db.mu.Lock()
	err := db.pdb.Set(sampleKey(uint64(id), chunkStart(when.UnixNano())), []byte("nope"), pebble.Sync)
	db.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AppendSamples(ctx, []model.Sample{{Series: series, Time: when.Add(time.Second), Value: 2}}); err == nil {
		t.Fatal("append onto a corrupt chunk succeeded")
	}
}

func pointsForDOD(dod int64) []point {
	firstDelta := int64(10_000)
	secondDelta := firstDelta + dod
	if secondDelta <= 0 {
		firstDelta = -dod + 10
		secondDelta = 10
	}
	return []point{
		{t: 0, v: 1},
		{t: firstDelta, v: 2},
		{t: firstDelta + secondDelta, v: 3},
	}
}

func zeros(n int) string {
	if n <= 0 {
		return ""
	}
	b := make([]byte, n)
	for i := range b {
		b[i] = '0'
	}
	return string(b)
}

func readerExactBits(bitstr string) bitReader {
	if bitstr == "" {
		return bitReader{}
	}
	pad := (8 - (len(bitstr) % 8)) % 8
	var w bitWriter
	for i := 0; i < pad; i++ {
		w.writeBit(0)
	}
	for _, c := range bitstr {
		if c == '1' {
			w.writeBit(1)
		} else {
			w.writeBit(0)
		}
	}
	return bitReader{buf: w.bytes(), n: uint(pad)}
}

func chunkPayload(t *testing.T, n int, first point, payload []byte) []byte {
	t.Helper()
	buf := append([]byte{}, chunkMagic...)
	buf = binary.AppendUvarint(buf, uint64(n))
	var ts [8]byte
	binary.BigEndian.PutUint64(ts[:], uint64(first.t))
	buf = append(buf, ts[:]...)
	var vb [8]byte
	binary.BigEndian.PutUint64(vb[:], math.Float64bits(first.v))
	buf = append(buf, vb[:]...)
	return append(buf, payload...)
}
