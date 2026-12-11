// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package pebble

import (
	"bytes"
	"encoding/binary"
	"math"
	"testing"

	"github.com/seanmcadam/barnacle/internal/model"
)

func FuzzChunk(f *testing.F) {
	seed, err := encodeChunk([]point{{t: 1, v: 1}, {t: 2, v: 1}, {t: 1 << 32, v: math.NaN()}})
	if err != nil {
		f.Fatal(err)
	}
	f.Add(seed)
	f.Add([]byte(nil))
	f.Add([]byte(chunkMagic))
	f.Add([]byte("BG1\x00"))

	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = decodeChunk(data)
		points := canonicalizePoints(pointsFromFuzz(data))
		enc, err := encodeChunk(points)
		if err != nil {
			t.Fatal(err)
		}
		got, err := decodeChunk(enc)
		if err != nil {
			t.Fatalf("decode: %v", err)
		}
		if !samePoints(points, got) {
			t.Fatalf("round trip %d points", len(points))
		}
		again, err := encodeChunk(points)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(enc, again) {
			t.Fatal("encode is not deterministic")
		}
	})
}

func pointsFromFuzz(data []byte) []point {
	n := len(data) / 16
	if n > 32 {
		n = 32
	}
	points := make([]point, 0, n)
	for i := 0; i < n; i++ {
		off := i * 16
		points = append(points, point{
			t: int64(binary.BigEndian.Uint64(data[off : off+8])),
			v: math.Float64frombits(binary.BigEndian.Uint64(data[off+8 : off+16])),
		})
	}
	return points
}

func FuzzSeriesKey(f *testing.F) {
	f.Add("latency", "host", "pi", "if", "eth0")
	f.Add("", "", "", "", "")
	f.Add("n", "a|b", "c", "a", "b|c")
	f.Add("name", "h", "a\x00b", "h", "a")

	f.Fuzz(func(t *testing.T, name, n1, v1, n2, v2 string) {
		series := model.Series{Name: name, Labels: []model.Label{
			{Name: n1, Value: v1},
			{Name: n2, Value: v2},
		}}
		key, err := seriesIndexKey(series)
		if err != nil {
			return
		}
		got, err := parseSeriesIndexKey(key)
		if err != nil {
			t.Fatal(err)
		}
		if !model.SameSeries(series, got) {
			t.Fatalf("parsed %+v", got)
		}
		swapped := model.Series{Name: name, Labels: []model.Label{
			{Name: n2, Value: v2},
			{Name: n1, Value: v1},
		}}
		other, err := seriesIndexKey(swapped)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(key, other) {
			t.Fatal("label order changed the key")
		}
		_, _ = parseSeriesIndexKey([]byte(name + n1 + v1 + n2 + v2))
	})
}

func FuzzSampleKey(f *testing.F) {
	f.Add(uint64(1), int64(0))
	f.Add(uint64(math.MaxUint64), int64(math.MinInt64))
	f.Add(uint64(0), int64(math.MaxInt64))

	f.Fuzz(func(t *testing.T, id uint64, start int64) {
		key := sampleKey(id, start)
		gotID, gotStart, err := parseSampleKey(key)
		if err != nil {
			t.Fatal(err)
		}
		if gotID != id || gotStart != start {
			t.Fatalf("id %d start %d", gotID, gotStart)
		}
		if start < math.MaxInt64 && bytes.Compare(key, sampleKey(id, start+1)) >= 0 {
			t.Fatal("sample keys are not time-ordered")
		}
		_, _, _ = parseSampleKey(key[:len(key)-1])
	})
}

func FuzzLogKey(f *testing.F) {
	f.Add("pi", int32(3), int64(1), uint64(1))
	f.Add("", int32(0), int64(math.MinInt64), uint64(0))
	f.Add("host|x", int32(-1), int64(math.MaxInt64), uint64(math.MaxUint64))

	f.Fuzz(func(t *testing.T, host string, severity int32, ts int64, seq uint64) {
		key, err := logIndexKey(host, severity, ts, seq)
		if err != nil {
			return
		}
		gotHost, gotSev, gotTS, gotSeq, err := parseLogIndexKey(key)
		if err != nil {
			t.Fatal(err)
		}
		if gotHost != host || gotSev != severity || gotTS != ts || gotSeq != seq {
			t.Fatalf("parsed host=%q sev=%d ts=%d seq=%d", gotHost, gotSev, gotTS, gotSeq)
		}
		primary := logKey(ts, seq)
		pts, pseq, err := parseLogKey(primary)
		if err != nil || pts != ts || pseq != seq {
			t.Fatalf("primary ts=%d seq=%d err=%v", pts, pseq, err)
		}
		if ts < math.MaxInt64 && bytes.Compare(primary, logKey(ts+1, 0)) >= 0 {
			t.Fatal("log keys are not time-ordered")
		}
		_, _, _, _, _ = parseLogIndexKey([]byte(host))
	})
}
