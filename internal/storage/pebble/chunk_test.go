// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package pebble

import (
	"math"
	"testing"
	"time"
)

func TestChunkRoundTrip(t *testing.T) {
	cases := []struct {
		name   string
		points []point
	}{
		{name: "empty"},
		{name: "one", points: []point{{t: 0, v: 1}}},
		{name: "constant value", points: []point{{t: 0, v: 42}, {t: 30, v: 42}, {t: 60, v: 42}}},
		{name: "constant interval", points: []point{{t: 0, v: 1}, {t: 1000, v: 2}, {t: 2000, v: 3}}},
		{name: "shrinking interval", points: []point{{t: 0, v: 1}, {t: 10_000, v: 2}, {t: 10_100, v: 3}}},
		{name: "large gap", points: []point{{t: 0, v: 1}, {t: 1 << 40, v: -3}, {t: (1 << 40) + 10, v: 3}}},
		{name: "negative time", points: []point{{t: -5_000, v: 1}, {t: -1, v: 2}, {t: 0, v: 2}}},
		{
			name: "special floats",
			points: []point{
				{t: 1, v: math.Float64frombits(0x7ff8000000000001)},
				{t: 2, v: math.Inf(1)},
				{t: 3, v: math.Inf(-1)},
				{t: 4, v: 0},
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			enc, err := encodeChunk(tc.points)
			if err != nil {
				t.Fatal(err)
			}
			got, err := decodeChunk(enc)
			if err != nil {
				t.Fatal(err)
			}
			if !samePoints(tc.points, got) {
				t.Fatalf("got %#v", got)
			}
			again, err := encodeChunk(tc.points)
			if err != nil {
				t.Fatal(err)
			}
			if string(enc) != string(again) {
				t.Fatal("encode is not deterministic")
			}
		})
	}
}

func TestChunkCompressesRepeatedValues(t *testing.T) {
	points := make([]point, 100)
	step := int64((30 * time.Second) / time.Nanosecond)
	for i := range points {
		points[i] = point{t: int64(i) * step, v: 42}
	}
	enc, err := encodeChunk(points)
	if err != nil {
		t.Fatal(err)
	}
	if len(enc) >= 200 {
		t.Fatalf("encoded length %d, want a Gorilla chunk well under the raw size", len(enc))
	}
}

func TestChunkRejects(t *testing.T) {
	if _, err := encodeChunk([]point{{t: 2, v: 1}, {t: 1, v: 2}}); err == nil {
		t.Fatal("decreasing timestamps encoded")
	}
	if _, err := decodeChunk(nil); err == nil {
		t.Fatal("nil decoded")
	}
	if _, err := decodeChunk([]byte("nope")); err == nil {
		t.Fatal("bad magic decoded")
	}
	enc, err := encodeChunk([]point{{t: 1, v: 1}, {t: 2, v: 2}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := decodeChunk(enc[:len(enc)-1]); err == nil {
		t.Fatal("truncated chunk decoded")
	}
}

func TestMergePointsLastWins(t *testing.T) {
	got := mergePoints(
		[]point{{t: 1, v: 1}, {t: 3, v: 3}},
		[]point{{t: 2, v: 2}, {t: 1, v: 9}},
	)
	want := []point{{t: 1, v: 9}, {t: 2, v: 2}, {t: 3, v: 3}}
	if !samePoints(got, want) {
		t.Fatalf("got %#v", got)
	}
}

func samePoints(a, b []point) bool {
	if len(a) == 0 && len(b) == 0 {
		return true
	}
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].t != b[i].t || math.Float64bits(a[i].v) != math.Float64bits(b[i].v) {
			return false
		}
	}
	return true
}
