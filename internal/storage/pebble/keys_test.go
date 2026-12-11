// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package pebble

import (
	"bytes"
	"math"
	"testing"
	"time"

	"github.com/seanmcadam/barnacle/internal/model"
)

func TestSeriesKeyRoundTrip(t *testing.T) {
	series := model.Series{Name: "latency", Labels: []model.Label{
		{Name: "host", Value: "pi"},
		{Name: "if", Value: "eth0"},
	}}
	reordered := model.Series{Name: "latency", Labels: []model.Label{
		{Name: "if", Value: "eth0"},
		{Name: "host", Value: "pi"},
	}}
	key, err := seriesIndexKey(series)
	if err != nil {
		t.Fatal(err)
	}
	other, err := seriesIndexKey(reordered)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(key, other) {
		t.Fatal("label order changed the key")
	}
	got, err := parseSeriesIndexKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if !model.SameSeries(series, got) {
		t.Fatalf("parsed = %+v", got)
	}
	piped := model.Series{Name: "n", Labels: []model.Label{{Name: "a|b", Value: "c"}}}
	split := model.Series{Name: "n", Labels: []model.Label{{Name: "a", Value: "b|c"}}}
	pk, err := seriesIndexKey(piped)
	if err != nil {
		t.Fatal(err)
	}
	sk, err := seriesIndexKey(split)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(pk, sk) {
		t.Fatal("separator in a label aliased two series")
	}
}

func TestSampleKeyOrder(t *testing.T) {
	id := uint64(7)
	earlier := sampleKey(id, -1)
	zero := sampleKey(id, 0)
	later := sampleKey(id, 1)
	if bytes.Compare(earlier, zero) >= 0 || bytes.Compare(zero, later) >= 0 {
		t.Fatal("sample keys are not time-ordered")
	}
	gotID, gotTS, err := parseSampleKey(later)
	if err != nil {
		t.Fatal(err)
	}
	if gotID != id || gotTS != 1 {
		t.Fatalf("parsed id=%d ts=%d", gotID, gotTS)
	}
	minKey := sampleKey(id, math.MinInt64)
	maxKey := sampleKey(id, math.MaxInt64)
	if bytes.Compare(minKey, earlier) >= 0 || bytes.Compare(later, maxKey) >= 0 {
		t.Fatal("int64 extremes are out of order")
	}
}

func TestLogKeyRoundTrip(t *testing.T) {
	key, err := logIndexKey("pi|edge", 3, -5, 9)
	if err != nil {
		t.Fatal(err)
	}
	host, sev, ts, seq, err := parseLogIndexKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if host != "pi|edge" || sev != 3 || ts != -5 || seq != 9 {
		t.Fatalf("parsed host=%q sev=%d ts=%d seq=%d", host, sev, ts, seq)
	}
	low := logKey(-1, 2)
	high := logKey(1, 0)
	if bytes.Compare(low, high) >= 0 {
		t.Fatal("log keys are not time-ordered")
	}
}

func TestAlignDown(t *testing.T) {
	width := int64(5 * 60 * 1_000_000_000)
	if got := alignDown(0, width); got != 0 {
		t.Fatalf("0 -> %d", got)
	}
	if got := alignDown(width+1, width); got != width {
		t.Fatalf("width+1 -> %d", got)
	}
	if got := alignDown(-1, width); got != -width {
		t.Fatalf("-1 -> %d", got)
	}
	if got := alignDown(-width, width); got != -width {
		t.Fatalf("-width -> %d", got)
	}
}

func TestValueCodecs(t *testing.T) {
	min, max, sum, count, err := decodeRollup(encodeRollup(1, 3, 6, 3))
	if err != nil || min != 1 || max != 3 || sum != 6 || count != 3 {
		t.Fatalf("rollup %v %v %v %d %v", min, max, sum, count, err)
	}
	logValue, err := encodeLog(model.LogEvent{Host: "pi", Facility: 1, Severity: 3, Message: "up"})
	if err != nil {
		t.Fatal(err)
	}
	when := instant(10)
	got, err := decodeLog(logValue, when)
	if err != nil || got.Host != "pi" || got.Message != "up" || !got.Time.Equal(when) {
		t.Fatalf("log %+v %v", got, err)
	}
	end, err := decodeOutageEnd(encodeOutageEnd(when))
	if err != nil || !end.Equal(when) {
		t.Fatalf("end %+v %v", end, err)
	}
	open, err := decodeOutageEnd(encodeOutageEnd(time.Time{}))
	if err != nil || !open.IsZero() {
		t.Fatalf("open end %+v %v", open, err)
	}
}
