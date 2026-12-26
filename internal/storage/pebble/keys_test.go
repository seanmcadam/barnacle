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

func TestOutageKeyRoundTrip(t *testing.T) {
	device, err := outageKey("2001:db8::1", 10)
	if err != nil {
		t.Fatal(err)
	}
	iface, err := outageKey(model.LinkTarget("2001:db8::1", "eth0"), 10)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(device, iface) {
		t.Fatal("IPv6 device outage collided with the interface outage")
	}
	got, start, err := parseOutageKey(device)
	if err != nil || got != "2001:db8::1" || start != 10 {
		t.Fatalf("device parsed %q %d %v", got, start, err)
	}
	got, start, err = parseOutageKey(iface)
	if err != nil || got != "2001:db8::1/eth0" || start != 10 {
		t.Fatalf("iface parsed %q %d %v", got, start, err)
	}
	slash, err := outageKey(model.LinkTarget("192.0.2.1", "GigabitEthernet1/0/1"), 11)
	if err != nil {
		t.Fatal(err)
	}
	got, start, err = parseOutageKey(slash)
	if err != nil || got != "192.0.2.1/GigabitEthernet1/0/1" || start != 11 {
		t.Fatalf("slash iface parsed %q %d %v", got, start, err)
	}
	prefix, err := outagePrefix("2001:db8::1", "")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(device, prefix) {
		t.Fatal("device key is outside its prefix")
	}
	if bytes.HasPrefix(iface, prefix) {
		t.Fatal("interface key matched the device prefix")
	}
	check, err := outageKey(model.CheckTarget("2001:db8::1", "https://example/a"), 10)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(check, device) || bytes.Equal(check, iface) {
		t.Fatal("check outage collided with a device or interface outage")
	}
	got, start, err = parseOutageKey(check)
	if err != nil || got != model.CheckTarget("2001:db8::1", "https://example/a") || start != 10 {
		t.Fatalf("check parsed %q %d %v", got, start, err)
	}
}

func TestTargetMetaKeyRoundTrip(t *testing.T) {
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
	if err := db.PutTargetMeta(ctx, model.TargetMeta{IP: "192.0.2.1", Name: "gateway"}); err != nil {
		t.Fatal(err)
	}
	meta, ok, err := db.GetTargetMeta(ctx, "192.0.2.1")
	if err != nil || !ok || meta.Name != "gateway" || meta.IP != "192.0.2.1" {
		t.Fatalf("meta %+v ok=%v err=%v", meta, ok, err)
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
