// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package pebble

import (
	"context"
	"testing"
	"time"

	"github.com/cockroachdb/pebble/v2/vfs"
	"github.com/seanmcadam/barnacle/internal/model"
)

// BenchmarkAppendSamples measures one scrape of a small home: eight series,
// one sample each, committed together. That is the write a Raspberry Pi
// does per interval. The disk sub-benchmark includes the WAL sync.
// go test does not run benchmarks. The long arm64 run is nightly.
func BenchmarkAppendSamples(b *testing.B) {
	b.Run("mem", func(b *testing.B) {
		benchAppend(b, func() (*DB, error) {
			return OpenFS(vfs.NewMem(), "barnacle")
		})
	})
	b.Run("disk", func(b *testing.B) {
		dir := b.TempDir()
		benchAppend(b, func() (*DB, error) {
			return Open(dir)
		})
	})
}

func benchAppend(b *testing.B, open func() (*DB, error)) {
	b.Helper()
	db, err := open()
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() {
		if err := db.Close(); err != nil {
			b.Error(err)
		}
	})
	names := []string{
		"uplink_latency_seconds",
		"uplink_loss_ratio",
		"if_in_octets",
		"if_out_octets",
		"if_in_errors",
		"if_out_errors",
		"cpu_ratio",
		"memory_bytes",
	}
	series := make([]model.Series, len(names))
	for i, name := range names {
		series[i] = model.Series{
			Name: name,
			Labels: []model.Label{
				{Name: "host", Value: "pi"},
				{Name: "target", Value: "edge"},
			},
		}
	}
	samples := make([]model.Sample, len(series))
	base := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	ctx := context.Background()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		ts := base.Add(time.Duration(i) * 30 * time.Second)
		for j := range samples {
			samples[j] = model.Sample{Series: series[j], Time: ts, Value: float64(j + 1)}
		}
		if err := db.AppendSamples(ctx, samples); err != nil {
			b.Fatal(err)
		}
	}
}
