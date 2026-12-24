// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package starlink

import (
	"testing"
	"time"
)

func TestGPSTime(t *testing.T) {
	t.Run("non-positive timestamps are missing", func(t *testing.T) {
		if got := GPSTime(0); !got.IsZero() {
			t.Fatalf("GPSTime(0) = %s", got)
		}
		if got := GPSTime(-1); !got.IsZero() {
			t.Fatalf("GPSTime(-1) = %s", got)
		}
	})

	t.Run("GPS epoch plus leap seconds is 1980-01-05 23:59:42 UTC", func(t *testing.T) {
		got := GPSTime(1)
		want := time.Date(1980, 1, 5, 23, 59, 42, 1, time.UTC)
		if !got.Equal(want) {
			t.Fatalf("GPSTime(1) = %s, want %s", got, want)
		}
	})

	t.Run("a 2026 dish outage stays in 2026", func(t *testing.T) {
		// Live dish outage whose GPS nanoseconds, read as Unix time,
		// rendered as 2016 12 18 (Sun) 10:38:22.
		const liveGPSNs int64 = 1482057502000000000
		unixMisread := time.Unix(0, liveGPSNs).UTC()
		if unixMisread.Year() != 2016 {
			t.Fatalf("unix misread year = %d, want 2016", unixMisread.Year())
		}
		got := GPSTime(liveGPSNs)
		want := time.Date(2026, 12, 23, 10, 38, 4, 0, time.UTC)
		if !got.Equal(want) {
			t.Fatalf("GPSTime(%d) = %s, want %s", liveGPSNs, got, want)
		}
	})

	t.Run("nanosecond remainder is kept", func(t *testing.T) {
		want := time.Date(2026, 12, 21, 1, 0, 0, 123456789, time.UTC)
		got := GPSTime(utcToGPSNs(want))
		if !got.Equal(want) {
			t.Fatalf("round trip = %s, want %s", got, want)
		}
	})
}

func utcToGPSNs(t time.Time) int64 {
	gpsSec := t.Unix() - gpsEpochUnix + gpsLeapSeconds
	return gpsSec*nsPerSecond + int64(t.Nanosecond())
}
