// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package timefmt_test

import (
	"testing"
	"time"

	"github.com/seanmcadam/barnacle/internal/timefmt"
)

func TestFormat(t *testing.T) {
	// A non-zero offset so the test fails if Format ignores the zone and
	// prints the host clock instead.
	loc := time.FixedZone("FIX", -7*60*60)
	instant := time.Date(2026, 12, 10, 17, 16, 5, 0, loc)

	t.Run(`2026-12-10 17:16:05 in a fixed zone renders "2026 12 10 (Thu) 17:16:05"`, func(t *testing.T) {
		got, err := timefmt.Format(instant, loc, timefmt.Hour24)
		if err != nil {
			t.Fatal(err)
		}
		const want = "2026 12 10 (Thu) 17:16:05"
		if got != want {
			t.Fatalf("Format() = %q, want %q", got, want)
		}
	})

	t.Run(`12-hour mode renders "2026 12 10 (Thu) 5:16:05 PM"`, func(t *testing.T) {
		got, err := timefmt.Format(instant, loc, timefmt.Hour12)
		if err != nil {
			t.Fatal(err)
		}
		const want = "2026 12 10 (Thu) 5:16:05 PM"
		if got != want {
			t.Fatalf("Format() = %q, want %q", got, want)
		}
	})

	t.Run("empty zone uses the host zone", func(t *testing.T) {
		host := time.FixedZone("Host", 3*60*60)
		prev := time.Local
		time.Local = host
		t.Cleanup(func() { time.Local = prev })

		in := time.Date(2026, 12, 10, 17, 16, 5, 0, time.UTC)
		loc, err := timefmt.LoadZone("")
		if err != nil {
			t.Fatal(err)
		}
		if loc != time.Local {
			t.Fatal("empty zone did not return the host zone")
		}
		got, err := timefmt.Format(in, nil, timefmt.Hour24)
		if err != nil {
			t.Fatal(err)
		}
		const want = "2026 12 10 (Thu) 20:16:05"
		if got != want {
			t.Fatalf("Format() = %q, want %q", got, want)
		}
	})
}

func TestTwelveHourNoonAndMidnight(t *testing.T) {
	loc := time.FixedZone("FIX", 0)
	cases := []struct {
		hour int
		want string
	}{
		{hour: 0, want: "2026 12 10 (Thu) 12:00:00 AM"},
		{hour: 12, want: "2026 12 10 (Thu) 12:00:00 PM"},
	}
	for _, tc := range cases {
		tm := time.Date(2026, 12, 10, tc.hour, 0, 0, 0, loc)
		got, err := timefmt.Format(tm, loc, timefmt.Hour12)
		if err != nil {
			t.Fatal(err)
		}
		if got != tc.want {
			t.Fatalf("hour %d: Format() = %q, want %q", tc.hour, got, tc.want)
		}
	}
}

func TestLoadZone(t *testing.T) {
	loc, err := timefmt.LoadZone("UTC")
	if err != nil {
		t.Fatal(err)
	}
	if loc != time.UTC {
		t.Fatalf("UTC = %v", loc)
	}
	if _, err := timefmt.LoadZone("Not/AZone"); err == nil {
		t.Fatal("invalid zone returned nil error")
	}
	if _, err := timefmt.Format(time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC), time.UTC, "nope"); err == nil {
		t.Fatal("invalid hour returned nil error")
	}
}
