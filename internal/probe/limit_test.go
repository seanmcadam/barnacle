// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package probe

import (
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/seanmcadam/barnacle/internal/clock"
)

func TestLimiterDefaultsAndNil(t *testing.T) {
	var none *Limiter
	if err := none.Allow("192.0.2.1"); err != nil {
		t.Fatal(err)
	}
	if none.size() != 0 {
		t.Fatalf("nil size %d", none.size())
	}
	lim := NewLimiter(0, nil)
	if lim.window != RateWindow {
		t.Fatalf("window %s", lim.window)
	}
	if err := lim.Allow("192.0.2.1"); err != nil {
		t.Fatal(err)
	}
}

func TestLimiterEvictsExpired(t *testing.T) {
	t.Run("probe: hosts older than the window leave the rate-limit map", func(t *testing.T) {
		clk := clock.NewFake(time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC))
		lim := NewLimiter(RateWindow, clk)
		if err := lim.Allow("192.0.2.1"); err != nil {
			t.Fatal(err)
		}
		if err := lim.Allow("192.0.2.2"); err != nil {
			t.Fatal(err)
		}
		if lim.size() != 2 {
			t.Fatalf("size %d", lim.size())
		}
		clk.Advance(RateWindow)
		if err := lim.Allow("192.0.2.3"); err != nil {
			t.Fatal(err)
		}
		if lim.size() != 1 {
			t.Fatalf("expired entries remained: %d", lim.size())
		}
		if err := lim.Allow("192.0.2.1"); err != nil {
			t.Fatal(err)
		}
	})
}

func TestLimiterCapsMap(t *testing.T) {
	t.Run("probe: unique hosts cannot grow the rate-limit map without bound", func(t *testing.T) {
		clk := clock.NewFake(time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC))
		lim := NewLimiter(time.Hour, clk)
		lim.limit = 3
		for i := 0; i < 3; i++ {
			if err := lim.Allow(fmt.Sprintf("192.0.2.%d", i+1)); err != nil {
				t.Fatal(err)
			}
			clk.Advance(time.Second)
		}
		if err := lim.Allow("192.0.2.1"); !errors.Is(err, ErrLimited) {
			t.Fatalf("repeat %v", err)
		}
		if err := lim.Allow("192.0.2.9"); err != nil {
			t.Fatal(err)
		}
		if lim.size() != 3 {
			t.Fatalf("size %d", lim.size())
		}
		if err := lim.Allow("192.0.2.1"); err != nil {
			t.Fatalf("oldest host should have been evicted: %v", err)
		}
	})
}
