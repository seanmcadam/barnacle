// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package clock_test

import (
	"sync"
	"testing"
	"time"

	"github.com/seanmcadam/barnacle/internal/clock"
)

func TestFake(t *testing.T) {
	t.Run("fake Now stays put until Advance", func(t *testing.T) {
		start := time.Date(2026, 12, 10, 17, 16, 5, 0, time.UTC)
		clk := clock.NewFake(start)
		if !clk.Now().Equal(start) {
			t.Fatalf("Now() = %s", clk.Now())
		}
		if !clk.Now().Equal(start) {
			t.Fatal("Now moved without Advance")
		}
		clk.Advance(time.Minute)
		want := start.Add(time.Minute)
		if !clk.Now().Equal(want) {
			t.Fatalf("Now() = %s, want %s", clk.Now(), want)
		}
		clk.Advance(-time.Minute)
		if !clk.Now().Equal(start) {
			t.Fatalf("Now() after backward Advance = %s", clk.Now())
		}
	})
}

func TestFakeSet(t *testing.T) {
	start := time.Date(2026, 12, 10, 17, 16, 5, 0, time.UTC)
	clk := clock.NewFake(start)
	next := start.Add(2 * time.Hour)
	clk.Set(next)
	if !clk.Now().Equal(next) {
		t.Fatalf("Now() = %s", clk.Now())
	}
}

func TestFakeConcurrent(t *testing.T) {
	clk := clock.NewFake(time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC))
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 50 {
				clk.Advance(time.Millisecond)
				_ = clk.Now()
			}
		}()
	}
	wg.Wait()
	want := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC).Add(8 * 50 * time.Millisecond)
	if !clk.Now().Equal(want) {
		t.Fatalf("Now() = %s, want %s", clk.Now(), want)
	}
}

func TestReal(t *testing.T) {
	var clk clock.Clock = clock.Real{}
	before := time.Now()
	got := clk.Now()
	after := time.Now()
	if got.Before(before) || got.After(after) {
		t.Fatalf("Now() = %s, outside [%s, %s]", got, before, after)
	}
}
