// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package probe

import (
	"sync"
	"time"

	"github.com/seanmcadam/barnacle/internal/clock"
)

// Limiter refuses a second probe of the same host inside Window.
// The clock is injected so tests can advance it.
type Limiter struct {
	mu     sync.Mutex
	window time.Duration
	clock  clock.Clock
	last   map[string]time.Time
}

// NewLimiter returns a per-host limiter. A nil clock uses the host clock.
// A non-positive window uses RateWindow.
func NewLimiter(window time.Duration, clk clock.Clock) *Limiter {
	if window <= 0 {
		window = RateWindow
	}
	if clk == nil {
		clk = clock.Real{}
	}
	return &Limiter{window: window, clock: clk, last: map[string]time.Time{}}
}

// Allow records a probe of host, or returns ErrLimited.
func (l *Limiter) Allow(host string) error {
	if l == nil {
		return nil
	}
	now := l.clock.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	if prev, ok := l.last[host]; ok && now.Sub(prev) < l.window {
		return ErrLimited
	}
	l.last[host] = now
	return nil
}
