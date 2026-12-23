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

// maxEntries caps how many hosts the limiter remembers. Unique names
// that arrive faster than the window would otherwise grow without bound.
const maxEntries = 4096

// Limiter refuses a second probe of the same host inside Window.
// The clock is injected so tests can advance it.
type Limiter struct {
	mu     sync.Mutex
	window time.Duration
	clock  clock.Clock
	last   map[string]time.Time
	limit  int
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
	return &Limiter{window: window, clock: clk, last: map[string]time.Time{}, limit: maxEntries}
}

// Allow records a probe of host, or returns ErrLimited.
// Entries older than the window are dropped first. When the map is still
// at the size cap, the oldest remaining entry is removed so a stream of
// unique hosts cannot grow memory without bound.
func (l *Limiter) Allow(host string) error {
	if l == nil {
		return nil
	}
	now := l.clock.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	l.evictLocked(now)
	if prev, ok := l.last[host]; ok && now.Sub(prev) < l.window {
		return ErrLimited
	}
	if l.limit > 0 && len(l.last) >= l.limit {
		l.evictOldestLocked()
	}
	l.last[host] = now
	return nil
}

func (l *Limiter) evictLocked(now time.Time) {
	for host, prev := range l.last {
		if now.Sub(prev) >= l.window {
			delete(l.last, host)
		}
	}
}

func (l *Limiter) evictOldestLocked() {
	var oldest string
	var when time.Time
	first := true
	for host, prev := range l.last {
		if first || prev.Before(when) {
			oldest = host
			when = prev
			first = false
		}
	}
	if !first {
		delete(l.last, oldest)
	}
}

// size is the number of remembered hosts. Tests use it.
func (l *Limiter) size() int {
	if l == nil {
		return 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.last)
}
