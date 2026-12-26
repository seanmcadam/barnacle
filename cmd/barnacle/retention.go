// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package main

import (
	"context"
	"log"
	"sync"
	"time"

	"github.com/seanmcadam/barnacle/internal/clock"
	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/storage"
)

// retentionEvery is how often the process sweeps expired samples and events.
const retentionEvery = time.Hour

// retentionPolicy is the live metrics and events lifetime. Apply updates it
// so a saved config takes effect on the next sweep.
type retentionPolicy struct {
	mu      sync.Mutex
	metrics time.Duration
	events  time.Duration
}

func newRetentionPolicy(cfg config.Config) (*retentionPolicy, error) {
	p := &retentionPolicy{}
	if err := p.set(cfg); err != nil {
		return nil, err
	}
	return p, nil
}

func (p *retentionPolicy) set(cfg config.Config) error {
	metrics, events, err := cfg.RetentionDurations()
	if err != nil {
		return err
	}
	p.setDurations(metrics, events)
	return nil
}

func (p *retentionPolicy) setDurations(metrics, events time.Duration) {
	p.mu.Lock()
	p.metrics = metrics
	p.events = events
	p.mu.Unlock()
}

func (p *retentionPolicy) get() (time.Duration, time.Duration) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.metrics, p.events
}

func sweepRetention(ctx context.Context, store storage.Store, clk clock.Clock, policy *retentionPolicy) error {
	metrics, events := policy.get()
	now := clk.Now()
	return store.Retain(ctx, now.Add(-metrics), now.Add(-events))
}

// runRetention sweeps once, then on every tick, until ctx is cancelled.
// A sweep error is logged and the loop continues.
func runRetention(ctx context.Context, store storage.Store, clk clock.Clock, policy *retentionPolicy, every time.Duration, logger *log.Logger) {
	sweep := func() {
		if err := sweepRetention(ctx, store, clk, policy); err != nil && ctx.Err() == nil {
			if logger != nil {
				logger.Printf("retention: %v", err)
			}
		}
	}
	sweep()
	if every <= 0 {
		every = retentionEvery
	}
	ticker := time.NewTicker(every)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			sweep()
		}
	}
}
