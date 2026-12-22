// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

// Package ping collects uplink latency and loss with fping (requirements
// 6.1 and 7.2).
//
// The exec of fping sits behind Pinger. Tests pass canned summary text.
// Parse lives in internal/parse. This package turns one burst into samples:
// minimum, average, and maximum RTT in milliseconds, loss as a percent,
// and unreachable as 0 or 1. A burst with no replies is a liveness failure
// for up/down. Partial loss stays up and is alerted from the loss sample.
// A hostname target is resolved with Timeout. A lookup that does not return
// is reported on the burst and is not started again until it does.
package ping

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/seanmcadam/barnacle/internal/clock"
	"github.com/seanmcadam/barnacle/internal/collect"
	"github.com/seanmcadam/barnacle/internal/model"
	"github.com/seanmcadam/barnacle/internal/parse"
)

const (
	// LabelTarget is the series label that holds the canonical target IP.
	LabelTarget = model.LabelTarget

	// SeriesRTTMin is the minimum RTT of one burst, in milliseconds.
	SeriesRTTMin = model.MetricPingRTTMin
	// SeriesRTTAvg is the average RTT of one burst, in milliseconds.
	// Latency alerts use this series.
	SeriesRTTAvg = model.MetricPingRTTAvg
	// SeriesRTTMax is the maximum RTT of one burst, in milliseconds.
	SeriesRTTMax = model.MetricPingRTTMax
	// SeriesLoss is the percent of the burst that did not answer, in [0, 100].
	SeriesLoss = model.MetricPingLoss
	// SeriesUnreachable is 0 when at least one reply arrived and 1 otherwise.
	SeriesUnreachable = model.MetricPingUnreachable
)

// Series is the stored series for one ping metric on one target.
func Series(name, target string) model.Series {
	return model.Series{
		Name:   name,
		Labels: []model.Label{{Name: LabelTarget, Value: target}},
	}
}

// Options configures a Collector. A nil Clock uses the host clock.
type Options struct {
	Name    string
	Address string
	Count   int
	Period  time.Duration
	Timeout time.Duration
	Pinger  Pinger
	Clock   clock.Clock
	// Resolve looks up a hostname target. Nil uses the host resolver.
	// An address that is already an IP is not looked up. The lookup is
	// bounded by Timeout. A lookup that ignores cancellation stays in
	// flight: later polls keep the burst and skip a second lookup until
	// the first one returns.
	Resolve func(ctx context.Context, network, host string) ([]net.IP, error)
}

// Collector polls one address.
type Collector struct {
	name    string
	address string
	count   int
	period  time.Duration
	timeout time.Duration
	pinger  Pinger
	clock   clock.Clock
	resolve func(ctx context.Context, network, host string) ([]net.IP, error)

	mu        sync.Mutex
	resolving bool
	identity  string
}

var _ collect.Collector = (*Collector)(nil)

// New returns a collector. Name and Address are required.
func New(opt Options) (*Collector, error) {
	if opt.Name == "" || opt.Address == "" {
		return nil, errors.New("ping: name and address are required")
	}
	if opt.Count < 1 {
		return nil, errors.New("ping: count must be positive")
	}
	if opt.Period < time.Millisecond || opt.Timeout < time.Millisecond {
		return nil, errors.New("ping: period and timeout must be at least 1ms")
	}
	clk := opt.Clock
	if clk == nil {
		clk = clock.Real{}
	}
	return &Collector{
		name:     opt.Name,
		address:  opt.Address,
		count:    opt.Count,
		period:   opt.Period,
		timeout:  opt.Timeout,
		pinger:   opt.Pinger,
		clock:    clk,
		resolve:  opt.Resolve,
		identity: collect.LiteralIdentity(opt.Address),
	}, nil
}

// Name is the target name.
func (c *Collector) Name() string { return c.name }

// Identity is the canonical IP of the last successful lookup.
// An IP literal is known at construction. A hostname stays empty until
// a lookup succeeds.
func (c *Collector) Identity() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.identity
}

// Collect runs one burst.
// Success is false when the device is unavailable: no reply arrived, or
// the probe failed. The target's joined collector uses that bit as the
// root gate and does not run later network checks. A burst with at least
// one reply stays Success true, including partial loss.
// A pinger or parser failure is a liveness failure with loss 100 and
// unreachable 1, returned as Problem with a nil error, so the scheduler
// stores it. A hostname lookup uses Timeout. Lookup failure is a Problem
// on that result and does not drop the burst. A cancelled context is
// returned and nothing is stored.
func (c *Collector) Collect(ctx context.Context) (collect.Result, error) {
	if err := ctx.Err(); err != nil {
		return collect.Result{}, err
	}
	if c.pinger == nil {
		return collect.Result{}, errors.New("ping: no pinger")
	}
	now := c.clock.Now()
	out, err := c.pinger.Ping(ctx, Spec{
		Address: c.address,
		Count:   c.count,
		Period:  c.period,
		Timeout: c.timeout,
	})
	if err != nil {
		if ctx.Err() != nil {
			return collect.Result{}, ctx.Err()
		}
		return c.failed(ctx, now, err)
	}
	bursts, err := parse.ParseFping(out)
	if err != nil {
		return c.failed(ctx, now, err)
	}
	for _, burst := range bursts {
		if burst.Target == c.address {
			return c.fromBurst(ctx, now, burst)
		}
	}
	return c.failed(ctx, now, fmt.Errorf("ping: no summary for %s", c.address))
}

func (c *Collector) fromBurst(ctx context.Context, now time.Time, burst parse.Burst) (collect.Result, error) {
	id, err := c.refreshIdentity(ctx)
	if err != nil && ctx.Err() != nil {
		return collect.Result{}, err
	}
	if id == "" {
		return collect.Result{Success: burst.Reachable, Problem: err}, nil
	}
	unreachable := 0.0
	if !burst.Reachable {
		unreachable = 1
	}
	samples := []model.Sample{
		{Series: Series(SeriesLoss, id), Time: now, Value: burst.Loss},
		{Series: Series(SeriesUnreachable, id), Time: now, Value: unreachable},
	}
	if burst.Received > 0 {
		samples = append(samples,
			model.Sample{Series: Series(SeriesRTTMin, id), Time: now, Value: burst.Min},
			model.Sample{Series: Series(SeriesRTTAvg, id), Time: now, Value: burst.Avg},
			model.Sample{Series: Series(SeriesRTTMax, id), Time: now, Value: burst.Max},
		)
	}
	return collect.Result{Samples: samples, Success: burst.Reachable, Problem: err}, nil
}

func (c *Collector) failed(ctx context.Context, now time.Time, cause error) (collect.Result, error) {
	id, err := c.refreshIdentity(ctx)
	if err != nil && ctx.Err() != nil {
		return collect.Result{}, err
	}
	if id == "" {
		return collect.Result{Success: false, Problem: errors.Join(cause, err)}, nil
	}
	return collect.Result{
		Samples: []model.Sample{
			{Series: Series(SeriesLoss, id), Time: now, Value: 100},
			{Series: Series(SeriesUnreachable, id), Time: now, Value: 1},
		},
		Success: false,
		Problem: errors.Join(cause, err),
	}, nil
}

type resolveResult struct {
	ips []net.IP
	err error
}

// refreshIdentity records the canonical IP used as the series key.
// An address that is already an IP is not looked up. The lookup uses
// Timeout. A lookup that does not return is reported and left in flight
// so the next poll does not start another one. A failed lookup keeps the
// last successful identity.
func (c *Collector) refreshIdentity(ctx context.Context) (string, error) {
	if id := collect.LiteralIdentity(c.address); id != "" {
		c.setIdentity(id)
		return id, nil
	}
	if err := ctx.Err(); err != nil {
		return c.Identity(), err
	}
	c.mu.Lock()
	if c.resolving {
		id := c.identity
		c.mu.Unlock()
		return id, fmt.Errorf("ping: resolve %s: previous lookup still running", c.address)
	}
	c.resolving = true
	c.mu.Unlock()

	lookupCtx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	done := make(chan resolveResult, 1)
	go func() {
		ips, err := c.lookupIP(lookupCtx, c.address)
		c.mu.Lock()
		c.resolving = false
		c.mu.Unlock()
		done <- resolveResult{ips: ips, err: err}
	}()
	select {
	case res := <-done:
		return c.applyLookup(ctx, res)
	case <-ctx.Done():
		return c.Identity(), ctx.Err()
	case <-lookupCtx.Done():
		select {
		case res := <-done:
			return c.applyLookup(ctx, res)
		default:
			if err := ctx.Err(); err != nil {
				return c.Identity(), err
			}
			return c.Identity(), fmt.Errorf("ping: resolve %s: timed out after %s", c.address, c.timeout)
		}
	}
}

func (c *Collector) lookupIP(ctx context.Context, host string) ([]net.IP, error) {
	if c.resolve != nil {
		return c.resolve(ctx, "ip", host)
	}
	return net.DefaultResolver.LookupIP(ctx, "ip", host)
}

func (c *Collector) applyLookup(ctx context.Context, res resolveResult) (string, error) {
	if err := ctx.Err(); err != nil {
		return c.Identity(), err
	}
	if res.err != nil {
		return c.Identity(), fmt.Errorf("ping: resolve %s: %w", c.address, res.err)
	}
	if len(res.ips) == 0 {
		return c.Identity(), fmt.Errorf("ping: resolve %s: no addresses", c.address)
	}
	ip := res.ips[0]
	for _, candidate := range res.ips {
		if candidate.To4() != nil {
			ip = candidate
			break
		}
	}
	id, err := model.CanonicalIP(ip.String())
	if err != nil {
		return c.Identity(), err
	}
	c.setIdentity(id)
	return id, nil
}

func (c *Collector) setIdentity(id string) {
	c.mu.Lock()
	c.identity = id
	c.mu.Unlock()
}
