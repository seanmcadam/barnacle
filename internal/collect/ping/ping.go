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
	// LabelTarget is the series label that holds the config target name.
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
		name:    opt.Name,
		address: opt.Address,
		count:   opt.Count,
		period:  opt.Period,
		timeout: opt.Timeout,
		pinger:  opt.Pinger,
		clock:   clk,
		resolve: opt.Resolve,
	}, nil
}

// Name is the target name.
func (c *Collector) Name() string { return c.name }

// Collect runs one burst.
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
	unreachable := 0.0
	if !burst.Reachable {
		unreachable = 1
	}
	samples := []model.Sample{
		{Series: Series(SeriesLoss, c.name), Time: now, Value: burst.Loss},
		{Series: Series(SeriesUnreachable, c.name), Time: now, Value: unreachable},
	}
	resolved, err := c.resolvedSample(ctx, now)
	if err != nil && ctx.Err() != nil {
		return collect.Result{}, err
	}
	samples = append(samples, resolved...)
	if burst.Received > 0 {
		samples = append(samples,
			model.Sample{Series: Series(SeriesRTTMin, c.name), Time: now, Value: burst.Min},
			model.Sample{Series: Series(SeriesRTTAvg, c.name), Time: now, Value: burst.Avg},
			model.Sample{Series: Series(SeriesRTTMax, c.name), Time: now, Value: burst.Max},
		)
	}
	return collect.Result{Samples: samples, Success: burst.Reachable, Problem: err}, nil
}

func (c *Collector) failed(ctx context.Context, now time.Time, cause error) (collect.Result, error) {
	resolved, err := c.resolvedSample(ctx, now)
	if err != nil && ctx.Err() != nil {
		return collect.Result{}, err
	}
	return collect.Result{
		Samples: append([]model.Sample{
			{Series: Series(SeriesLoss, c.name), Time: now, Value: 100},
			{Series: Series(SeriesUnreachable, c.name), Time: now, Value: 1},
		}, resolved...),
		Success: false,
		Problem: errors.Join(cause, err),
	}, nil
}

type resolveResult struct {
	ips []net.IP
	err error
}

// resolvedSample stores the IP a DNS-name target resolved to.
// An address that is already an IP is shown from the config, so it is not stored.
// The lookup uses Timeout. A lookup that does not return is reported and
// left in flight so the next poll does not start another one.
func (c *Collector) resolvedSample(ctx context.Context, now time.Time) ([]model.Sample, error) {
	if net.ParseIP(c.address) != nil {
		return nil, nil
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	c.mu.Lock()
	if c.resolving {
		c.mu.Unlock()
		return nil, fmt.Errorf("ping: resolve %s: previous lookup still running", c.address)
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
		return c.ipSample(ctx, now, res)
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-lookupCtx.Done():
		select {
		case res := <-done:
			return c.ipSample(ctx, now, res)
		default:
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			return nil, fmt.Errorf("ping: resolve %s: timed out after %s", c.address, c.timeout)
		}
	}
}

func (c *Collector) lookupIP(ctx context.Context, host string) ([]net.IP, error) {
	if c.resolve != nil {
		return c.resolve(ctx, "ip", host)
	}
	return net.DefaultResolver.LookupIP(ctx, "ip", host)
}

func (c *Collector) ipSample(ctx context.Context, now time.Time, res resolveResult) ([]model.Sample, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if res.err != nil {
		return nil, fmt.Errorf("ping: resolve %s: %w", c.address, res.err)
	}
	if len(res.ips) == 0 {
		return nil, fmt.Errorf("ping: resolve %s: no addresses", c.address)
	}
	ip := res.ips[0]
	for _, candidate := range res.ips {
		if candidate.To4() != nil {
			ip = candidate
			break
		}
	}
	return []model.Sample{{
		Series: model.Series{
			Name: model.MetricTargetIP,
			Labels: []model.Label{
				{Name: model.LabelTarget, Value: c.name},
				{Name: model.LabelIP, Value: ip.String()},
			},
		},
		Time:  now,
		Value: 1,
	}}, nil
}
