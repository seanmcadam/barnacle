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
package ping

import (
	"context"
	"errors"
	"fmt"
	"net"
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
	}, nil
}

// Name is the target name.
func (c *Collector) Name() string { return c.name }

// Collect runs one burst.
// A pinger or parser failure is a liveness failure with loss 100 and
// unreachable 1, returned as Problem with a nil error, so the scheduler
// stores it. A cancelled context is returned and nothing is stored.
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
		return c.failed(ctx, now, err), nil
	}
	bursts, err := parse.ParseFping(out)
	if err != nil {
		return c.failed(ctx, now, err), nil
	}
	for _, burst := range bursts {
		if burst.Target == c.address {
			return c.fromBurst(ctx, now, burst), nil
		}
	}
	return c.failed(ctx, now, fmt.Errorf("ping: no summary for %s", c.address)), nil
}

func (c *Collector) fromBurst(ctx context.Context, now time.Time, burst parse.Burst) collect.Result {
	unreachable := 0.0
	if !burst.Reachable {
		unreachable = 1
	}
	samples := []model.Sample{
		{Series: Series(SeriesLoss, c.name), Time: now, Value: burst.Loss},
		{Series: Series(SeriesUnreachable, c.name), Time: now, Value: unreachable},
	}
	samples = append(samples, c.resolvedSample(ctx, now)...)
	if burst.Received > 0 {
		samples = append(samples,
			model.Sample{Series: Series(SeriesRTTMin, c.name), Time: now, Value: burst.Min},
			model.Sample{Series: Series(SeriesRTTAvg, c.name), Time: now, Value: burst.Avg},
			model.Sample{Series: Series(SeriesRTTMax, c.name), Time: now, Value: burst.Max},
		)
	}
	return collect.Result{Samples: samples, Success: burst.Reachable}
}

func (c *Collector) failed(ctx context.Context, now time.Time, err error) collect.Result {
	return collect.Result{
		Samples: append([]model.Sample{
			{Series: Series(SeriesLoss, c.name), Time: now, Value: 100},
			{Series: Series(SeriesUnreachable, c.name), Time: now, Value: 1},
		}, c.resolvedSample(ctx, now)...),
		Success: false,
		Problem: err,
	}
}

// resolvedSample stores the IP a DNS-name target resolved to.
// An address that is already an IP is shown from the config, so it is not stored.
func (c *Collector) resolvedSample(ctx context.Context, now time.Time) []model.Sample {
	if net.ParseIP(c.address) != nil {
		return nil
	}
	ips, err := net.DefaultResolver.LookupIP(ctx, "ip", c.address)
	if err != nil || len(ips) == 0 {
		return nil
	}
	ip := ips[0]
	for _, candidate := range ips {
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
	}}
}
