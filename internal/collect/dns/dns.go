// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

// Package dns resolves one name against a configured server (requirement 7.3).
//
// The lookup sits behind Resolver. Tests pass a fake. A nil Resolver uses
// the pure Go resolver in this package and dials the configured server, so
// the host's resolv.conf is not the check. NXDOMAIN, a transport error, and
// an answer that misses the optional expected value all fail the check.
// The result records resolution time and success. When Liveness is set, a
// failure is the up/down result. Otherwise Success stays true and the fail
// sample is what the scheduler alerts on.
package dns

import (
	"context"
	"errors"
	"net"
	"strings"
	"time"

	"github.com/seanmcadam/barnacle/internal/clock"
	"github.com/seanmcadam/barnacle/internal/collect"
	"github.com/seanmcadam/barnacle/internal/model"
)

const (
	// TypeA is an IPv4 address lookup. It is the default.
	TypeA = "A"
	// TypeAAAA is an IPv6 address lookup.
	TypeAAAA = "AAAA"
	// TypeCNAME is a canonical name lookup.
	TypeCNAME = "CNAME"
	// TypeMX is a mail exchanger lookup.
	TypeMX = "MX"
	// TypeTXT is a text lookup.
	TypeTXT = "TXT"
	// TypeNS is a name server lookup.
	TypeNS = "NS"
	// TypePTR is a pointer lookup.
	TypePTR = "PTR"
)

// Query is one lookup.
type Query struct {
	Server string
	Name   string
	Type   string
}

// Answer is the records a lookup returned.
// NXDOMAIN is a negative answer, not a transport failure. Values are the
// textual records. An address is the IP's string form.
type Answer struct {
	Values   []string
	NXDOMAIN bool
}

// Resolver looks up one name at one server.
type Resolver interface {
	Resolve(ctx context.Context, query Query) (Answer, error)
}

// Options configures a Collector. A nil Clock uses the host clock.
// A nil Resolver dials Server with the pure Go resolver.
type Options struct {
	Name     string
	Check    string
	Server   string
	Query    string
	Type     string
	Expected string
	Timeout  time.Duration
	Liveness bool
	Resolver Resolver
	Clock    clock.Clock
}

// Collector polls one DNS check.
type Collector struct {
	name     string
	check    string
	identity string
	server   string
	query    string
	qtype    string
	expected string
	timeout  time.Duration
	live     bool
	resolver Resolver
	clock    clock.Clock
}

var _ collect.Collector = (*Collector)(nil)

// New returns a collector. Server and query are required. Name is the
// scheduler name. Check is the series label; empty uses Name, then the query.
func New(opt Options) (*Collector, error) {
	if opt.Server == "" || opt.Query == "" {
		return nil, errors.New("dns: server and query are required")
	}
	check := strings.TrimSpace(opt.Check)
	if check == "" {
		check = strings.TrimSpace(opt.Name)
	}
	if check == "" {
		check = strings.TrimSpace(opt.Query)
	}
	name := strings.TrimSpace(opt.Name)
	if name == "" {
		name = check
	}
	if name == "" {
		return nil, errors.New("dns: name, server, and query are required")
	}
	qtype := strings.ToUpper(opt.Type)
	if qtype == "" {
		qtype = TypeA
	}
	switch qtype {
	case TypeA, TypeAAAA, TypeCNAME, TypeMX, TypeTXT, TypeNS, TypePTR:
	default:
		return nil, errors.New("dns: unsupported record type")
	}
	if opt.Timeout <= 0 {
		return nil, errors.New("dns: timeout must be positive")
	}
	resolver := opt.Resolver
	if resolver == nil {
		resolver = stdResolver{}
	}
	clk := opt.Clock
	if clk == nil {
		clk = clock.Real{}
	}
	return &Collector{
		name:     name,
		check:    check,
		identity: collect.LiteralIdentity(opt.Server),
		server:   opt.Server,
		query:    opt.Query,
		qtype:    qtype,
		expected: opt.Expected,
		timeout:  opt.Timeout,
		live:     opt.Liveness,
		resolver: resolver,
		clock:    clk,
	}, nil
}

// Name is the check name. It is the scheduler target and the bingo tile.
func (c *Collector) Name() string { return c.name }

// Identity is the canonical IP of the DNS server.
func (c *Collector) Identity() string { return c.identity }

// Check is the stable series label for this DNS check.
func (c *Collector) Check() string { return c.check }

// StoreKey is the outage and alert identity of this check.
func (c *Collector) StoreKey() string {
	if c.identity == "" || c.check == "" {
		return c.identity
	}
	return model.CheckTarget(c.identity, c.check)
}

// Collect resolves the name once.
// A cancelled parent context is returned and nothing is stored. Any other
// failure is a stored miss: lookup time, dns_ok 0, and probe_fail 1.
func (c *Collector) Collect(ctx context.Context) (collect.Result, error) {
	if err := ctx.Err(); err != nil {
		return collect.Result{}, err
	}
	if id, err := collect.ResolveIdentity(ctx, c.server, nil); err != nil {
		if ctx.Err() != nil {
			return collect.Result{}, ctx.Err()
		}
		return collect.Result{Success: !c.live, Problem: err}, nil
	} else {
		c.identity = id
	}
	now := c.clock.Now()
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	start := time.Now()
	answer, err := c.resolver.Resolve(ctx, Query{Server: c.server, Name: c.query, Type: c.qtype})
	elapsed := time.Since(start)
	if err != nil {
		// The check's own deadline is a failed lookup and is stored.
		// Cancelling the parent drops the sample, matching the other collectors.
		if errors.Is(ctx.Err(), context.Canceled) {
			return collect.Result{}, context.Canceled
		}
		return c.result(now, elapsed, false, err), nil
	}
	ok := !answer.NXDOMAIN && matches(answer.Values, c.expected)
	return c.result(now, elapsed, ok, nil), nil
}

func (c *Collector) result(now time.Time, elapsed time.Duration, ok bool, problem error) collect.Result {
	pass := 0.0
	fail := 1.0
	if ok {
		pass = 1
		fail = 0
	}
	ms := float64(elapsed) / float64(time.Millisecond)
	if ms < 0 {
		ms = 0
	}
	success := true
	if c.live {
		success = ok
	}
	return collect.Result{
		Samples: []model.Sample{
			c.sample(model.MetricDNSLookup, now, ms),
			c.sample(model.MetricDNSOK, now, pass),
			c.sample(model.MetricProbeFail, now, fail),
		},
		Success: success,
		Problem: problem,
	}
}

func (c *Collector) sample(name string, now time.Time, value float64) model.Sample {
	return model.Sample{
		Series: model.Series{
			Name: name,
			Labels: []model.Label{
				{Name: model.LabelTarget, Value: c.identity},
				{Name: model.LabelCheck, Value: c.check},
			},
		},
		Time:  now,
		Value: value,
	}
}

func matches(values []string, expected string) bool {
	if expected == "" {
		return len(values) > 0
	}
	want := strings.TrimSuffix(expected, ".")
	if ip := net.ParseIP(want); ip != nil {
		for _, value := range values {
			got := net.ParseIP(strings.TrimSuffix(value, "."))
			if got != nil && got.Equal(ip) {
				return true
			}
		}
	}
	for _, value := range values {
		if strings.EqualFold(strings.TrimSuffix(value, "."), want) {
			return true
		}
	}
	return false
}
