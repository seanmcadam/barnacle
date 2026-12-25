// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

// Package snmp polls IF-MIB counters and stores octet and error rates.
//
// The agent session sits behind Client. Tests pass a fake dialer.
// ifHCInOctets and ifHCOutOctets are 64-bit. ifInErrors and ifOutErrors
// are 32-bit. Both use CounterRate, which stays non-negative across a
// wrap and treats a large drop as a reset.
//
// Discards are an open decision and are not collected. The first poll
// stores the counters and emits no rate. A later poll emits octets per
// second and errors per second. Names come from ifName, then ifDescr
// when that walk fails or leaves a name unmatched. A name that does
// not resolve is a Problem and does not drop the interfaces that did.
// A poll failure is a Problem with Success still true, so it does not
// move the ping up/down state. Every attempted poll writes snmp_ok:
// 1 when that interface was read, 0 when it was not. The first
// successful counter read still writes 1 even though it emits no
// rate. Context cancellation writes nothing. A timeout is a failure.
// This package writes no store of its own. The scheduler does.
package snmp

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/seanmcadam/barnacle/internal/clock"
	"github.com/seanmcadam/barnacle/internal/collect"
	"github.com/seanmcadam/barnacle/internal/model"
)

const (
	width64 = 64
	width32 = 32
)

// Iface is one interface to poll. Index 0 is resolved by name.
// Label is the optional display name from Discover; polling uses Name
// and Index.
type Iface struct {
	Name  string
	Index int
	Label string
}

// Options configures a Collector. A nil Clock uses the host clock.
type Options struct {
	Name       string
	Target     Target
	Interfaces []Iface
	Dialer     Dialer
	Clock      clock.Clock
}

// Collector polls one agent.
type Collector struct {
	name     string
	identity string
	target   Target
	ifaces   []Iface
	dialer   Dialer
	clock    clock.Clock

	mu   sync.Mutex
	prev map[counterKey]counterPoint
}

type counterKey struct {
	iface string
	kind  string
}

type counterPoint struct {
	at    time.Time
	value uint64
}

type wanted struct {
	iface  string
	kind   string
	oid    string
	width  int
	series string
}

var _ collect.Collector = (*Collector)(nil)

// New returns a collector. Name, address, and at least one interface
// are required.
func New(opt Options) (*Collector, error) {
	if opt.Name == "" || opt.Target.Address == "" {
		return nil, errors.New("snmp: name and address are required")
	}
	if len(opt.Interfaces) == 0 {
		return nil, errors.New("snmp: an interface is required")
	}
	if opt.Target.Port == 0 {
		opt.Target.Port = 161
	}
	if opt.Target.Timeout <= 0 {
		opt.Target.Timeout = 2 * time.Second
	}
	clk := opt.Clock
	if clk == nil {
		clk = clock.Real{}
	}
	ifaces := append([]Iface(nil), opt.Interfaces...)
	return &Collector{
		name:     opt.Name,
		identity: collect.LiteralIdentity(opt.Target.Address),
		target:   opt.Target,
		ifaces:   ifaces,
		dialer:   opt.Dialer,
		clock:    clk,
		prev:     map[counterKey]counterPoint{},
	}, nil
}

// Name is the target name. The scheduler's up/down key is the joined
// collector in cmd/barnacle, which keeps this poll from opening an outage.
func (c *Collector) Name() string { return c.name }

// Identity is the canonical IP written on interface rate series.
func (c *Collector) Identity() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.identity
}

// Series is the stored series for one interface rate.
func Series(name, target, iface string) model.Series {
	return model.Series{
		Name: name,
		Labels: []model.Label{
			{Name: model.LabelTarget, Value: target},
			{Name: model.LabelInterface, Value: iface},
		},
	}
}

// Collect polls the agent once.
// The first successful read of a counter emits no rate. The next read
// emits the rate. An interface name that does not resolve is a Problem;
// indexes that did resolve are still read. A dial or agent error is a
// Problem and a nil error, except when the parent context is cancelled.
// A deadline on that context, or the agent's own timeout, is a failure
// and writes snmp_ok 0. Shutdown cancels the parent context and writes
// nothing.
func (c *Collector) Collect(ctx context.Context) (collect.Result, error) {
	if stopped(ctx) {
		return collect.Result{}, ctx.Err()
	}
	if c.dialer == nil {
		return collect.Result{}, errors.New("snmp: no dialer")
	}
	id, err := collect.ResolveIdentity(ctx, c.target.Address, nil)
	if err != nil {
		if stopped(ctx) {
			return collect.Result{}, ctx.Err()
		}
		return c.failedAll(err), nil
	}
	c.mu.Lock()
	c.identity = id
	c.mu.Unlock()
	client, err := c.dialer.Dial(ctx, c.target)
	if err != nil {
		if stopped(ctx) {
			return collect.Result{}, ctx.Err()
		}
		return c.failedAll(err), nil
	}
	defer func() { _ = client.Close() }()

	indexes, resolveErr := c.resolve(ctx, client)
	if stopped(ctx) {
		return collect.Result{}, ctx.Err()
	}
	now := c.clock.Now()
	if len(indexes) == 0 {
		if resolveErr == nil {
			resolveErr = errors.New("snmp: no interface index")
		}
		return collect.Result{Samples: c.okSamples(now, nil), Success: true, Problem: resolveErr}, nil
	}
	samples, readOK, err := c.read(ctx, client, now, indexes)
	if stopped(ctx) {
		return collect.Result{}, ctx.Err()
	}
	if err != nil && len(readOK) == 0 {
		return collect.Result{Samples: c.okSamples(now, nil), Success: true, Problem: errors.Join(resolveErr, err)}, nil
	}
	samples = append(c.okSamples(now, readOK), samples...)
	return collect.Result{Samples: samples, Success: true, Problem: errors.Join(resolveErr, err)}, nil
}

// stopped reports shutdown. The scheduler cancels Collect only then.
// A poll timeout is DeadlineExceeded, or an SNMP client timeout while
// the parent context is still live, and is recorded as a failure.
func stopped(ctx context.Context) bool {
	return errors.Is(ctx.Err(), context.Canceled)
}

func (c *Collector) failedAll(err error) collect.Result {
	if c.Identity() == "" {
		return collect.Result{Success: true, Problem: err}
	}
	return collect.Result{Samples: c.okSamples(c.clock.Now(), nil), Success: true, Problem: err}
}

func (c *Collector) okSamples(now time.Time, readOK map[string]bool) []model.Sample {
	id := c.Identity()
	if id == "" {
		return nil
	}
	out := make([]model.Sample, 0, len(c.ifaces))
	for _, iface := range c.ifaces {
		value := 0.0
		if readOK[iface.Name] {
			value = 1
		}
		out = append(out, model.Sample{
			Series: Series(model.MetricSNMPOK, id, iface.Name),
			Time:   now,
			Value:  value,
		})
	}
	return out
}

func (c *Collector) resolve(ctx context.Context, client Client) (map[string]int, error) {
	indexes := make(map[string]int, len(c.ifaces))
	var missing []Iface
	for _, iface := range c.ifaces {
		if iface.Index > 0 {
			indexes[iface.Name] = iface.Index
			continue
		}
		missing = append(missing, iface)
	}
	if len(missing) == 0 {
		return indexes, nil
	}
	var nameErr error
	names, err := nameTable(ctx, client, OIDIfName)
	if err != nil {
		nameErr = err
		names = nil
	}
	still := matchNames(missing, names, indexes)
	if len(still) == 0 {
		return indexes, nil
	}
	descr, err := nameTable(ctx, client, OIDIfDescr)
	if err != nil {
		return indexes, errors.Join(nameErr, err)
	}
	still = matchNames(still, descr, indexes)
	if len(still) == 0 {
		return indexes, nil
	}
	unresolved := make([]error, len(still))
	for i, iface := range still {
		unresolved[i] = fmt.Errorf("snmp: interface %s not found", iface.Name)
	}
	return indexes, errors.Join(unresolved...)
}

func matchNames(want []Iface, names map[int]string, indexes map[string]int) []Iface {
	var still []Iface
	for _, iface := range want {
		found := 0
		for index, name := range names {
			if strings.TrimSpace(name) == iface.Name {
				found = index
				break
			}
		}
		if found == 0 {
			still = append(still, iface)
			continue
		}
		indexes[iface.Name] = found
	}
	return still
}

func nameTable(ctx context.Context, client Client, base string) (map[int]string, error) {
	vars, err := client.Walk(ctx, base)
	if err != nil {
		return nil, err
	}
	out := make(map[int]string, len(vars))
	for _, v := range vars {
		if !v.OK || !v.IsText {
			continue
		}
		index, ok := suffixIndex(v.OID, base)
		if !ok {
			continue
		}
		out[index] = v.Text
	}
	return out, nil
}

func suffixIndex(oid, base string) (int, bool) {
	oid = strings.TrimPrefix(oid, ".")
	base = strings.TrimPrefix(base, ".")
	prefix := base + "."
	if !strings.HasPrefix(oid, prefix) {
		return 0, false
	}
	rest := oid[len(prefix):]
	if rest == "" || strings.Contains(rest, ".") {
		return 0, false
	}
	n, err := strconv.Atoi(rest)
	if err != nil || n <= 0 {
		return 0, false
	}
	return n, true
}

func (c *Collector) read(ctx context.Context, client Client, now time.Time, indexes map[string]int) ([]model.Sample, map[string]bool, error) {
	var wants []wanted
	var oids []string
	need := map[string]int{}
	for _, iface := range c.ifaces {
		index, ok := indexes[iface.Name]
		if !ok || index <= 0 {
			continue
		}
		need[iface.Name] = 4
		for _, w := range []wanted{
			{iface: iface.Name, kind: "in", oid: indexed(OIDIfHCInOctets, index), width: width64, series: model.MetricIfInOctets},
			{iface: iface.Name, kind: "out", oid: indexed(OIDIfHCOutOctets, index), width: width64, series: model.MetricIfOutOctets},
			{iface: iface.Name, kind: "inErr", oid: indexed(OIDIfInErrors, index), width: width32, series: model.MetricIfInErrors},
			{iface: iface.Name, kind: "outErr", oid: indexed(OIDIfOutErrors, index), width: width32, series: model.MetricIfOutErrors},
		} {
			wants = append(wants, w)
			oids = append(oids, w.oid)
		}
	}
	if len(oids) == 0 {
		return nil, nil, errors.New("snmp: no interface index")
	}
	vars, err := client.Get(ctx, oids)
	if err != nil {
		return nil, nil, err
	}
	byOID := make(map[string]Var, len(vars))
	for i, v := range vars {
		oid := v.OID
		if oid == "" && i < len(oids) {
			oid = strings.TrimPrefix(oids[i], ".")
		}
		byOID[strings.TrimPrefix(oid, ".")] = v
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	var samples []model.Sample
	var problems []error
	got := map[string]int{}
	for _, w := range wants {
		v, ok := byOID[strings.TrimPrefix(w.oid, ".")]
		if !ok || !v.OK || v.IsText {
			problems = append(problems, fmt.Errorf("snmp: %s %s missing", w.iface, w.kind))
			continue
		}
		got[w.iface]++
		key := counterKey{iface: w.iface, kind: w.kind}
		prev, seen := c.prev[key]
		c.prev[key] = counterPoint{at: now, value: v.Uint}
		if !seen {
			continue
		}
		rate, ok := CounterRate(prev.value, v.Uint, now.Sub(prev.at), w.width)
		if !ok {
			c.prev[key] = prev
			continue
		}
		samples = append(samples, model.Sample{
			Series: Series(w.series, c.identity, w.iface),
			Time:   now,
			Value:  rate,
		})
	}
	readOK := make(map[string]bool, len(need))
	for name, n := range need {
		if got[name] == n {
			readOK[name] = true
		}
	}
	return samples, readOK, errors.Join(problems...)
}

func indexed(base string, index int) string {
	return base + "." + strconv.Itoa(index)
}
