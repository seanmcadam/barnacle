// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

// Package hoststat reads the Barnacle host (requirement 5.1).
//
// CPU, load, memory, and network come from /proc. Temperature comes from
// thermal zones under /sys. Disk sizes come from statfs, not from /proc.
// Both trees are fs.FS values, and statfs is a function, so tests pass
// fixtures instead of the host. The /proc parsers live in internal/parse.
// statfs cannot be cancelled. Each mount is bounded by DefaultStatTimeout.
// A mount still blocked from an earlier poll is reported and is not
// started again until that call returns.
//
// CPU percent and network rates need two reads. The first poll stores the
// counters and emits no rate. A later poll emits the delta. A counter that
// goes backwards is treated as a reset and emits no rate for that interval.
// Success stays true: host stats are not a liveness check. probe_fail is 1
// when /proc/stat or /proc/meminfo cannot be read, which turns the tile
// yellow without opening an outage. A missing thermal zone is normal and
// is not a failure.
package hoststat

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/seanmcadam/barnacle/internal/clock"
	"github.com/seanmcadam/barnacle/internal/collect"
	"github.com/seanmcadam/barnacle/internal/model"
	"github.com/seanmcadam/barnacle/internal/parse"
)

// DefaultStatTimeout is how long one statfs may block a poll when
// Options.StatTimeout is zero. A local filesystem returns in well under
// this. A wedged NFS or FUSE mount is reported and left in the background.
const DefaultStatTimeout = 2 * time.Second

// Disk is one statfs result, in bytes.
// Free includes blocks reserved for root. Avail does not.
type Disk struct {
	Total uint64
	Free  uint64
	Avail uint64
}

// StatFS reads one filesystem. The production value is Statfs.
type StatFS func(path string) (Disk, error)

// Options configures a Collector. A nil Clock uses the host clock.
// A nil StatFS uses Statfs. Proc and Sys are required.
type Options struct {
	Name    string
	Proc    fs.FS
	Sys     fs.FS
	Disks   []string
	SkipNet bool
	StatFS  StatFS
	Clock   clock.Clock
	// StatTimeout bounds one StatFS call. Zero uses DefaultStatTimeout.
	// The syscall keeps running after the timeout. Later polls report that
	// mount without starting another call until the first one returns.
	StatTimeout time.Duration
}

// Collector polls the local host.
type Collector struct {
	name        string
	proc        fs.FS
	sys         fs.FS
	disks       []string
	skipNet     bool
	statfs      StatFS
	clock       clock.Clock
	statTimeout time.Duration

	mu      sync.Mutex
	prevCPU cpuPoint
	prevNet map[string]netPoint

	statMu  sync.Mutex
	pending map[string]*statCall
}

// statCall is one statfs that may outlive the poll that started it.
type statCall struct {
	disk Disk
	err  error
	done chan struct{}
}

type cpuPoint struct {
	ok  bool
	cpu parse.CPU
}

type netPoint struct {
	at time.Time
	rx uint64
	tx uint64
	ok bool
}

var _ collect.Collector = (*Collector)(nil)

// New returns a collector. Name, Proc, and Sys are required.
func New(opt Options) (*Collector, error) {
	if opt.Name == "" || opt.Proc == nil || opt.Sys == nil {
		return nil, errors.New("hoststat: name, proc, and sys are required")
	}
	stat := opt.StatFS
	if stat == nil {
		stat = Statfs
	}
	clk := opt.Clock
	if clk == nil {
		clk = clock.Real{}
	}
	statTimeout := opt.StatTimeout
	if statTimeout <= 0 {
		statTimeout = DefaultStatTimeout
	}
	return &Collector{
		name:        opt.Name,
		proc:        opt.Proc,
		sys:         opt.Sys,
		disks:       append([]string(nil), opt.Disks...),
		skipNet:     opt.SkipNet,
		statfs:      stat,
		clock:       clk,
		statTimeout: statTimeout,
		prevNet:     map[string]netPoint{},
		pending:     map[string]*statCall{},
	}, nil
}

// Name is the host tile. It is not a ping target.
func (c *Collector) Name() string { return c.name }

// Identity is the loopback key used for host series.
func (c *Collector) Identity() string { return collect.HostIdentity }

// Collect reads the host once.
// A cancelled context is returned and nothing is stored. A partial read
// still stores the samples it could parse.
func (c *Collector) Collect(ctx context.Context) (collect.Result, error) {
	if err := ctx.Err(); err != nil {
		return collect.Result{}, err
	}
	now := c.clock.Now()
	c.mu.Lock()
	defer c.mu.Unlock()

	var samples []model.Sample
	var problems []error
	statOK := false
	memOK := false

	if raw, err := fs.ReadFile(c.proc, "stat"); err != nil {
		problems = append(problems, err)
	} else if stat, err := parse.ParseProcStat(raw); err != nil {
		problems = append(problems, err)
	} else {
		statOK = true
		if pct, ok := c.cpuPercent(stat.Aggregate); ok {
			samples = append(samples, c.sample(model.MetricHostCPU, nil, now, pct))
		}
	}
	if raw, err := fs.ReadFile(c.proc, "meminfo"); err != nil {
		problems = append(problems, err)
	} else if info, err := parse.ParseMemInfo(raw); err != nil {
		problems = append(problems, err)
	} else {
		memOK = true
		used := uint64(0)
		if info.Total > info.Available {
			used = info.Total - info.Available
		}
		samples = append(samples,
			c.sample(model.MetricHostMemTotal, nil, now, float64(info.Total)),
			c.sample(model.MetricHostMemAvailable, nil, now, float64(info.Available)),
			c.sample(model.MetricHostMemUsed, nil, now, float64(used)),
			c.sample(model.MetricHostMemPercent, nil, now, percent(used, info.Total)),
		)
	}
	if raw, err := fs.ReadFile(c.proc, "loadavg"); err != nil {
		problems = append(problems, err)
	} else if load, err := parse.ParseLoadavg(raw); err != nil {
		problems = append(problems, err)
	} else {
		samples = append(samples,
			c.sample(model.MetricHostLoad1, nil, now, load.One),
			c.sample(model.MetricHostLoad5, nil, now, load.Five),
			c.sample(model.MetricHostLoad15, nil, now, load.Fifteen),
		)
	}
	if !c.skipNet {
		samples = append(samples, c.network(now, &problems)...)
	}
	samples = append(samples, c.temperatures(now)...)
	for _, mount := range c.disks {
		if err := ctx.Err(); err != nil {
			return collect.Result{}, err
		}
		disk, err := c.statMount(ctx, mount)
		if err != nil {
			if ctx.Err() != nil {
				return collect.Result{}, ctx.Err()
			}
			problems = append(problems, err)
			continue
		}
		used := uint64(0)
		if disk.Total > disk.Free {
			used = disk.Total - disk.Free
		}
		labels := []model.Label{{Name: model.LabelMount, Value: mount}}
		samples = append(samples,
			c.sample(model.MetricHostDiskTotal, labels, now, float64(disk.Total)),
			c.sample(model.MetricHostDiskUsed, labels, now, float64(used)),
			c.sample(model.MetricHostDiskAvail, labels, now, float64(disk.Avail)),
			c.sample(model.MetricHostDiskPercent, labels, now, percent(used, disk.Total)),
		)
	}
	fail := 0.0
	if !statOK || !memOK {
		fail = 1
	}
	samples = append(samples, c.sample(model.MetricProbeFail, nil, now, fail))
	return collect.Result{Samples: samples, Success: true, Problem: errors.Join(problems...)}, nil
}

func (c *Collector) cpuPercent(next parse.CPU) (float64, bool) {
	prev := c.prevCPU
	c.prevCPU = cpuPoint{ok: true, cpu: next}
	if !prev.ok {
		return 0, false
	}
	prevTotal, err := prev.cpu.Total()
	if err != nil {
		return 0, false
	}
	nextTotal, err := next.Total()
	if err != nil || nextTotal < prevTotal {
		return 0, false
	}
	prevIdle, err := prev.cpu.IdleAll()
	if err != nil {
		return 0, false
	}
	nextIdle, err := next.IdleAll()
	if err != nil || nextIdle < prevIdle {
		return 0, false
	}
	delta := nextTotal - prevTotal
	idle := nextIdle - prevIdle
	if delta == 0 || idle > delta {
		return 0, false
	}
	return 100 * float64(delta-idle) / float64(delta), true
}

// statMount reads one mount. A call that exceeds StatTimeout is reported
// and remembered. The next poll does not start a second statfs for that
// path until the first call returns.
func (c *Collector) statMount(ctx context.Context, mount string) (Disk, error) {
	if err := ctx.Err(); err != nil {
		return Disk{}, err
	}
	c.statMu.Lock()
	if _, ok := c.pending[mount]; ok {
		c.statMu.Unlock()
		return Disk{}, fmt.Errorf("hoststat: %s: statfs still running", mount)
	}
	call := &statCall{done: make(chan struct{})}
	c.pending[mount] = call
	c.statMu.Unlock()

	go func() {
		disk, err := c.statfs(mount)
		c.statMu.Lock()
		call.disk, call.err = disk, err
		if c.pending[mount] == call {
			delete(c.pending, mount)
		}
		close(call.done)
		c.statMu.Unlock()
	}()

	timer := time.NewTimer(c.statTimeout)
	defer stopTimer(timer)
	select {
	case <-call.done:
		return call.disk, call.err
	case <-ctx.Done():
		return Disk{}, ctx.Err()
	case <-timer.C:
		select {
		case <-call.done:
			return call.disk, call.err
		default:
			return Disk{}, fmt.Errorf("hoststat: %s: statfs timed out after %s", mount, c.statTimeout)
		}
	}
}

func stopTimer(timer *time.Timer) {
	if !timer.Stop() {
		select {
		case <-timer.C:
		default:
		}
	}
}

func (c *Collector) network(now time.Time, problems *[]error) []model.Sample {
	raw, err := fs.ReadFile(c.proc, path.Join("net", "dev"))
	if err != nil {
		*problems = append(*problems, err)
		return nil
	}
	ifaces, err := parse.ParseNetDev(raw)
	if err != nil {
		*problems = append(*problems, err)
		return nil
	}
	var samples []model.Sample
	seen := map[string]struct{}{}
	for _, iface := range ifaces {
		seen[iface.Name] = struct{}{}
		prev := c.prevNet[iface.Name]
		c.prevNet[iface.Name] = netPoint{at: now, rx: iface.RxBytes, tx: iface.TxBytes, ok: true}
		if !prev.ok {
			continue
		}
		dt := now.Sub(prev.at)
		labels := []model.Label{{Name: model.LabelInterface, Value: iface.Name}}
		if in, ok := byteRate(prev.rx, iface.RxBytes, dt); ok {
			samples = append(samples, c.sample(model.MetricHostNetIn, labels, now, in))
		}
		if out, ok := byteRate(prev.tx, iface.TxBytes, dt); ok {
			samples = append(samples, c.sample(model.MetricHostNetOut, labels, now, out))
		}
	}
	for name := range c.prevNet {
		if _, ok := seen[name]; !ok {
			delete(c.prevNet, name)
		}
	}
	return samples
}

func (c *Collector) temperatures(now time.Time) []model.Sample {
	entries, err := fs.ReadDir(c.sys, path.Join("class", "thermal"))
	if err != nil {
		return nil
	}
	var samples []model.Sample
	for _, entry := range entries {
		if !entry.IsDir() || !strings.HasPrefix(entry.Name(), "thermal_zone") {
			continue
		}
		raw, err := fs.ReadFile(c.sys, path.Join("class", "thermal", entry.Name(), "temp"))
		if err != nil {
			continue
		}
		celsius, err := parse.ParseTemp(raw)
		if err != nil {
			continue
		}
		zone := entry.Name()
		if typed, err := fs.ReadFile(c.sys, path.Join("class", "thermal", entry.Name(), "type")); err == nil {
			if name := zoneName(string(typed), entry.Name()); name != "" {
				zone = name
			}
		}
		labels := []model.Label{{Name: model.LabelZone, Value: zone}}
		samples = append(samples, c.sample(model.MetricHostTemp, labels, now, celsius))
	}
	return samples
}

func (c *Collector) sample(name string, extra []model.Label, now time.Time, value float64) model.Sample {
	labels := make([]model.Label, 0, 1+len(extra))
	labels = append(labels, model.Label{Name: model.LabelTarget, Value: c.Identity()})
	labels = append(labels, extra...)
	return model.Sample{Series: model.Series{Name: name, Labels: labels}, Time: now, Value: value}
}

func byteRate(prev, next uint64, dt time.Duration) (float64, bool) {
	if dt <= 0 || next < prev {
		return 0, false
	}
	return float64(next-prev) / dt.Seconds(), true
}

func percent(used, total uint64) float64 {
	if total == 0 {
		return 0
	}
	return 100 * float64(used) / float64(total)
}

func zoneName(raw, fallback string) string {
	name := strings.TrimSpace(raw)
	if i := strings.IndexAny(name, "\r\n"); i >= 0 {
		name = strings.TrimSpace(name[:i])
	}
	if name == "" || len(name) > 64 || strings.ContainsRune(name, 0) {
		return fallback
	}
	return name
}
