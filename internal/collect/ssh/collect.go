// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

// Package ssh collects health, disk, load, and network counters from a
// PC over one SSH connection (requirements 5.5 and 7.4).
//
// The session is behind Runner. Tests pass canned command output. Linux
// reuses the /proc and df parsers. macOS uses sysctl, vm_stat, and
// netstat -ib. Windows uses PowerShell Get-CimInstance. The host key
// fingerprint is shown on first preflight and stored only after the
// operator confirms it; a later mismatch fails and the pin is kept.
package ssh

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/seanmcadam/barnacle/internal/clock"
	"github.com/seanmcadam/barnacle/internal/collect"
	"github.com/seanmcadam/barnacle/internal/model"
	"github.com/seanmcadam/barnacle/internal/parse"
)

// Options configures a Collector. Clock nil uses the host clock.
type Options struct {
	Name    string
	Address string
	Port    int
	User    string
	Profile string
	Timeout time.Duration
	Slots   *Slots
	Runner  Runner
	Clock   clock.Clock
}

// Collector polls one PC. Ping remains the liveness check; this collector
// adds samples. A missing pin or key is a problem and not a down event
// when the scheduler joins it after ping.
type Collector struct {
	name     string
	identity string
	address  string
	port     int
	user     string
	profile  string
	timeout  time.Duration
	slots    *Slots
	runner   Runner
	clock    clock.Clock

	haveCPU   bool
	prevCPU   parse.CPU
	prevNet   map[string]netSnap
	prevNetAt time.Time
}

type netSnap struct {
	rx uint64
	tx uint64
}

var _ collect.Collector = (*Collector)(nil)

// New returns a collector. Name, address, user, profile, slots, and runner
// are required.
func New(opt Options) (*Collector, error) {
	if opt.Name == "" || opt.Address == "" || opt.User == "" {
		return nil, errors.New("ssh: name, address, and user are required")
	}
	if opt.Slots == nil || opt.Runner == nil {
		return nil, errors.New("ssh: slots and runner are required")
	}
	switch opt.Profile {
	case ProfileLinux, ProfileMacOS, ProfileWindows:
	default:
		return nil, fmt.Errorf("ssh: profile %q", opt.Profile)
	}
	port := opt.Port
	if port == 0 {
		port = 22
	}
	clk := opt.Clock
	if clk == nil {
		clk = clock.Real{}
	}
	timeout := opt.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	return &Collector{
		name: opt.Name, identity: collect.LiteralIdentity(opt.Address), address: opt.Address, port: port, user: opt.User,
		profile: opt.Profile, timeout: timeout, slots: opt.Slots, runner: opt.Runner, clock: clk,
		prevNet: map[string]netSnap{},
	}, nil
}

// Name is the target name.
func (c *Collector) Name() string { return c.name }

// Identity is the canonical IP written on SSH samples.
func (c *Collector) Identity() string { return c.identity }

// Collect runs one batched poll.
// A cancelled context is returned and nothing is stored. Any other failure
// is a Problem with Success true, so a joined ping collector keeps liveness.
func (c *Collector) Collect(ctx context.Context) (collect.Result, error) {
	if err := ctx.Err(); err != nil {
		return collect.Result{}, err
	}
	if id, err := collect.ResolveIdentity(ctx, c.address, nil); err != nil {
		if ctx.Err() != nil {
			return collect.Result{}, ctx.Err()
		}
		return collect.Result{Success: true, Problem: err}, nil
	} else {
		c.identity = id
	}
	slot, ok := c.slots.Get(c.name)
	if !ok || slot.Signer == nil {
		return collect.Result{Success: true, Problem: errors.New("ssh: key is not loaded")}, nil
	}
	if slot.Pinned == "" {
		return collect.Result{Success: true, Problem: errors.New("ssh: host key is not pinned")}, nil
	}
	command, sections, batched, err := PollCommand(c.profile)
	if err != nil {
		return collect.Result{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	res, err := c.runner.Run(ctx, Dial{
		Address: c.address,
		Port:    c.port,
		User:    c.user,
		Signer:  slot.Signer,
		Timeout: c.timeout,
		Pinned:  slot.Pinned,
	}, []string{command})
	if err != nil {
		if errors.Is(ctx.Err(), context.Canceled) {
			return collect.Result{}, ctx.Err()
		}
		return collect.Result{Success: true, Problem: fmt.Errorf("ssh: %w", err)}, nil
	}
	if len(res.Commands) != 1 {
		return collect.Result{Success: true, Problem: errors.New("ssh: no command output")}, nil
	}
	out := res.Commands[0].Output
	parts := map[string][]byte{}
	if batched {
		parts = Split(out, sections)
	} else if len(sections) == 1 {
		parts[sections[0].Name] = out
	}
	now := c.clock.Now()
	samples, perr := c.samples(now, parts)
	problem := res.Commands[0].Err
	if perr != nil && problem == nil {
		problem = perr
	}
	if problem != nil && permissionDenied(out, problem) {
		problem = fmt.Errorf("ssh: permission denied: %w", problem)
	} else if problem != nil {
		problem = fmt.Errorf("ssh: %w", problem)
	}
	return collect.Result{Samples: samples, Success: true, Problem: problem}, nil
}

func permissionDenied(out []byte, err error) bool {
	text := strings.ToLower(string(out))
	if err != nil {
		text += " " + strings.ToLower(err.Error())
	}
	return strings.Contains(text, "permission denied")
}

func (c *Collector) samples(now time.Time, parts map[string][]byte) ([]model.Sample, error) {
	var samples []model.Sample
	var first error
	note := func(err error) {
		if err != nil && first == nil {
			first = err
		}
	}
	add := func(name string, labels []model.Label, value float64) {
		samples = append(samples, model.Sample{
			Series: model.Series{Name: name, Labels: labels},
			Time:   now,
			Value:  value,
		})
	}
	target := []model.Label{{Name: model.LabelTarget, Value: c.identity}}
	if b, ok := parts["loadavg"]; ok {
		load, err := parse.ParseLoadavg(b)
		note(err)
		if err == nil {
			add(model.MetricLoad1, target, load.One)
			add(model.MetricLoad5, target, load.Five)
			add(model.MetricLoad15, target, load.Fifteen)
		}
	}
	if b, ok := parts["stat"]; ok {
		stat, err := parse.ParseProcStat(b)
		note(err)
		if err == nil {
			if c.haveCPU {
				if pct, ok := cpuPercent(c.prevCPU, stat.Aggregate); ok {
					add(model.MetricCPUPercent, target, pct)
				}
			}
			c.prevCPU = stat.Aggregate
			c.haveCPU = true
		}
	}
	if b, ok := parts["meminfo"]; ok {
		mem, err := parse.ParseMemInfo(b)
		note(err)
		if err == nil {
			add(model.MetricMemTotalBytes, target, float64(mem.Total))
			// MemAvailable can exceed MemTotal. Used is zero in that case,
			// matching hoststat, so the uint64 subtract does not wrap.
			used := uint64(0)
			if mem.Total > mem.Available {
				used = mem.Total - mem.Available
			}
			add(model.MetricMemUsedBytes, target, float64(used))
		}
	}
	if b, ok := parts["sysctl"]; ok {
		sc, err := parse.ParseSysctl(b)
		note(err)
		if err == nil {
			add(model.MetricLoad1, target, sc.Load.One)
			add(model.MetricLoad5, target, sc.Load.Five)
			add(model.MetricLoad15, target, sc.Load.Fifteen)
			add(model.MetricMemTotalBytes, target, float64(sc.MemBytes))
		}
	}
	if b, ok := parts["vmstat"]; ok {
		st, err := parse.ParseVMStat(b)
		note(err)
		if err == nil {
			free := (st.Free + st.Speculative) * st.PageBytes
			// Total comes from sysctl on the same poll. If it was stored,
			// used is total minus free when free does not exceed it.
			var total float64
			for _, sample := range samples {
				if sample.Series.Name == model.MetricMemTotalBytes {
					total = sample.Value
				}
			}
			if total > 0 && float64(free) <= total {
				add(model.MetricMemUsedBytes, target, total-float64(free))
			}
		}
	}
	if b, ok := parts["df"]; ok {
		rows, err := parse.ParseDF(b)
		note(err)
		if err == nil {
			for _, row := range rows {
				if skipFS(row.Name) {
					continue
				}
				if row.BlockSize == 0 {
					note(fmt.Errorf("parse: df block size"))
					continue
				}
				labels := append(append([]model.Label{}, target...), model.Label{Name: model.LabelMount, Value: row.Mount})
				add(model.MetricDiskUsedBytes, labels, float64(row.Used*row.BlockSize))
				add(model.MetricDiskFreeBytes, append([]model.Label{}, labels...), float64(row.Available*row.BlockSize))
			}
		}
	}
	if b, ok := parts["netdev"]; ok {
		devs, err := parse.ParseNetDev(b)
		note(err)
		if err == nil {
			samples = append(samples, c.netSamples(now, target, devs)...)
		}
	}
	if b, ok := parts["netstat"]; ok {
		ifaces, err := parse.ParseNetstatIB(b)
		note(err)
		if err == nil {
			devs := make([]parse.Iface, 0, len(ifaces))
			for _, iface := range ifaces {
				devs = append(devs, parse.Iface{Name: iface.Name, RxBytes: iface.RxBytes, TxBytes: iface.TxBytes, RxPackets: iface.RxPackets, TxPackets: iface.TxPackets, RxErrs: iface.RxErrors, TxErrs: iface.TxErrors})
			}
			samples = append(samples, c.netSamples(now, target, devs)...)
		}
	}
	if b, ok := parts["cim"]; ok {
		cim, err := parse.ParseCIM(b)
		note(err)
		if err == nil {
			if cim.CPUKnown {
				add(model.MetricCPUPercent, target, cim.CPUPercent)
			}
			add(model.MetricMemTotalBytes, target, float64(cim.MemTotal))
			add(model.MetricMemUsedBytes, target, float64(cim.MemTotal-cim.MemFree))
			for _, disk := range cim.Disks {
				labels := append(append([]model.Label{}, target...), model.Label{Name: model.LabelMount, Value: disk.ID})
				used := disk.Size - disk.Free
				add(model.MetricDiskUsedBytes, labels, float64(used))
				add(model.MetricDiskFreeBytes, append([]model.Label{}, labels...), float64(disk.Free))
			}
			for _, net := range cim.Nets {
				labels := append(append([]model.Label{}, target...), model.Label{Name: model.LabelInterface, Value: net.Name})
				add(model.MetricNetRxBps, labels, float64(net.RxPerSec))
				add(model.MetricNetTxBps, append([]model.Label{}, labels...), float64(net.TxPerSec))
			}
		}
	}
	for _, name := range expected(c.profile) {
		if _, ok := parts[name]; !ok && first == nil {
			first = fmt.Errorf("ssh: missing %s", name)
		}
	}
	return samples, first
}

func expected(profile string) []string {
	switch profile {
	case ProfileLinux:
		return []string{"loadavg", "stat", "meminfo", "netdev", "df"}
	case ProfileMacOS:
		return []string{"sysctl", "vmstat", "df", "netstat"}
	case ProfileWindows:
		return []string{"cim"}
	default:
		return nil
	}
}

func (c *Collector) netSamples(now time.Time, target []model.Label, devs []parse.Iface) []model.Sample {
	var samples []model.Sample
	next := map[string]netSnap{}
	for _, dev := range devs {
		if loopback(dev.Name) {
			continue
		}
		labels := append(append([]model.Label{}, target...), model.Label{Name: model.LabelInterface, Value: dev.Name})
		samples = append(samples,
			model.Sample{Series: model.Series{Name: model.MetricNetRxBytes, Labels: labels}, Time: now, Value: float64(dev.RxBytes)},
			model.Sample{Series: model.Series{Name: model.MetricNetTxBytes, Labels: append([]model.Label{}, labels...)}, Time: now, Value: float64(dev.TxBytes)},
		)
		if prev, ok := c.prevNet[dev.Name]; ok && c.prevNetAt.Before(now) {
			dt := now.Sub(c.prevNetAt)
			if rate, ok := perSec(prev.rx, dev.RxBytes, dt); ok {
				samples = append(samples, model.Sample{Series: model.Series{Name: model.MetricNetRxBps, Labels: append([]model.Label{}, labels...)}, Time: now, Value: rate})
			}
			if rate, ok := perSec(prev.tx, dev.TxBytes, dt); ok {
				samples = append(samples, model.Sample{Series: model.Series{Name: model.MetricNetTxBps, Labels: append([]model.Label{}, labels...)}, Time: now, Value: rate})
			}
		}
		next[dev.Name] = netSnap{rx: dev.RxBytes, tx: dev.TxBytes}
	}
	c.prevNet = next
	c.prevNetAt = now
	return samples
}

func cpuPercent(prev, cur parse.CPU) (float64, bool) {
	prevTotal, err := prev.Total()
	if err != nil {
		return 0, false
	}
	curTotal, err := cur.Total()
	if err != nil || curTotal < prevTotal {
		return 0, false
	}
	prevIdle, err := prev.IdleAll()
	if err != nil {
		return 0, false
	}
	curIdle, err := cur.IdleAll()
	if err != nil || curIdle < prevIdle {
		return 0, false
	}
	total := curTotal - prevTotal
	if total == 0 {
		return 0, false
	}
	idle := curIdle - prevIdle
	if idle > total {
		return 0, false
	}
	return float64(total-idle) / float64(total) * 100, true
}

func perSec(prev, cur uint64, dt time.Duration) (float64, bool) {
	if dt <= 0 || cur < prev {
		return 0, false
	}
	return float64(cur-prev) / dt.Seconds(), true
}

func skipFS(name string) bool {
	switch name {
	case "tmpfs", "devtmpfs", "devfs", "shm", "none", "proc", "sysfs":
		return true
	default:
		return false
	}
}

func loopback(name string) bool {
	return name == "lo" || name == "lo0"
}
