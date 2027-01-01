// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

// Package smart collects disk health over SSH (requirements 5.5.1 and 6.5).
//
// It runs smartctl and hands the bytes to internal/parse. A disk that
// smartctl left in standby is skipped, not failed. Alerts are returned on
// the collector Result for the scheduler to store.
package smart

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/seanmcadam/barnacle/internal/alert"
	"github.com/seanmcadam/barnacle/internal/clock"
	"github.com/seanmcadam/barnacle/internal/collect"
	"github.com/seanmcadam/barnacle/internal/collect/ssh"
	"github.com/seanmcadam/barnacle/internal/model"
	"github.com/seanmcadam/barnacle/internal/parse"
)

// Options configures a Collector. Interval is the SMART period. The first
// poll runs immediately. Temperature nil means no temperature alert.
type Options struct {
	Name        string
	Address     string
	Port        int
	User        string
	Profile     string
	Timeout     time.Duration
	Interval    time.Duration
	Temperature *alert.Threshold
	Slots       *ssh.Slots
	Runner      ssh.Runner
	Clock       clock.Clock
}

// Collector polls SMART on one PC.
type Collector struct {
	name      string
	identity  string
	address   string
	port      int
	user      string
	profile   string
	timeout   time.Duration
	interval  time.Duration
	temp      *alert.Threshold
	slots     *ssh.Slots
	runner    ssh.Runner
	clock     clock.Clock
	last      time.Time
	failSince time.Time
	prev      map[string]parse.Disk
}

var _ collect.Collector = (*Collector)(nil)

// New returns a collector.
func New(opt Options) (*Collector, error) {
	if opt.Name == "" || opt.Address == "" || opt.User == "" {
		return nil, errors.New("smart: name, address, and user are required")
	}
	if opt.Slots == nil || opt.Runner == nil {
		return nil, errors.New("smart: slots and runner are required")
	}
	switch opt.Profile {
	case ssh.ProfileLinux, ssh.ProfileMacOS, ssh.ProfileWindows:
	default:
		return nil, fmt.Errorf("smart: profile %q", opt.Profile)
	}
	port := opt.Port
	if port == 0 {
		port = 22
	}
	timeout := opt.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	interval := opt.Interval
	if interval <= 0 {
		interval = time.Hour
	}
	clk := opt.Clock
	if clk == nil {
		clk = clock.Real{}
	}
	var temp *alert.Threshold
	if opt.Temperature != nil {
		cp := *opt.Temperature
		temp = &cp
	}
	return &Collector{
		name: opt.Name, identity: collect.LiteralIdentity(opt.Address), address: opt.Address, port: port, user: opt.User,
		profile: opt.Profile, timeout: timeout, interval: interval, temp: temp,
		slots: opt.Slots, runner: opt.Runner, clock: clk,
		prev: map[string]parse.Disk{},
	}, nil
}

// Name is the target name. The scheduler joins this collector with ping,
// so the name here is not the scheduler name.
func (c *Collector) Name() string { return c.name }

// Identity is the canonical IP written on SMART samples and alerts.
func (c *Collector) Identity() string { return c.identity }

// Collect scans disks and reads each one with smartctl -j -a -n standby.
// The scan device type is passed as -d when smartctl reported one.
// A standby disk adds no sample and no alert. The period skips work until
// Interval has elapsed; the first call does not skip. A dial error, a
// runner error, a failed scan, or a canceled context does not start the
// interval, so the next poll retries instead of waiting out the hour.
// Each scan and each disk has its own Timeout, so one stuck disk does not
// keep the remaining disks from being read.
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
	now := c.clock.Now()
	if !c.last.IsZero() && now.Sub(c.last) < c.interval {
		return collect.Result{Success: true}, nil
	}
	slot, ok := c.slots.Get(c.name)
	if !ok || slot.Signer == nil {
		return c.noted(collect.Result{Success: true, Problem: errors.New("smart: key is not loaded")}), nil
	}
	if slot.Pinned == "" {
		return c.noted(collect.Result{Success: true, Problem: errors.New("smart: host key is not pinned")}), nil
	}
	dial := ssh.Dial{
		Address: c.address, Port: c.port, User: c.user,
		Signer: slot.Signer, Timeout: c.timeout, Pinned: slot.Pinned,
	}
	scanCmd := ssh.SmartScanCommand(c.profile)
	scanCtx, scanCancel := context.WithTimeout(ctx, c.timeout)
	res, err := c.runner.Run(scanCtx, dial, []string{scanCmd})
	scanCancel()
	if err != nil {
		if errors.Is(ctx.Err(), context.Canceled) {
			return collect.Result{}, ctx.Err()
		}
		return c.noted(collect.Result{Success: true, Problem: fmt.Errorf("smart: %w", err)}), nil
	}
	if len(res.Commands) != 1 {
		return c.noted(collect.Result{Success: true, Problem: errors.New("smart: no scan output")}), nil
	}
	devs, err := parse.ParseSmartScan(res.Commands[0].Output)
	if err != nil {
		return c.noted(collect.Result{Success: true, Problem: fmt.Errorf("smart: %w", err)}), nil
	}
	var samples []model.Sample
	var alerts []model.Alert
	var problem error
	finished := true
	for _, dev := range devs {
		if err := ctx.Err(); err != nil {
			if errors.Is(err, context.Canceled) {
				return collect.Result{}, err
			}
			finished = false
			if problem == nil {
				problem = fmt.Errorf("smart: %w", err)
			}
			break
		}
		if err := ssh.ValidDevice(dev.Name); err != nil {
			if problem == nil {
				problem = err
			}
			continue
		}
		cmd, err := ssh.SmartDiskCommand(c.profile, dev.Name, dev.Type)
		if err != nil {
			if problem == nil {
				problem = err
			}
			continue
		}
		diskCtx, diskCancel := context.WithTimeout(ctx, c.timeout)
		one, err := c.runner.Run(diskCtx, dial, []string{cmd})
		diskCancel()
		if err != nil {
			if errors.Is(ctx.Err(), context.Canceled) {
				return collect.Result{}, ctx.Err()
			}
			if problem == nil {
				problem = fmt.Errorf("smart: %s: %w", dev.Name, err)
			}
			continue
		}
		if len(one.Commands) != 1 {
			continue
		}
		disk, err := parse.ParseSmartctl(one.Commands[0].Output)
		if err != nil {
			if problem == nil {
				problem = fmt.Errorf("smart: %s: %w", dev.Name, err)
			}
			continue
		}
		if disk.Name == "" {
			disk.Name = dev.Name
		}
		if disk.Skipped != "" {
			continue
		}
		samples = append(samples, samplesOf(c.identity, disk, now)...)
		var prev *parse.Disk
		if old, ok := c.prev[disk.Name]; ok {
			prev = &old
		}
		alerts = append(alerts, Alerts(prev, disk, now, c.identity, c.temp)...)
		c.prev[disk.Name] = disk
	}
	if finished {
		c.last = now
	}
	return c.noted(collect.Result{Samples: samples, Success: true, Problem: problem, Alerts: alerts}), nil
}

func (c *Collector) noted(res collect.Result) collect.Result {
	return collect.AttachCollect(res, c.identity, model.MetricSMARTCollectOK, model.BlobSMARTCollect, c.clock.Now(), &c.failSince)
}

func samplesOf(target string, disk parse.Disk, now time.Time) []model.Sample {
	labels := []model.Label{
		{Name: model.LabelTarget, Value: target},
		{Name: model.LabelDisk, Value: disk.Name},
	}
	var out []model.Sample
	add := func(name string, value float64) {
		out = append(out, model.Sample{
			Series: model.Series{Name: name, Labels: append([]model.Label{}, labels...)},
			Time:   now,
			Value:  value,
		})
	}
	if disk.HealthKnown {
		v := 0.0
		if disk.HealthPass {
			v = 1
		}
		add(model.MetricSmartHealthOK, v)
	}
	if disk.TemperatureKnown {
		add(model.MetricSmartTemperatureC, disk.Temperature)
	}
	if disk.PowerOnKnown {
		add(model.MetricSmartPowerOnHours, disk.PowerOnHours)
	}
	if disk.ReallocatedKnown {
		add(model.MetricSmartReallocated, float64(disk.Reallocated))
	}
	if disk.ReportedUncorrectKnown {
		add(model.MetricSmartReportedUncorrect, float64(disk.ReportedUncorrect))
	}
	if disk.CommandTimeoutKnown {
		add(model.MetricSmartCommandTimeout, float64(disk.CommandTimeout))
	}
	if disk.PendingKnown {
		add(model.MetricSmartPending, float64(disk.Pending))
	}
	if disk.OfflineUncorrectableKnown {
		add(model.MetricSmartOfflineUncorrectable, float64(disk.OfflineUncorrectable))
	}
	if disk.UDMACRCKnown {
		add(model.MetricSmartUDMACRC, float64(disk.UDMACRC))
	}
	if disk.ErrorLogKnown {
		add(model.MetricSmartErrorLogCount, float64(disk.ErrorLogCount))
	}
	if disk.CriticalWarningKnown {
		add(model.MetricSmartCriticalWarning, float64(disk.CriticalWarning))
	}
	if disk.MediaErrorsKnown {
		add(model.MetricSmartMediaErrors, float64(disk.MediaErrors))
	}
	if disk.ErrLogEntriesKnown {
		add(model.MetricSmartErrLogEntries, float64(disk.ErrLogEntries))
	}
	if disk.PercentageUsedKnown {
		add(model.MetricSmartPercentageUsed, disk.PercentageUsed)
	}
	if disk.AvailableSpareKnown {
		add(model.MetricSmartAvailableSpare, disk.AvailableSpare)
	}
	if disk.SpareThresholdKnown {
		add(model.MetricSmartSpareThreshold, disk.SpareThreshold)
	}
	if disk.SelfTestKnown {
		v := 0.0
		if disk.SelfTestPass {
			v = 1
		}
		add(model.MetricSmartSelfTestOK, v)
	}
	return out
}
