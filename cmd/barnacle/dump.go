// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package main

import (
	"context"
	"fmt"
	"io"
	"log"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/seanmcadam/barnacle/internal/collect"
	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/model"
	"github.com/seanmcadam/barnacle/internal/storage"
	"github.com/seanmcadam/barnacle/internal/storage/mem"
	"github.com/seanmcadam/barnacle/internal/storage/pebble"
)

func dump(stdout, stderr io.Writer, opt options) int {
	logger := log.New(stderr, "barnacle: ", log.LstdFlags|log.LUTC|log.Lmsgprefix)
	path := configPath(opt)
	file, err := config.Load(path)
	if err != nil {
		logger.Print(err)
		return 1
	}
	store, err := openDumpStore(file.Config)
	if err != nil {
		logger.Print(err)
		return 1
	}
	defer func() {
		if err := store.Close(); err != nil {
			logger.Printf("storage close: %v", err)
		}
	}()
	if err := writeDump(stdout, store, file.Config); err != nil {
		logger.Print(err)
		return 1
	}
	return 0
}

func configPath(opt options) string {
	path := opt.ConfigPath
	if path == "" {
		path = os.Getenv("BARNACLE_CONFIG")
	}
	if path == "" {
		path = config.DefaultPath
	}
	return path
}

// openDumpStore opens metric storage for a dump.
// A missing on-disk store is an error. The open does not create the
// directory or any other file. A pre-v0.3.0 data directory is refused.
func openDumpStore(cfg config.Config) (storage.Store, error) {
	if cfg.Ephemeral() {
		return mem.Open()
	}
	return pebble.OpenReadOnly(cfg.StoragePath)
}

func writeDump(w io.Writer, store storage.Store, cfg config.Config) error {
	ctx := context.Background()
	for _, monitor := range cfg.Monitors() {
		key := dumpMonitorKey(monitor)
		outages, err := store.ListOutages(ctx, key)
		if err != nil {
			return err
		}
		state := "up"
		for _, outage := range outages {
			if outage.End.IsZero() {
				state = "down"
				break
			}
		}
		if _, err := fmt.Fprintf(w, "%s state=%s\n", dumpDeviceLine(monitor, key), state); err != nil {
			return err
		}
		for _, outage := range outages {
			end := "-"
			dur := "-"
			if !outage.End.IsZero() {
				end = stamp(outage.End)
				dur = outage.Duration().String()
			}
			if _, err := fmt.Fprintf(w, "outage %s start=%s end=%s duration=%s\n", dumpOutageTarget(outage.Target), stamp(outage.Start), end, dur); err != nil {
				return err
			}
		}
	}
	latest := make(map[string]model.Alert)
	var order []string
	if err := store.ScanAlerts(ctx, time.Time{}, time.Time{}, func(al model.Alert) error {
		key := al.Target + "\x00" + al.Name
		if _, ok := latest[key]; !ok {
			order = append(order, key)
		}
		latest[key] = al
		return nil
	}); err != nil {
		return err
	}
	for _, key := range order {
		al := latest[key]
		if _, err := fmt.Fprintf(w, "alert time=%s %s name=%s state=%s message=%s\n",
			stamp(al.Time), dumpOutageTarget(al.Target), al.Name, al.State, al.Message); err != nil {
			return err
		}
	}
	series, err := store.ListSeries(ctx)
	if err != nil {
		return err
	}
	now, latest, err := dumpNewest(ctx, store, series)
	if err != nil {
		return err
	}
	interval, err := cfg.PollInterval()
	if err != nil || interval <= 0 {
		interval = 30 * time.Second
	}
	window := interval * 3
	if err := store.ScanLogs(ctx, time.Time{}, time.Time{}, func(event model.LogEvent) error {
		_, err := fmt.Fprintf(w, "log time=%s host=%s facility=%d severity=%d message=%s\n",
			stamp(event.Time), event.Host, event.Facility, event.Severity, oneLine(event.Message))
		return err
	}); err != nil {
		return err
	}
	if err := store.ScanTraps(ctx, time.Time{}, time.Time{}, func(event model.TrapEvent) error {
		_, err := fmt.Fprintf(w, "trap time=%s source=%s oid=%s name=%s%s\n",
			stamp(event.Time), event.Source, event.OID, event.Name, varBindText(event.VarBinds))
		return err
	}); err != nil {
		return err
	}
	for _, target := range cfg.Targets {
		if target.SNMP == nil {
			continue
		}
		key := readKey(config.Monitor{Name: target.Name, Kind: config.KindPing, Address: target.Address})
		for _, iface := range target.SNMP.Interfaces {
			name := model.LinkTarget(key, iface.Name)
			outages, err := store.ListOutages(ctx, name)
			if err != nil {
				return err
			}
			open := false
			for _, outage := range outages {
				if outage.End.IsZero() {
					open = true
					break
				}
			}
			fresh, value, err := dumpSNMPOK(ctx, store, key, iface.Name, now, window)
			if err != nil {
				return err
			}
			state := model.InterfaceState(open, fresh, value)
			if _, err := fmt.Fprintf(w, "interface device=%s name=%s state=%s\n", key, iface.Name, state); err != nil {
				return err
			}
			for _, outage := range outages {
				end := "-"
				dur := "-"
				if !outage.End.IsZero() {
					end = stamp(outage.End)
					dur = outage.Duration().String()
				}
				if _, err := fmt.Fprintf(w, "outage %s start=%s end=%s duration=%s\n", dumpOutageTarget(outage.Target), stamp(outage.Start), end, dur); err != nil {
					return err
				}
			}
		}
	}
	for i, item := range series {
		if !latest[i].ok {
			continue
		}
		sample := latest[i].sample
		if _, err := fmt.Fprintf(w, "sample series=%s%s time=%s value=%s\n",
			item.Name, labelText(item), stamp(sample.Time), strconv.FormatFloat(sample.Value, 'f', -1, 64)); err != nil {
			return err
		}
	}
	return nil
}

type dumpLatest struct {
	sample model.Sample
	ok     bool
}

// dumpNewest is the dump clock. barnacle dump runs offline, so freshness
// is judged against the newest sample in the store rather than wall time.
// A normally stopped store then still shows the last poll as current.
func dumpNewest(ctx context.Context, store storage.Store, series []model.Series) (time.Time, []dumpLatest, error) {
	latest := make([]dumpLatest, len(series))
	var newest time.Time
	for i, item := range series {
		sample, ok, err := store.LatestSample(ctx, item, time.Time{})
		if err != nil {
			return time.Time{}, nil, err
		}
		latest[i] = dumpLatest{sample: sample, ok: ok}
		if ok && sample.Time.After(newest) {
			newest = sample.Time
		}
	}
	return newest, latest, nil
}

func dumpSNMPOK(ctx context.Context, store storage.Store, key, iface string, now time.Time, window time.Duration) (bool, float64, error) {
	if key == "" || iface == "" || now.IsZero() {
		return false, 0, nil
	}
	sample, ok, err := store.LatestSample(ctx, model.Series{
		Name: model.MetricSNMPOK,
		Labels: []model.Label{
			{Name: model.LabelTarget, Value: key},
			{Name: model.LabelInterface, Value: iface},
		},
	}, now.Add(time.Second))
	if err != nil || !ok {
		return false, 0, err
	}
	if sample.Time.Before(now.Add(-window)) {
		return false, 0, nil
	}
	return true, sample.Value, nil
}

// readKey is the canonical IP dump uses for one monitor.
// The local host has no configured address. A hostname is resolved
// the same way the collectors resolve it. Samples print the label
// stored on the series, which collectors write as this same key.
func readKey(m config.Monitor) string {
	if m.Kind == config.KindHost {
		return collect.HostIdentity
	}
	if key := monitorIdentity(m.Address); key != "" {
		return key
	}
	return m.Name
}

func dumpMonitorKey(m config.Monitor) string {
	key := readKey(m)
	if m.Check == "" || key == "" {
		return key
	}
	return model.CheckTarget(key, m.Check)
}

func dumpDeviceLine(m config.Monitor, key string) string {
	if m.Check == "" {
		return "device target=" + readKey(m)
	}
	return "device target=" + readKey(m) + " check=" + m.Check
}

func dumpOutageTarget(target string) string {
	if device, check, ok := model.SplitCheckTarget(target); ok {
		return "target=" + device + " check=" + check
	}
	return "target=" + target
}

func labelText(series model.Series) string {
	var b strings.Builder
	var rest []model.Label
	for _, label := range series.CanonicalLabels() {
		if label.Name == model.LabelTarget {
			_, _ = fmt.Fprintf(&b, " target=%s", label.Value)
			continue
		}
		rest = append(rest, label)
	}
	for _, label := range rest {
		_, _ = fmt.Fprintf(&b, " %s=%s", label.Name, label.Value)
	}
	return b.String()
}

func oneLine(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

func varBindText(binds []model.VarBind) string {
	var b strings.Builder
	for _, vb := range binds {
		fmt.Fprintf(&b, " %s=%s", vb.OID, oneLine(vb.Value))
	}
	return b.String()
}

func stamp(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	return t.UTC().Format(time.RFC3339Nano)
}
