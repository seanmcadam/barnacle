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
	store, err := openDumpMetricStore(file.Config)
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

// openDumpMetricStore opens dump storage. Tests replace it to inject Close errors.
var openDumpMetricStore = openDumpStore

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
		key, err := dumpMonitorKey(ctx, store, monitor)
		if err != nil {
			return err
		}
		outages, err := dumpOutages(ctx, store, monitor, key)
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
	now, found, err := dumpNewest(ctx, store, series)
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
		key, err := readKey(ctx, store, config.Monitor{Name: target.ScheduleName(), Kind: config.KindPing, Address: target.Address})
		if err != nil {
			return err
		}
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
		if !found[i].ok || dumpEmptyTarget(item) {
			continue
		}
		sample := found[i].sample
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
	found := make([]dumpLatest, len(series))
	var newest time.Time
	for i, item := range series {
		sample, ok, err := store.LatestSample(ctx, item, time.Time{})
		if err != nil {
			return time.Time{}, nil, err
		}
		found[i] = dumpLatest{sample: sample, ok: ok}
		if ok && sample.Time.After(newest) {
			newest = sample.Time
		}
	}
	return newest, found, nil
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
// the same way the collectors resolve it. When lookup fails, dump
// recovers the IP from store metadata or series labels so a hostname
// target still reads the IP-keyed rows collectors already wrote.
func readKey(ctx context.Context, store storage.Store, m config.Monitor) (string, error) {
	if m.Kind == config.KindHost {
		return collect.HostIdentity, nil
	}
	if key := monitorIdentity(m.Address); key != "" {
		return key, nil
	}
	if store != nil {
		if key, err := storeIdentity(ctx, store, m); err != nil {
			return "", err
		} else if key != "" {
			return key, nil
		}
	}
	return m.Name, nil
}

func dumpMonitorKey(ctx context.Context, store storage.Store, m config.Monitor) (string, error) {
	key, err := readKey(ctx, store, m)
	if err != nil {
		return "", err
	}
	if m.Check == "" || key == "" {
		return key, nil
	}
	return model.CheckTarget(key, m.Check), nil
}

func dumpDeviceLine(m config.Monitor, key string) string {
	device := key
	if parsed, _, ok := model.SplitCheckTarget(key); ok {
		device = parsed
	}
	if m.Check == "" {
		return "device target=" + device
	}
	return "device target=" + device + " check=" + m.Check
}

// storeIdentity finds the canonical IP collectors stored for m when DNS
// is unavailable. Device metadata is keyed by IP. Check series carry the
// check name beside that IP. A hostname that changed address leaves more
// than one matching IP; the IP with the newest sample is the current key.
func storeIdentity(ctx context.Context, store storage.Store, m config.Monitor) (string, error) {
	series, err := store.ListSeries(ctx)
	if err != nil {
		return "", err
	}
	metaOK := make(map[string]bool)
	var best string
	var bestTime time.Time
	for _, item := range series {
		var ip, check string
		for _, label := range item.Labels {
			switch label.Name {
			case model.LabelTarget:
				ip = label.Value
			case model.LabelCheck:
				check = label.Value
			}
		}
		canon, err := model.CanonicalIP(ip)
		if err != nil {
			continue
		}
		if m.Check != "" {
			if check != m.Check {
				continue
			}
		} else {
			ok, seen := metaOK[canon]
			if !seen {
				meta, found, err := store.GetTargetMeta(ctx, canon)
				if err != nil {
					return "", err
				}
				ok = found && meta.Name == m.Name
				metaOK[canon] = ok
			}
			if !ok {
				continue
			}
		}
		sample, found, err := store.LatestSample(ctx, item, time.Time{})
		if err != nil {
			return "", err
		}
		if best == "" {
			best = canon
			if found {
				bestTime = sample.Time
			}
			continue
		}
		if found && (bestTime.IsZero() || sample.Time.After(bestTime)) {
			best = canon
			bestTime = sample.Time
		}
	}
	return best, nil
}

func dumpOutages(ctx context.Context, store storage.Store, m config.Monitor, key string) ([]model.Outage, error) {
	keys := []string{key}
	add := func(candidate string) {
		if candidate == "" {
			return
		}
		for _, existing := range keys {
			if existing == candidate {
				return
			}
		}
		keys = append(keys, candidate)
	}
	if m.Check != "" {
		add(m.Name)
		if m.Address != "" {
			add(model.CheckTarget(m.Address, m.Check))
		}
	} else {
		add(m.Name)
		add(m.Address)
	}
	var out []model.Outage
	seen := make(map[string]struct{})
	for _, candidate := range keys {
		rows, err := store.ListOutages(ctx, candidate)
		if err != nil {
			return nil, err
		}
		for _, row := range rows {
			id := row.Target + "\x00" + row.Start.UTC().Format(time.RFC3339Nano)
			if _, ok := seen[id]; ok {
				continue
			}
			seen[id] = struct{}{}
			out = append(out, row)
		}
	}
	return out, nil
}

func dumpOutageTarget(target string) string {
	if device, check, ok := model.SplitCheckTarget(target); ok {
		return "target=" + device + " check=" + check
	}
	return "target=" + target
}

func dumpEmptyTarget(series model.Series) bool {
	for _, label := range series.Labels {
		if label.Name == model.LabelTarget {
			return label.Value == ""
		}
	}
	return false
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
