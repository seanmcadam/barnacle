// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/model"
	"github.com/seanmcadam/barnacle/internal/storage"
	"github.com/seanmcadam/barnacle/internal/storage/mem"
	"github.com/seanmcadam/barnacle/internal/storage/pebble"
)

func TestDumpMissingConfigDoesNotCreateFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "missing.json")
	t.Setenv("BARNACLE_CONFIG", path)

	var stdout, stderr bytes.Buffer
	code := run(&stdout, &stderr, []string{"dump"})
	if code != 1 {
		t.Fatalf("code %d, stderr %q", code, stderr.String())
	}
	if stdout.Len() != 0 {
		t.Fatalf("stdout %q", stdout.String())
	}
	if !strings.Contains(stderr.String(), "missing.json") {
		t.Fatalf("stderr %q", stderr.String())
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("dump created a missing config")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("dump created files: %v", entries)
	}
}

func TestDumpMissingConfigDoesNotCreateParent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "no-such-dir", "missing.json")
	var stdout, stderr bytes.Buffer
	code := dump(&stdout, &stderr, options{ConfigPath: path})
	if code != 1 {
		t.Fatalf("code %d, stderr %q", code, stderr.String())
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("dump created a missing config")
	}
	if _, err := os.Stat(filepath.Dir(path)); !os.IsNotExist(err) {
		t.Fatal("dump created the missing config directory")
	}
}

func TestDumpDoesNotRewriteConfigOrCreateKeys(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	raw := []byte("{\"targets\":[{\"name\":\"gateway\",\"address\":\"192.0.2.1\"}]}\n")
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	code := dump(&stdout, &stderr, options{ConfigPath: path})
	if code != 0 {
		t.Fatalf("code %d, stderr %q", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "device target=192.0.2.1 state=up") {
		t.Fatalf("stdout %q", stdout.String())
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, raw) {
		t.Fatalf("dump rewrote the config:\n%s", got)
	}
	if _, err := os.Stat(filepath.Join(dir, "keys")); !os.IsNotExist(err) {
		t.Fatal("dump created the keys directory")
	}
}

func TestDumpInvalidConfigIsNotRewritten(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	raw := []byte("{\"clock\":\"99\"}\n")
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	code := dump(&stdout, &stderr, options{ConfigPath: path})
	if code != 1 {
		t.Fatalf("code %d, stderr %q", code, stderr.String())
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, raw) {
		t.Fatal("dump rewrote an invalid config")
	}
}

func TestDumpMissingStoreIsNotCreated(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	storeDir := filepath.Join(dir, "metrics")
	cfg := config.Default()
	cfg.StoragePath = storeDir
	cfg.Targets = []config.Target{{Name: "gateway", Address: "192.0.2.1"}}
	if err := config.Save(path, cfg); err != nil {
		t.Fatal(err)
	}
	saved, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	code := dump(&stdout, &stderr, options{ConfigPath: path})
	if code != 1 {
		t.Fatalf("code %d, stderr %q", code, stderr.String())
	}
	if _, err := os.Stat(storeDir); !os.IsNotExist(err) {
		t.Fatal("dump created a missing metric store")
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, saved) {
		t.Fatal("dump rewrote the config after a missing store")
	}
	if _, err := os.Stat(filepath.Join(dir, "keys")); !os.IsNotExist(err) {
		t.Fatal("dump created the keys directory")
	}
}

func TestDumpLeavesStoreDirectoryUnchanged(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	storeDir := filepath.Join(dir, "metrics")
	cfg := config.Default()
	cfg.StoragePath = storeDir
	cfg.Targets = []config.Target{{Name: "gateway", Address: "192.0.2.1"}}
	if err := config.Save(path, cfg); err != nil {
		t.Fatal(err)
	}
	store, err := pebble.Open(storeDir)
	if err != nil {
		t.Fatal(err)
	}
	when := time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)
	if err := store.AppendSamples(context.Background(), []model.Sample{{
		Series: model.Series{Name: "ping_unreachable", Labels: []model.Label{{Name: model.LabelTarget, Value: "gateway"}}},
		Time:   when,
		Value:  0,
	}}); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadDir(storeDir)
	if err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	code := dump(&stdout, &stderr, options{ConfigPath: path})
	if code != 0 {
		t.Fatalf("code %d, stderr %q", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "sample series=ping_unreachable target=gateway time=2026-12-10T17:00:00Z value=0") {
		t.Fatalf("stdout %q", stdout.String())
	}
	after, err := os.ReadDir(storeDir)
	if err != nil {
		t.Fatal(err)
	}
	if dirNames(before) != dirNames(after) {
		t.Fatalf("dump changed the store from %s to %s", dirNames(before), dirNames(after))
	}
}

func TestDumpPrintsLogsTrapsAlertsAndLatestSample(t *testing.T) {
	store, err := mem.Open()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	ctx := context.Background()
	start := time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)
	series := model.Series{Name: "ping_rtt_avg_ms", Labels: []model.Label{{Name: model.LabelTarget, Value: "192.0.2.1"}}}
	if err := store.AppendSamples(ctx, []model.Sample{
		{Series: series, Time: start, Value: 1.5},
		{Series: series, Time: start.Add(time.Minute), Value: 2.25},
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.AppendAlerts(ctx, []model.Alert{
		{Time: start, Target: "192.0.2.1", Name: "latency", State: model.StateWarn, Message: "high"},
		{Time: start.Add(time.Minute), Target: "nas", Name: "disk", State: model.StateCritical, Message: "full"},
		{Time: start.Add(2 * time.Minute), Target: "192.0.2.1", Name: "latency", State: model.StateRecovered, Message: "ok"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.AppendLogs(ctx, []model.LogEvent{
		{Time: start, Host: "pi", Facility: 16, Severity: 3, Message: "link  down"},
		{Time: start.Add(time.Minute), Host: "nas", Facility: 1, Severity: 4, Message: "warn"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.AppendTraps(ctx, []model.TrapEvent{{
		Time: start, Source: "192.0.2.1", OID: "1.3.6.1.6.3.1.1.5.3", Name: "linkDown",
		VarBinds: []model.VarBind{{OID: "1.3.6.1.2.1.2.2.1.1.2", Value: "2"}},
	}}); err != nil {
		t.Fatal(err)
	}
	if err := store.PutOutage(ctx, model.Outage{Target: "192.0.2.1/eth0", Start: start}); err != nil {
		t.Fatal(err)
	}

	cfg := config.Default()
	cfg.Targets = []config.Target{{
		Name:    "gateway",
		Address: "192.0.2.1",
		SNMP:    &config.SNMP{Interfaces: []config.Interface{{Name: "eth0"}}},
	}}
	var out bytes.Buffer
	if err := writeDump(&out, store, cfg); err != nil {
		t.Fatal(err)
	}
	got := out.String()
	want := strings.Join([]string{
		"device target=192.0.2.1 state=up",
		"alert time=2026-12-10T17:02:00Z target=192.0.2.1 name=latency state=recovered message=ok",
		"alert time=2026-12-10T17:01:00Z target=nas name=disk state=critical message=full",
		"log time=2026-12-10T17:00:00Z host=pi facility=16 severity=3 message=link down",
		"log time=2026-12-10T17:01:00Z host=nas facility=1 severity=4 message=warn",
		"trap time=2026-12-10T17:00:00Z source=192.0.2.1 oid=1.3.6.1.6.3.1.1.5.3 name=linkDown 1.3.6.1.2.1.2.2.1.1.2=2",
		"interface device=192.0.2.1 name=eth0 state=down",
		"outage target=192.0.2.1/eth0 start=2026-12-10T17:00:00Z end=- duration=-",
		"sample series=ping_rtt_avg_ms target=192.0.2.1 time=2026-12-10T17:01:00Z value=2.25",
		"",
	}, "\n")
	if got != want {
		t.Fatalf("dump\n%s\nwant\n%s", got, want)
	}
}

func TestDumpPrintsCanonicalIP(t *testing.T) {
	t.Run("dump: devices and samples print the canonical IP", func(t *testing.T) {
		store, err := mem.Open()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = store.Close() })
		ctx := context.Background()
		when := time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)
		v4 := model.Series{Name: "ping_rtt_avg_ms", Labels: []model.Label{{Name: model.LabelTarget, Value: "192.0.2.1"}}}
		v6 := model.Series{Name: "ping_unreachable", Labels: []model.Label{{Name: model.LabelTarget, Value: "2001:db8::1"}}}
		if err := store.AppendSamples(ctx, []model.Sample{
			{Series: v4, Time: when, Value: 2.5},
			{Series: v6, Time: when, Value: 0},
		}); err != nil {
			t.Fatal(err)
		}
		if err := store.PutOutage(ctx, model.Outage{Target: "192.0.2.1", Start: when}); err != nil {
			t.Fatal(err)
		}
		if err := store.PutOutage(ctx, model.Outage{Target: "192.0.2.1/eth0", Start: when}); err != nil {
			t.Fatal(err)
		}
		cfg := config.Default()
		cfg.Targets = []config.Target{
			{
				Name:    "gateway",
				Address: "::ffff:192.0.2.1",
				SNMP:    &config.SNMP{Interfaces: []config.Interface{{Name: "eth0"}}},
			},
			{Name: "edge", Address: "2001:0db8:0000:0000:0000:0000:0000:0001"},
		}
		var out bytes.Buffer
		if err := writeDump(&out, store, cfg); err != nil {
			t.Fatal(err)
		}
		got := out.String()
		for _, part := range []string{
			"device target=192.0.2.1 state=down",
			"outage target=192.0.2.1 start=2026-12-10T17:00:00Z end=- duration=-",
			"device target=2001:db8::1 state=up",
			"interface device=192.0.2.1 name=eth0 state=down",
			"outage target=192.0.2.1/eth0 start=2026-12-10T17:00:00Z end=- duration=-",
			"sample series=ping_rtt_avg_ms target=192.0.2.1 time=2026-12-10T17:00:00Z value=2.5",
			"sample series=ping_unreachable target=2001:db8::1 time=2026-12-10T17:00:00Z value=0",
		} {
			if !strings.Contains(got, part) {
				t.Fatalf("dump missing %q\n%s", part, got)
			}
		}
		for _, part := range []string{"target=gateway", "target=edge", "::ffff:192.0.2.1", "2001:0db8:"} {
			if strings.Contains(got, part) {
				t.Fatalf("dump kept %q\n%s", part, got)
			}
		}
	})
}

func TestDumpStreamsHistoryWithoutBulkLoads(t *testing.T) {
	inner, err := mem.Open()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = inner.Close() })
	ctx := context.Background()
	start := time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)
	series := model.Series{Name: "ping_rtt_avg_ms", Labels: []model.Label{{Name: model.LabelTarget, Value: "gateway"}}}

	const n = 400
	samples := make([]model.Sample, n)
	alerts := make([]model.Alert, n)
	logs := make([]model.LogEvent, n)
	traps := make([]model.TrapEvent, n)
	for i := 0; i < n; i++ {
		when := start.Add(time.Duration(i) * 2 * time.Hour)
		samples[i] = model.Sample{Series: series, Time: when, Value: float64(i)}
		state := model.StateWarn
		if i == n-1 {
			state = model.StateRecovered
		}
		alerts[i] = model.Alert{Time: when, Target: "gateway", Name: "latency", State: state, Message: "n"}
		logs[i] = model.LogEvent{Time: when, Host: "pi", Facility: 16, Severity: 6, Message: "tick"}
		traps[i] = model.TrapEvent{Time: when, Source: "192.0.2.1", OID: "1.3.6.1.6.3.1.1.5.3", Name: "linkDown"}
	}
	if err := inner.AppendSamples(ctx, samples); err != nil {
		t.Fatal(err)
	}
	if err := inner.AppendAlerts(ctx, alerts); err != nil {
		t.Fatal(err)
	}
	if err := inner.AppendLogs(ctx, logs); err != nil {
		t.Fatal(err)
	}
	if err := inner.AppendTraps(ctx, traps); err != nil {
		t.Fatal(err)
	}

	store := &boundedDumpStore{Store: inner}
	cfg := config.Default()
	cfg.Targets = []config.Target{{Name: "gateway", Address: "192.0.2.1"}}
	var out bytes.Buffer
	if err := writeDump(&out, store, cfg); err != nil {
		t.Fatal(err)
	}
	if store.querySamples != 0 || store.queryAlerts != 0 || store.listLogs != 0 || store.queryTraps != 0 {
		t.Fatalf("bulk loads: samples %d alerts %d logs %d traps %d",
			store.querySamples, store.queryAlerts, store.listLogs, store.queryTraps)
	}
	if store.latestSample == 0 || store.scanAlerts == 0 || store.scanLogs == 0 || store.scanTraps == 0 {
		t.Fatalf("streaming reads: latest %d alerts %d logs %d traps %d",
			store.latestSample, store.scanAlerts, store.scanLogs, store.scanTraps)
	}
	if store.alertEvents != n || store.logEvents != n || store.trapEvents != n {
		t.Fatalf("scanned alerts %d logs %d traps %d, want %d", store.alertEvents, store.logEvents, store.trapEvents, n)
	}
	got := out.String()
	last := start.Add(time.Duration(n-1) * 2 * time.Hour).UTC().Format(time.RFC3339Nano)
	for _, part := range []string{
		"alert time=" + last + " target=gateway name=latency state=recovered message=n",
		"log time=" + start.UTC().Format(time.RFC3339Nano) + " host=pi facility=16 severity=6 message=tick",
		"log time=" + last + " host=pi facility=16 severity=6 message=tick",
		"trap time=" + start.UTC().Format(time.RFC3339Nano) + " source=192.0.2.1 oid=1.3.6.1.6.3.1.1.5.3 name=linkDown",
		"trap time=" + last + " source=192.0.2.1 oid=1.3.6.1.6.3.1.1.5.3 name=linkDown",
		"sample series=ping_rtt_avg_ms target=gateway time=" + last + " value=399",
	} {
		if !strings.Contains(got, part) {
			t.Fatalf("dump missing %q\n%s", part, got)
		}
	}
	if strings.Count(got, "\nalert ") != 1 {
		t.Fatalf("dump printed more than the latest alert:\n%s", got)
	}
	if strings.Count(got, "\nlog ") != n {
		t.Fatalf("log lines %d, want %d", strings.Count(got, "\nlog "), n)
	}
	if strings.Count(got, "\ntrap ") != n {
		t.Fatalf("trap lines %d, want %d", strings.Count(got, "\ntrap "), n)
	}
	if strings.Contains(got, "value=0\n") {
		t.Fatalf("dump printed an earlier sample:\n%s", got)
	}
}

func TestDumpPebbleLatestSampleDoesNotScanHistory(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	storeDir := filepath.Join(dir, "metrics")
	cfg := config.Default()
	cfg.StoragePath = storeDir
	cfg.Targets = []config.Target{{Name: "gateway", Address: "192.0.2.1"}}
	if err := config.Save(path, cfg); err != nil {
		t.Fatal(err)
	}
	store, err := pebble.Open(storeDir)
	if err != nil {
		t.Fatal(err)
	}
	series := model.Series{Name: "ping_rtt_avg_ms", Labels: []model.Label{{Name: model.LabelTarget, Value: "gateway"}}}
	base := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	const n = 200
	samples := make([]model.Sample, n)
	for i := 0; i < n; i++ {
		samples[i] = model.Sample{
			Series: series,
			Time:   base.Add(time.Duration(i) * 2 * time.Hour),
			Value:  float64(i),
		}
	}
	if err := store.AppendSamples(context.Background(), samples); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	code := dump(&stdout, &stderr, options{ConfigPath: path})
	if code != 0 {
		t.Fatalf("code %d, stderr %q", code, stderr.String())
	}
	last := samples[n-1]
	want := "sample series=ping_rtt_avg_ms target=gateway time=" + last.Time.UTC().Format(time.RFC3339Nano) + " value=199"
	if !strings.Contains(stdout.String(), want) {
		t.Fatalf("dump %q missing %q", stdout.String(), want)
	}
}

type boundedDumpStore struct {
	storage.Store
	querySamples int
	queryAlerts  int
	listLogs     int
	queryTraps   int
	latestSample int
	scanAlerts   int
	scanLogs     int
	scanTraps    int
	alertEvents  int
	logEvents    int
	trapEvents   int
}

func (s *boundedDumpStore) QuerySamples(ctx context.Context, series model.Series, start, end time.Time) ([]model.Sample, error) {
	s.querySamples++
	return nil, errors.New("dump loaded sample history")
}

func (s *boundedDumpStore) QueryAlerts(ctx context.Context, start, end time.Time) ([]model.Alert, error) {
	s.queryAlerts++
	return nil, errors.New("dump loaded every alert")
}

func (s *boundedDumpStore) ListLogs(ctx context.Context, start, end time.Time) ([]model.LogEvent, error) {
	s.listLogs++
	return nil, errors.New("dump loaded every log")
}

func (s *boundedDumpStore) QueryTraps(ctx context.Context, start, end time.Time) ([]model.TrapEvent, error) {
	s.queryTraps++
	return nil, errors.New("dump loaded every trap")
}

func (s *boundedDumpStore) LatestSample(ctx context.Context, series model.Series, end time.Time) (model.Sample, bool, error) {
	s.latestSample++
	return s.Store.LatestSample(ctx, series, end)
}

func (s *boundedDumpStore) ScanAlerts(ctx context.Context, start, end time.Time, fn func(model.Alert) error) error {
	s.scanAlerts++
	return s.Store.ScanAlerts(ctx, start, end, func(alert model.Alert) error {
		s.alertEvents++
		return fn(alert)
	})
}

func (s *boundedDumpStore) ScanLogs(ctx context.Context, start, end time.Time, fn func(model.LogEvent) error) error {
	s.scanLogs++
	return s.Store.ScanLogs(ctx, start, end, func(event model.LogEvent) error {
		s.logEvents++
		return fn(event)
	})
}

func (s *boundedDumpStore) ScanTraps(ctx context.Context, start, end time.Time, fn func(model.TrapEvent) error) error {
	s.scanTraps++
	return s.Store.ScanTraps(ctx, start, end, func(trap model.TrapEvent) error {
		s.trapEvents++
		return fn(trap)
	})
}

func TestDumpPrintsCheckLabels(t *testing.T) {
	t.Run("dump: DNS and HTTP samples print the check label", func(t *testing.T) {
		store, err := mem.Open()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = store.Close() })
		ctx := context.Background()
		when := time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)
		if err := store.AppendSamples(ctx, []model.Sample{
			{Series: model.Series{Name: model.MetricHTTPOK, Labels: []model.Label{
				{Name: model.LabelTarget, Value: "192.0.2.1"},
				{Name: model.LabelCheck, Value: "admin"},
			}}, Time: when, Value: 1},
			{Series: model.Series{Name: model.MetricHTTPOK, Labels: []model.Label{
				{Name: model.LabelTarget, Value: "192.0.2.1"},
				{Name: model.LabelCheck, Value: "docs"},
			}}, Time: when, Value: 0},
			{Series: model.Series{Name: model.MetricDNSOK, Labels: []model.Label{
				{Name: model.LabelTarget, Value: "192.0.2.1"},
				{Name: model.LabelCheck, Value: "resolver"},
			}}, Time: when, Value: 1},
			{Series: model.Series{Name: model.MetricPingRTTAvg, Labels: []model.Label{
				{Name: model.LabelTarget, Value: "192.0.2.1"},
			}}, Time: when, Value: 2.5},
		}); err != nil {
			t.Fatal(err)
		}
		if err := store.PutOutage(ctx, model.Outage{Target: model.CheckTarget("192.0.2.1", "docs"), Start: when}); err != nil {
			t.Fatal(err)
		}
		cfg := config.Default()
		cfg.Targets = []config.Target{{
			Name: "gw", Address: "192.0.2.1", DownAfter: 1, UpAfter: 1,
			Checks: []config.Check{
				{Name: "admin", Kind: config.KindHTTP, URL: "https://192.0.2.1/admin", Timeout: "5s"},
				{Name: "docs", Kind: config.KindHTTP, URL: "https://192.0.2.1/docs", Timeout: "5s"},
				{Name: "resolver", Kind: config.KindDNS, Server: "192.0.2.1", Query: "example.com", Timeout: "5s"},
			},
		}}
		var out bytes.Buffer
		if err := writeDump(&out, store, cfg); err != nil {
			t.Fatal(err)
		}
		got := out.String()
		for _, part := range []string{
			"device target=192.0.2.1 state=up",
			"device target=192.0.2.1 check=admin state=up",
			"device target=192.0.2.1 check=docs state=down",
			"outage target=192.0.2.1 check=docs start=2026-12-10T17:00:00Z end=- duration=-",
			"sample series=http_ok target=192.0.2.1 check=admin time=2026-12-10T17:00:00Z value=1",
			"sample series=http_ok target=192.0.2.1 check=docs time=2026-12-10T17:00:00Z value=0",
			"sample series=dns_ok target=192.0.2.1 check=resolver time=2026-12-10T17:00:00Z value=1",
			"sample series=ping_rtt_avg_ms target=192.0.2.1 time=2026-12-10T17:00:00Z value=2.5",
		} {
			if !strings.Contains(got, part) {
				t.Fatalf("dump missing %q\n%s", part, got)
			}
		}
		if strings.Contains(got, "sample series=ping_rtt_avg_ms target=192.0.2.1 check=") {
			t.Fatalf("ping series gained a check label\n%s", got)
		}
	})
}

func dirNames(entries []os.DirEntry) string {
	names := make([]string, len(entries))
	for i, entry := range entries {
		names[i] = entry.Name()
	}
	return strings.Join(names, ",")
}
