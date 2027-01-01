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
	"io"
	"strings"
	"testing"
	"time"

	"net"

	"github.com/seanmcadam/barnacle/internal/collect"
	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/model"
	"github.com/seanmcadam/barnacle/internal/storage"
	"github.com/seanmcadam/barnacle/internal/storage/mem"
)

func TestDumpWriteErrors(t *testing.T) {
	store, cfg := dumpFixture(t)
	if err := writeDump(dumpFailWriter{}, store, cfg); err == nil {
		t.Fatal("writeDump succeeded on a failing writer")
	}

	var stdout bytes.Buffer
	code := dump(&stdout, dumpFailWriter{}, options{ConfigPath: missingDumpConfig(t)})
	if code != 1 {
		t.Fatalf("missing config code %d", code)
	}

	dir := t.TempDir()
	path := dir + "/config.json"
	saved := config.Default()
	saved.Targets = []config.Target{{Name: "gw", Address: "192.0.2.1"}}
	if err := config.Save(path, saved); err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	if code := dump(dumpFailWriter{}, &stderr, options{ConfigPath: path}); code != 1 {
		t.Fatalf("stdout write code %d stderr %q", code, stderr.String())
	}
	if stderr.Len() == 0 {
		t.Fatal("dump write error was not logged")
	}
}

func TestDumpStoreReadErrors(t *testing.T) {
	inner, cfg := dumpFixture(t)
	cases := []struct {
		name  string
		store storage.Store
	}{
		{"outages", dumpFailStore{Store: inner, listOutages: errors.New("outages")}},
		{"alerts", dumpFailStore{Store: inner, scanAlerts: errors.New("alerts")}},
		{"series", dumpFailStore{Store: inner, listSeries: errors.New("series")}},
		{"latest", dumpFailStore{Store: inner, latest: errors.New("latest")}},
		{"logs", dumpFailStore{Store: inner, scanLogs: errors.New("logs")}},
		{"traps", dumpFailStore{Store: inner, scanTraps: errors.New("traps")}},
		{"snmp latest", dumpFailStore{Store: inner, latest: errors.New("snmp")}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := writeDump(io.Discard, tc.store, cfg); err == nil {
				t.Fatal("expected a store error")
			}
		})
	}
}

func TestDumpClosedOutageHostAndCheckFallback(t *testing.T) {
	store, err := mem.Open()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	ctx := context.Background()
	start := time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)
	end := start.Add(2 * time.Minute)
	if err := store.PutOutage(ctx, model.Outage{Target: "192.0.2.1", Start: start, End: end}); err != nil {
		t.Fatal(err)
	}
	if err := store.PutOutage(ctx, model.Outage{Target: collect.HostIdentity, Start: start}); err != nil {
		t.Fatal(err)
	}
	if err := store.AppendSamples(ctx, []model.Sample{{
		Series: model.Series{Name: "ping_unreachable", Labels: []model.Label{{Name: model.LabelTarget, Value: "192.0.2.1"}}},
		Time:   start, Value: 0,
	}}); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.Host.Enabled = true
	cfg.Interval = "bogus"
	cfg.Targets = []config.Target{{
		Name: "gw", Address: "192.0.2.1",
		Checks: []config.Check{{Name: "admin", Kind: config.KindHTTP, URL: "http://192.0.2.1/admin", Timeout: "1s"}},
		SNMP:   &config.SNMP{Interfaces: []config.Interface{{Name: "eth0"}}},
	}}
	var out bytes.Buffer
	if err := writeDump(&out, store, cfg); err != nil {
		t.Fatal(err)
	}
	got := out.String()
	for _, part := range []string{
		"device target=192.0.2.1 state=up",
		"outage target=192.0.2.1 start=2026-12-10T17:00:00Z end=2026-12-10T17:02:00Z duration=2m0s",
		"device target=127.0.0.1 state=down",
		"device target=192.0.2.1 check=admin state=up",
		"interface device=192.0.2.1 name=eth0 state=no data",
	} {
		if !strings.Contains(got, part) {
			t.Fatalf("dump missing %q\n%s", part, got)
		}
	}
}

func TestDumpStoreIdentityAndReadKey(t *testing.T) {
	prev := identityLookup
	t.Cleanup(func() { identityLookup = prev })
	identityLookup = func(context.Context, string, string) ([]net.IP, error) {
		return nil, errors.New("dns down")
	}

	store, err := mem.Open()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	ctx := context.Background()
	when := time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)
	if err := store.AppendSamples(ctx, []model.Sample{
		{Series: model.Series{Name: model.MetricHTTPOK, Labels: []model.Label{
			{Name: model.LabelTarget, Value: "192.0.2.10"},
			{Name: model.LabelCheck, Value: "admin"},
		}}, Time: when, Value: 1},
		{Series: model.Series{Name: "note", Labels: []model.Label{{Name: model.LabelTarget, Value: "not-an-ip"}}}, Time: when, Value: 1},
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.PutTargetMeta(ctx, model.TargetMeta{IP: "192.0.2.10", Name: "gateway"}); err != nil {
		t.Fatal(err)
	}

	key, err := readKey(ctx, store, config.Monitor{Name: "host", Kind: config.KindHost})
	if err != nil || key != collect.HostIdentity {
		t.Fatalf("host key %q %v", key, err)
	}
	key, err = readKey(ctx, store, config.Monitor{Name: "admin", Kind: config.KindHTTP, Address: "gw.example", Check: "admin"})
	if err != nil || key != "192.0.2.10" {
		t.Fatalf("check key %q %v", key, err)
	}
	key, err = readKey(ctx, nil, config.Monitor{Name: "gateway", Address: "gw.example"})
	if err != nil || key != "gateway" {
		t.Fatalf("nil store key %q %v", key, err)
	}
	if _, err := readKey(ctx, dumpFailStore{Store: store, listSeries: errors.New("series")}, config.Monitor{Name: "gateway", Address: "gw.example"}); err == nil {
		t.Fatal("list series error was ignored")
	}
	if _, err := storeIdentity(ctx, dumpFailStore{Store: store, meta: errors.New("meta")}, config.Monitor{Name: "gateway", Address: "gw.example"}); err == nil {
		t.Fatal("meta error was ignored")
	}

	fresh, value, err := dumpSNMPOK(ctx, store, "", "eth0", when, time.Minute)
	if err != nil || fresh || value != 0 {
		t.Fatalf("empty key fresh=%v value=%v err=%v", fresh, value, err)
	}
	if stamp(time.Time{}) != "-" {
		t.Fatal("zero stamp")
	}
}

func TestConfigPathDefaultAndDumpMissingStoreLog(t *testing.T) {
	t.Setenv("BARNACLE_CONFIG", "")
	if got := configPath(options{}); got != config.DefaultPath {
		t.Fatalf("default path %q", got)
	}
	t.Setenv("BARNACLE_CONFIG", "/tmp/from-env.json")
	if got := configPath(options{}); got != "/tmp/from-env.json" {
		t.Fatalf("env path %q", got)
	}
	if got := configPath(options{ConfigPath: "/tmp/flag.json"}); got != "/tmp/flag.json" {
		t.Fatalf("flag path %q", got)
	}
}

func dumpFixture(t *testing.T) (storage.Store, config.Config) {
	t.Helper()
	store, err := mem.Open()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	ctx := context.Background()
	when := time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)
	if err := store.AppendSamples(ctx, []model.Sample{
		snmpOKSample("192.0.2.1", "eth0", when, 1),
		octetSample("192.0.2.1", "eth0", when, 10),
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.AppendAlerts(ctx, []model.Alert{{
		Time: when, Target: "192.0.2.1", Name: "updown", State: model.StateCritical, Message: "down",
	}}); err != nil {
		t.Fatal(err)
	}
	if err := store.AppendLogs(ctx, []model.LogEvent{{
		Time: when, Host: "pi", Facility: 16, Severity: 3, Message: "down",
	}}); err != nil {
		t.Fatal(err)
	}
	if err := store.AppendTraps(ctx, []model.TrapEvent{{
		Time: when, Source: "192.0.2.1", OID: "1.3.6.1.6.3.1.1.5.3", Name: "linkDown",
	}}); err != nil {
		t.Fatal(err)
	}
	if err := store.PutOutage(ctx, model.Outage{Target: "192.0.2.1/eth0", Start: when}); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.Targets = []config.Target{{
		Name: "gw", Address: "192.0.2.1",
		SNMP: &config.SNMP{Interfaces: []config.Interface{{Name: "eth0"}}},
	}}
	return store, cfg
}

func missingDumpConfig(t *testing.T) string {
	t.Helper()
	return t.TempDir() + "/missing.json"
}

type dumpFailWriter struct{}

func (dumpFailWriter) Write([]byte) (int, error) { return 0, errors.New("write failed") }

type dumpFailStore struct {
	storage.Store
	listSeries  error
	listOutages error
	scanAlerts  error
	scanLogs    error
	scanTraps   error
	latest      error
	latestSNMP  error
	meta        error
}

func (s dumpFailStore) ListSeries(ctx context.Context) ([]model.Series, error) {
	if s.listSeries != nil {
		return nil, s.listSeries
	}
	return s.Store.ListSeries(ctx)
}

func (s dumpFailStore) ListOutages(ctx context.Context, target string) ([]model.Outage, error) {
	if s.listOutages != nil {
		return nil, s.listOutages
	}
	return s.Store.ListOutages(ctx, target)
}

func (s dumpFailStore) ScanAlerts(ctx context.Context, start, end time.Time, fn func(model.Alert) error) error {
	if s.scanAlerts != nil {
		return s.scanAlerts
	}
	return s.Store.ScanAlerts(ctx, start, end, fn)
}

func (s dumpFailStore) ScanLogs(ctx context.Context, start, end time.Time, fn func(model.LogEvent) error) error {
	if s.scanLogs != nil {
		return s.scanLogs
	}
	return s.Store.ScanLogs(ctx, start, end, fn)
}

func (s dumpFailStore) ScanTraps(ctx context.Context, start, end time.Time, fn func(model.TrapEvent) error) error {
	if s.scanTraps != nil {
		return s.scanTraps
	}
	return s.Store.ScanTraps(ctx, start, end, fn)
}

func (s dumpFailStore) LatestSample(ctx context.Context, series model.Series, end time.Time) (model.Sample, bool, error) {
	if s.latestSNMP != nil && series.Name == model.MetricSNMPOK {
		return model.Sample{}, false, s.latestSNMP
	}
	if s.latest != nil {
		return model.Sample{}, false, s.latest
	}
	return s.Store.LatestSample(ctx, series, end)
}

func (s dumpFailStore) GetTargetMeta(ctx context.Context, ip string) (model.TargetMeta, bool, error) {
	if s.meta != nil {
		return model.TargetMeta{}, false, s.meta
	}
	return s.Store.GetTargetMeta(ctx, ip)
}

func TestDumpSkipsEmptyTargetLabel(t *testing.T) {
	if !dumpEmptyTarget(model.Series{Name: "dns_ok", Labels: []model.Label{{Name: model.LabelTarget, Value: ""}}}) {
		t.Fatal("empty target kept")
	}
	if dumpEmptyTarget(model.Series{Name: "dns_ok", Labels: []model.Label{{Name: model.LabelTarget, Value: "lookup"}}}) {
		t.Fatal("named target skipped")
	}
	if dumpEmptyTarget(model.Series{Name: "note"}) {
		t.Fatal("series without a target label skipped")
	}

	store, err := mem.Open()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	when := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	if err := store.AppendSamples(context.Background(), []model.Sample{
		{Series: model.Series{Name: model.MetricDNSOK, Labels: []model.Label{{Name: model.LabelTarget, Value: ""}, {Name: model.LabelCheck, Value: "lookup"}}}, Time: when, Value: 0},
		{Series: model.Series{Name: model.MetricDNSOK, Labels: []model.Label{{Name: model.LabelTarget, Value: "lookup"}, {Name: model.LabelCheck, Value: "lookup"}}}, Time: when, Value: 0},
	}); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	var out bytes.Buffer
	if err := writeDump(&out, store, cfg); err != nil {
		t.Fatal(err)
	}
	got := out.String()
	if strings.Contains(got, "target= ") || strings.Contains(got, "target=\n") || strings.Contains(got, "target= check=") {
		t.Fatalf("empty target dumped\n%s", got)
	}
	if !strings.Contains(got, "sample series=dns_ok target=lookup check=lookup") {
		t.Fatalf("named sample missing\n%s", got)
	}
}
