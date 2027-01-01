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
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/seanmcadam/barnacle/internal/collect"
	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/model"
	"github.com/seanmcadam/barnacle/internal/storage"
	"github.com/seanmcadam/barnacle/internal/storage/mem"
)

func TestDumpWriteAndStoreLeftovers(t *testing.T) {
	inner, cfg := dumpFixture(t)
	ctx := context.Background()
	when := time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)
	end := when.Add(time.Minute)
	if err := inner.PutOutage(ctx, model.Outage{Target: "192.0.2.1", Start: when, End: end}); err != nil {
		t.Fatal(err)
	}
	if err := inner.PutOutage(ctx, model.Outage{Target: "192.0.2.1/eth0", Start: when, End: end}); err != nil {
		t.Fatal(err)
	}
	if err := inner.AppendSamples(ctx, []model.Sample{{
		Series: model.Series{Name: "empty", Labels: []model.Label{{Name: model.LabelTarget, Value: "192.0.2.1"}}},
	}}); err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer
	if err := writeDump(&out, inner, cfg); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "end=2026-12-10T17:01:00Z") {
		t.Fatalf("closed outage missing\n%s", out.String())
	}

	failAfter := &countWriter{n: 2}
	if err := writeDump(failAfter, inner, cfg); err == nil {
		t.Fatal("partial writer succeeded")
	}

	prev := identityLookup
	t.Cleanup(func() { identityLookup = prev })
	identityLookup = func(context.Context, string, string) ([]net.IP, error) {
		return nil, errors.New("dns down")
	}

	hostCfg := config.Default()
	hostCfg.Targets = []config.Target{{
		Name: "gateway", Address: "gw.example",
		Checks: []config.Check{{Name: "admin", Kind: config.KindHTTP, URL: "http://gw.example/admin", Timeout: "1s"}},
		SNMP:   &config.SNMP{Interfaces: []config.Interface{{Name: "eth0"}}},
	}}
	store, err := mem.Open()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if err := store.AppendSamples(ctx, []model.Sample{
		{Series: model.Series{Name: model.MetricHTTPOK, Labels: []model.Label{
			{Name: model.LabelTarget, Value: "192.0.2.10"},
			{Name: model.LabelCheck, Value: "other"},
		}}, Time: when, Value: 1},
		{Series: model.Series{Name: "note", Labels: []model.Label{{Name: model.LabelTarget, Value: "192.0.2.10"}}}, Time: when, Value: 1},
		{Series: model.Series{Name: "note2", Labels: []model.Label{{Name: model.LabelTarget, Value: "192.0.2.10"}}}, Time: when, Value: 2},
	}); err != nil {
		t.Fatal(err)
	}
	if err := writeDump(io.Discard, store, hostCfg); err != nil {
		t.Fatal(err)
	}

	if err := writeDump(io.Discard, dumpFailStore{Store: store, listSeries: errors.New("series")}, hostCfg); err == nil {
		t.Fatal("dumpMonitorKey series error ignored")
	}
	if err := writeDump(io.Discard, dumpFailStore{Store: inner, listOutages: errors.New("iface")}, cfg); err == nil {
		t.Fatal("interface outage error ignored")
	}

	latest := dumpFailStore{Store: inner, latestSNMP: errors.New("snmp")}
	if err := writeDump(io.Discard, latest, cfg); err == nil {
		t.Fatal("snmp latest error ignored")
	}

	var full bytes.Buffer
	if err := writeDump(&full, inner, cfg); err != nil {
		t.Fatal(err)
	}
	lines := strings.Count(full.String(), "\n")
	for n := 0; n < lines; n++ {
		if err := writeDump(&countWriter{n: n}, inner, cfg); err == nil {
			t.Fatalf("writeDump succeeded after %d writes", n)
		}
	}
}

func TestDumpAndStartCloseErrors(t *testing.T) {
	path := writeQuietConfig(t, nil)
	prevDump := openDumpMetricStore
	openDumpMetricStore = func(cfg config.Config) (storage.Store, error) {
		inner, err := openDumpStore(cfg)
		if err != nil {
			return nil, err
		}
		return closeFailStore{Store: inner}, nil
	}
	t.Cleanup(func() { openDumpMetricStore = prevDump })
	var stdout, stderr bytes.Buffer
	if code := dump(&stdout, &stderr, options{ConfigPath: path}); code != 0 {
		t.Fatalf("dump code %d stderr %q", code, stderr.String())
	}
	if !strings.Contains(stderr.String(), "storage close") {
		t.Fatalf("dump close %q", stderr.String())
	}

	prevStart := openMetricStore
	openMetricStore = func(cfg config.Config) (storage.Store, error) {
		inner, err := openStore(cfg)
		if err != nil {
			return nil, err
		}
		return closeFailStore{Store: inner}, nil
	}
	t.Cleanup(func() { openMetricStore = prevStart })
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	if err := os.WriteFile(filepath.Join(dir, "keys"), []byte("not a directory"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := config.Save(cfgPath, quietConfig()); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	stderr.Reset()
	if code := start(ctx, &stderr, options{ConfigPath: cfgPath}); code != 1 {
		t.Fatalf("start code %d log %q", code, stderr.String())
	}
	if !strings.Contains(stderr.String(), "storage close") {
		t.Fatalf("start close %q", stderr.String())
	}
}

func TestCheckConfigValidateAndDefaultPath(t *testing.T) {
	t.Setenv("BARNACLE_CONFIG", "")
	if code := checkConfig(io.Discard, io.Discard, nil); code != 1 {
		t.Fatalf("default path code %d", code)
	}

	body := `{
  "targets": [
    {"name": "gw", "address": "192.0.2.1", "checks": [
      {"name": "one", "kind": "http", "url": "https://192.0.2.1/"},
      {"name": "two", "kind": "http", "url": "https://192.0.2.1/health"}
    ]}
  ],
  "homeGraphs": {"groups": [{"id": "web", "title": "Web", "order": 1, "graphs": [{"title": "status", "series": [{"target": "gw", "metric": "http_ok"}]}]}]}
}`
	path := filepath.Join(t.TempDir(), "ambiguous.json")
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	if code := checkConfig(io.Discard, &stderr, []string{path}); code != 1 {
		t.Fatalf("validate code %d stderr %q", code, stderr.String())
	}
	if code := checkConfig(io.Discard, failWriter{}, []string{path}); code != 1 {
		t.Fatalf("validate write code %d", code)
	}

	ok := filepath.Join(t.TempDir(), "ok.json")
	if err := os.WriteFile(ok, []byte("{}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if code := checkConfig(io.Discard, io.Discard, []string{"--print", ok}); code != 0 {
		t.Fatalf("print code %d", code)
	}
}

func TestWireCollectorTimeoutAndRetentionTick(t *testing.T) {
	if _, err := sshCollector(config.Target{
		Name: "pc", Address: "192.0.2.20",
		SSH: &config.SSH{User: "barnacle", Profile: config.ProfileLinux, Timeout: "nope"},
	}, nil, nil, nil); err == nil {
		t.Fatal("bad ssh timeout accepted")
	}
	if _, err := smartCollector(config.Target{
		Name: "pc", Address: "192.0.2.20",
		SSH: &config.SSH{User: "barnacle", Profile: config.ProfileLinux, Timeout: "nope", SMART: &config.SMART{Enabled: true, Interval: "1h"}},
	}, nil, nil, nil); err == nil {
		t.Fatal("bad smart timeout accepted")
	}

	store, err := mem.Open()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	policy, err := newRetentionPolicy(config.Default())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		runRetention(ctx, store, nilClock{}, policy, 0, nil)
	}()
	time.Sleep(20 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("retention did not stop")
	}

	tickCtx, tickCancel := context.WithCancel(context.Background())
	tickDone := make(chan struct{})
	go func() {
		defer close(tickDone)
		runRetention(tickCtx, store, nilClock{}, policy, 15*time.Millisecond, nil)
	}()
	time.Sleep(50 * time.Millisecond)
	tickCancel()
	select {
	case <-tickDone:
	case <-time.After(2 * time.Second):
		t.Fatal("retention ticker did not stop")
	}

	if _, err := collect.ResolveIdentity(context.Background(), "192.0.2.1", nil); err != nil {
		t.Fatal(err)
	}
}

type closeFailStore struct{ storage.Store }

func (s closeFailStore) Close() error { return errors.New("close failed") }

type countWriter struct {
	n int
}

func (w *countWriter) Write(p []byte) (int, error) {
	if w.n <= 0 {
		return 0, errors.New("write failed")
	}
	w.n--
	return len(p), nil
}

type nilClock struct{}

func (nilClock) Now() time.Time { return time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC) }
