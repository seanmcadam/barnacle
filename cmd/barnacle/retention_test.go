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
	"log"
	"path/filepath"
	"testing"
	"time"

	"github.com/seanmcadam/barnacle/internal/clock"
	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/model"
	"github.com/seanmcadam/barnacle/internal/storage"
	"github.com/seanmcadam/barnacle/internal/storage/mem"
)

func TestSweepRetentionHonorsConfigHorizons(t *testing.T) {
	store, err := mem.Open()
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := store.Close(); err != nil {
			t.Error(err)
		}
	}()
	now := time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)
	clk := clock.NewFake(now)
	cfg := config.Default()
	policy, err := newRetentionPolicy(cfg)
	if err != nil {
		t.Fatal(err)
	}
	series := model.Series{Name: "latency"}
	ctx := context.Background()
	if err := store.AppendSamples(ctx, []model.Sample{
		{Series: series, Time: now.Add(-91 * 24 * time.Hour), Value: 1},
		{Series: series, Time: now.Add(-40 * 24 * time.Hour), Value: 2},
		{Series: series, Time: now.Add(-time.Hour), Value: 3},
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.AppendLogs(ctx, []model.LogEvent{
		{Time: now.Add(-40 * 24 * time.Hour), Host: "pi", Severity: 3, Message: "old"},
		{Time: now.Add(-time.Hour), Host: "pi", Severity: 3, Message: "new"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.AppendAlerts(ctx, []model.Alert{
		{Time: now.Add(-40 * 24 * time.Hour), Target: "pi", Name: "latency", State: model.StateWarn, Message: "old"},
		{Time: now.Add(-time.Hour), Target: "pi", Name: "latency", State: model.StateWarn, Message: "new"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.AppendTraps(ctx, []model.TrapEvent{
		{Time: now.Add(-40 * 24 * time.Hour), Source: "10.0.0.1", OID: "1.3.6.1.6.3.1.1.5.3", Name: "linkDown"},
		{Time: now.Add(-time.Hour), Source: "10.0.0.1", OID: "1.3.6.1.6.3.1.1.5.4", Name: "linkUp"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := sweepRetention(ctx, store, clk, policy); err != nil {
		t.Fatal(err)
	}
	samples, err := store.QuerySamples(ctx, series, time.Time{}, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if len(samples) != 2 || samples[0].Value != 2 || samples[1].Value != 3 {
		t.Fatalf("samples = %+v", samples)
	}
	logs, err := store.ListLogs(ctx, time.Time{}, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if len(logs) != 1 || logs[0].Message != "new" {
		t.Fatalf("logs = %+v", logs)
	}
	alerts, err := store.QueryAlerts(ctx, time.Time{}, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if len(alerts) != 1 || alerts[0].Message != "new" {
		t.Fatalf("alerts = %+v", alerts)
	}
	traps, err := store.QueryTraps(ctx, time.Time{}, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if len(traps) != 1 || traps[0].Name != "linkUp" {
		t.Fatalf("traps = %+v", traps)
	}
}

func TestRunRetentionCancelsAndLogsErrors(t *testing.T) {
	store, err := mem.Open()
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := store.Close(); err != nil {
			t.Error(err)
		}
	}()
	policy, err := newRetentionPolicy(config.Default())
	if err != nil {
		t.Fatal(err)
	}
	failing := retainFailStore{Store: store, err: errors.New("disk full")}
	var buf safeBuf
	logger := log.New(&buf, "", 0)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		runRetention(ctx, failing, clock.NewFake(time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)), policy, 15*time.Millisecond, logger)
	}()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if containsAll(buf.String(), "retention: disk full") {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if !containsAll(buf.String(), "retention: disk full") {
		cancel()
		t.Fatalf("log %q", buf.String())
	}
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("retention runner did not stop")
	}
}

func TestStartRunsRetentionSweep(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	cfg := config.Default()
	cfg.StoragePath = filepath.Join(dir, "metrics")
	off := false
	cfg.Syslog.Enabled = &off
	cfg.Traps.Enabled = &off
	if err := config.Save(path, cfg); err != nil {
		t.Fatal(err)
	}
	store, err := openStore(cfg)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	series := model.Series{Name: "latency"}
	ctx := context.Background()
	if err := store.AppendSamples(ctx, []model.Sample{
		{Series: series, Time: now.Add(-91 * 24 * time.Hour), Value: 1},
		{Series: series, Time: now.Add(-time.Hour), Value: 2},
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.AppendLogs(ctx, []model.LogEvent{
		{Time: now.Add(-40 * 24 * time.Hour), Host: "pi", Severity: 3, Message: "old"},
		{Time: now.Add(-time.Hour), Host: "pi", Severity: 3, Message: "new"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	runCtx, cancel := context.WithCancel(context.Background())
	var stderr safeBuf
	codeCh := make(chan int, 1)
	go func() {
		codeCh <- start(runCtx, &stderr, options{
			ConfigPath: path,
			Clock:      clock.NewFake(now),
			Listen:     "127.0.0.1:0",
			Mounts:     staticMount{data: []byte("21 1 8:1 / / rw,relatime - ext4 /dev/sda1 rw\n")},
		})
	}()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if containsAll(stderr.String(), "retention metrics 90d events 30d") && containsAll(stderr.String(), "auth ") {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	time.Sleep(200 * time.Millisecond)
	cancel()
	select {
	case code := <-codeCh:
		if code != 0 {
			t.Fatalf("code %d, log %q", code, stderr.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("start did not stop")
	}
	if !containsAll(stderr.String(), "retention metrics 90d events 30d") {
		t.Fatalf("log %q missing retention", stderr.String())
	}
	reopened, err := openStore(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := reopened.Close(); err != nil {
			t.Error(err)
		}
	}()
	samples, err := reopened.QuerySamples(ctx, series, time.Time{}, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if len(samples) != 1 || samples[0].Value != 2 {
		t.Fatalf("samples = %+v", samples)
	}
	logs, err := reopened.ListLogs(ctx, time.Time{}, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if len(logs) != 1 || logs[0].Message != "new" {
		t.Fatalf("logs = %+v", logs)
	}
}

type retainFailStore struct {
	storage.Store
	err error
}

func (s retainFailStore) Retain(context.Context, time.Time, time.Time) error {
	return s.err
}

func containsAll(s, part string) bool {
	return bytes.Contains([]byte(s), []byte(part))
}
