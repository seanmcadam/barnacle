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
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	rawpebble "github.com/cockroachdb/pebble/v2"
	"github.com/seanmcadam/barnacle/internal/clock"
	"github.com/seanmcadam/barnacle/internal/collect/ping"
	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/model"
	"github.com/seanmcadam/barnacle/internal/storage/pebble"
	"github.com/seanmcadam/barnacle/internal/timefmt"
	"github.com/seanmcadam/barnacle/internal/version"
)

func TestVersionCommand(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	t.Setenv("BARNACLE_CONFIG", path)
	var stdout, stderr bytes.Buffer
	code := run(&stdout, &stderr, []string{"version"})
	if code != 0 {
		t.Fatalf("code %d, stderr %q", code, stderr.String())
	}
	if stderr.Len() != 0 {
		t.Fatalf("stderr %q", stderr.String())
	}
	got := stdout.String()
	for _, part := range []string{
		"barnacle ",
		"version=" + version.Version,
		"arch=" + runtime.GOARCH,
	} {
		if !strings.Contains(got, part) {
			t.Fatalf("stdout %q missing %q", got, part)
		}
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("version wrote a config file")
	}
}

func TestUsage(t *testing.T) {
	cases := [][]string{
		{"nope"},
		{"version", "extra"},
	}
	for _, args := range cases {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := run(&stdout, &stderr, args)
			if code != 2 {
				t.Fatalf("code %d", code)
			}
			if !strings.Contains(stderr.String(), "usage") {
				t.Fatalf("stderr %q", stderr.String())
			}
			if stdout.Len() != 0 {
				t.Fatalf("stdout %q", stdout.String())
			}
		})
	}
}

func TestServeStopsWhenContextEnds(t *testing.T) {
	t.Setenv("BARNACLE_CONFIG", filepath.Join(t.TempDir(), "config.json"))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var stderr bytes.Buffer
	if code := serve(ctx, &stderr); code != 0 {
		t.Fatalf("code %d, log %q", code, stderr.String())
	}
	got := stderr.String()
	for _, part := range []string{"version=", "arch=" + runtime.GOARCH, "stopping"} {
		if !strings.Contains(got, part) {
			t.Fatalf("log %q missing %q", got, part)
		}
	}
}

type staticMount struct {
	data []byte
}

func (s staticMount) ReadMountInfo() ([]byte, error) { return s.data, nil }

func TestBootBlankConfigSurvivesRestart(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	storageDir := filepath.Join(dir, "metrics")
	now := time.Date(2026, 12, 10, 17, 16, 5, 0, time.UTC)
	opt := options{
		ConfigPath: path,
		Clock:      clock.NewFake(now),
		Mounts:     staticMount{data: []byte("21 1 8:1 / / rw,relatime - ext4 /dev/sda1 rw\n")},
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	var stderr bytes.Buffer
	if code := start(ctx, &stderr, opt); code != 0 {
		t.Fatalf("code %d, log %q", code, stderr.String())
	}
	wantClock, err := timefmt.Format(now, time.Local, timefmt.Hour24)
	if err != nil {
		t.Fatal(err)
	}
	log := stderr.String()
	for _, part := range []string{
		"config created " + path,
		"storage ephemeral",
		"not persistent",
		"clock " + wantClock,
		"stopping",
	} {
		if !strings.Contains(log, part) {
			t.Fatalf("log %q missing %q", log, part)
		}
	}
	first, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	blank, err := config.Marshal(config.Default())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first, blank) {
		t.Fatalf("first boot wrote\n%s", first)
	}
	if _, err := os.Stat(storageDir); !os.IsNotExist(err) {
		t.Fatal("ephemeral boot created a metric store")
	}
	info, err := os.Stat(filepath.Join(dir, "keys"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o700 {
		t.Fatalf("keys mode %o", info.Mode().Perm())
	}

	file, created, err := config.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if created {
		t.Fatal("config disappeared between boots")
	}
	file.Config.Timezone = "UTC"
	file.Config.StoragePath = storageDir
	if err := file.Save(); err != nil {
		t.Fatal(err)
	}
	saved, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	stderr.Reset()
	if code := start(ctx, &stderr, opt); code != 0 {
		t.Fatalf("second boot code %d, log %q", code, stderr.String())
	}
	second, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(saved, second) {
		t.Fatalf("second boot rewrote config\n%s", second)
	}
	log = stderr.String()
	if strings.Contains(log, "config created") {
		t.Fatalf("second boot created a config: %s", log)
	}
	entries, readErr := os.ReadDir(storageDir)
	if readErr != nil {
		t.Fatal(readErr)
	}
	var marker bool
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), "marker.") || entry.Name() == "LOCK" {
			marker = true
		}
	}
	if !marker {
		t.Fatalf("boot did not create the store: %v", entries)
	}
	if !strings.Contains(log, "config loaded "+path) || !strings.Contains(log, "storage path "+storageDir) {
		t.Fatalf("second boot log %q", log)
	}
	utc, err := timefmt.Format(now, time.UTC, timefmt.Hour24)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(log, "clock "+utc) {
		t.Fatalf("second boot log %q missing clock %q", log, utc)
	}
}

func TestBootRejectsInvalidConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte("{"), 0o644); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var stderr bytes.Buffer
	code := start(ctx, &stderr, options{ConfigPath: path})
	if code != 1 {
		t.Fatalf("code %d, log %q", code, stderr.String())
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "{" {
		t.Fatalf("invalid config was replaced: %q", got)
	}
}

func TestDumpOutage(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	dataDir := filepath.Join(dir, "data")
	cfg := config.Default()
	cfg.StoragePath = dataDir
	cfg.Targets = []config.Target{
		{Name: "up", Address: "127.0.0.1"},
		{Name: "blackhole", Address: "192.0.2.1", DownAfter: 2, UpAfter: 2},
	}
	if err := config.Save(path, cfg); err != nil {
		t.Fatal(err)
	}
	store, err := pebble.Open(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)
	ctx := context.Background()
	if err := store.PutOutage(ctx, model.Outage{Target: "192.0.2.1", Start: start}); err != nil {
		t.Fatal(err)
	}
	if err := store.AppendSamples(ctx, []model.Sample{{
		Series: ping.Series(ping.SeriesUnreachable, "127.0.0.1"),
		Time:   start,
		Value:  0,
	}}); err != nil {
		t.Fatal(err)
	}
	if err := store.AppendAlerts(ctx, []model.Alert{{
		Time:    start,
		Target:  "192.0.2.1",
		Name:    "updown",
		State:   model.StateCritical,
		Message: "down",
	}}); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	code := dump(&stdout, &stderr, options{
		ConfigPath: path,
		Clock:      clock.NewFake(start),
		Mounts:     staticMount{data: []byte("21 1 8:1 / / rw,relatime - ext4 /dev/sda1 rw\n")},
	})
	if code != 0 {
		t.Fatalf("code %d, log %q", code, stderr.String())
	}
	got := stdout.String()
	for _, part := range []string{
		"device target=127.0.0.1 state=up",
		"device target=192.0.2.1 state=down",
		"outage target=192.0.2.1 start=2026-12-10T17:00:00Z end=- duration=-",
		"alert time=2026-12-10T17:00:00Z target=192.0.2.1 name=updown state=critical message=down",
		"sample series=ping_unreachable target=127.0.0.1 time=2026-12-10T17:00:00Z value=0",
	} {
		if !strings.Contains(got, part) {
			t.Fatalf("dump %q missing %q", got, part)
		}
	}
	if strings.Contains(got, "outage target=127.0.0.1 ") {
		t.Fatalf("up target has an outage:\n%s", got)
	}
}

func TestServeWithTargetStops(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	cfg := config.Default()
	cfg.Targets = []config.Target{{Name: "blackhole", Address: "192.0.2.1", DownAfter: 2, UpAfter: 2}}
	if err := config.Save(path, cfg); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var stderr bytes.Buffer
	code := start(ctx, &stderr, options{
		ConfigPath: path,
		Clock:      clock.NewFake(time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)),
		Mounts:     staticMount{data: []byte("21 1 8:1 / / rw,relatime - ext4 /dev/sda1 rw\n")},
	})
	if code != 0 {
		t.Fatalf("code %d, log %q", code, stderr.String())
	}
	log := stderr.String()
	if !strings.Contains(log, "targets 1") || !strings.Contains(log, "notifier null") || !strings.Contains(log, "stopping") {
		t.Fatalf("log %q", log)
	}
}

func TestOpenStoreEphemeralAndDisk(t *testing.T) {
	ctx := context.Background()
	series := model.Series{Name: "latency", Labels: []model.Label{{Name: "host", Value: "pi"}}}
	when := time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)
	sample := []model.Sample{{Series: series, Time: when, Value: 1}}

	ephemeral, err := openStore(config.Default())
	if err != nil {
		t.Fatal(err)
	}
	if err := ephemeral.AppendSamples(ctx, sample); err != nil {
		t.Fatal(err)
	}
	if err := ephemeral.Close(); err != nil {
		t.Fatal(err)
	}
	again, err := openStore(config.Default())
	if err != nil {
		t.Fatal(err)
	}
	got, err := again.QuerySamples(ctx, series, time.Time{}, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Fatalf("ephemeral samples survived a new open: %+v", got)
	}
	if err := again.Close(); err != nil {
		t.Fatal(err)
	}

	dir := filepath.Join(t.TempDir(), "missing")
	disk, err := openStore(config.Config{StoragePath: dir, Clock: "24", KeyStore: config.KeyStoreConfig{Mode: config.ModeKeystore}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(dir); err != nil {
		t.Fatal(err)
	}
	if err := disk.AppendSamples(ctx, sample); err != nil {
		t.Fatal(err)
	}
	if err := disk.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := openStore(config.Config{StoragePath: dir})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := reopened.Close(); err != nil {
			t.Error(err)
		}
	}()
	got, err = reopened.QuerySamples(ctx, series, time.Time{}, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Value != 1 {
		t.Fatalf("disk samples = %+v", got)
	}
}

func TestOpenStoreRejectsLegacyDirectory(t *testing.T) {
	dir := t.TempDir()
	pdb, err := rawpebble.Open(dir, &rawpebble.Options{})
	if err != nil {
		t.Fatal(err)
	}
	// v0.2.0 meta counter "series", with no schema marker.
	if err := pdb.Set([]byte{0x01, 's', 'e', 'r', 'i', 'e', 's'}, make([]byte, 8), rawpebble.Sync); err != nil {
		t.Fatal(err)
	}
	if err := pdb.Close(); err != nil {
		t.Fatal(err)
	}
	_, err = openStore(config.Config{StoragePath: dir})
	if err == nil {
		t.Fatal("boot opened a pre-v0.3.0 data directory")
	}
	if !strings.Contains(err.Error(), "pre-v0.3.0") {
		t.Fatalf("boot error %q", err)
	}
}

type safeBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *safeBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *safeBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func TestServeListensAndStops(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	cfg := config.Default()
	off := false
	cfg.Syslog.Enabled = &off
	cfg.Traps.Enabled = &off
	if err := config.Save(path, cfg); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var stderr safeBuf
	codeCh := make(chan int, 1)
	go func() {
		codeCh <- start(ctx, &stderr, options{ConfigPath: path, Listen: "127.0.0.1:0"})
	}()

	var addr string
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		addr = loggedListen(stderr.String())
		if addr != "" && strings.Contains(stderr.String(), "auth none") {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if addr == "" || !strings.Contains(stderr.String(), "auth none") {
		t.Fatalf("log %q", stderr.String())
	}

	client := &http.Client{Timeout: 2 * time.Second}
	var body string
	var code int
	for time.Now().Before(deadline) {
		res, err := client.Get("http://" + addr + "/")
		if err != nil {
			time.Sleep(10 * time.Millisecond)
			continue
		}
		buf, readErr := io.ReadAll(res.Body)
		_ = res.Body.Close()
		if readErr != nil {
			t.Fatal(readErr)
		}
		code = res.StatusCode
		body = string(buf)
		break
	}
	if code != http.StatusOK || !strings.Contains(body, `id="status"`) || !strings.Contains(body, "config not persistent") {
		t.Fatalf("status %d body %q log %q", code, body, stderr.String())
	}

	cancel()
	select {
	case got := <-codeCh:
		if got != 0 {
			t.Fatalf("code %d log %q", got, stderr.String())
		}
	case <-time.After(10 * time.Second):
		t.Fatal("timeout waiting for shutdown")
	}
	if !strings.Contains(stderr.String(), "stopping") {
		t.Fatalf("log %q", stderr.String())
	}
}

func TestListenAddress(t *testing.T) {
	cfg := config.Default()
	cfg.Listen = "127.0.0.1:9090"

	t.Run("saved config", func(t *testing.T) {
		if got := listenAddress(cfg, options{}); got != "127.0.0.1:9090" {
			t.Fatalf("listen %s", got)
		}
	})
	t.Run("env overrides saved config", func(t *testing.T) {
		t.Setenv("BARNACLE_LISTEN", "127.0.0.1:9091")
		if got := listenAddress(cfg, options{}); got != "127.0.0.1:9091" {
			t.Fatalf("listen %s", got)
		}
	})
	t.Run("empty env does not override", func(t *testing.T) {
		t.Setenv("BARNACLE_LISTEN", "")
		if got := listenAddress(cfg, options{}); got != "127.0.0.1:9090" {
			t.Fatalf("listen %s", got)
		}
	})
	t.Run("flag overrides env and config", func(t *testing.T) {
		t.Setenv("BARNACLE_LISTEN", "127.0.0.1:9091")
		got := listenAddress(cfg, options{Listen: "127.0.0.1:9092"})
		if got != "127.0.0.1:9092" {
			t.Fatalf("listen %s", got)
		}
	})
	t.Run("default when listen is empty", func(t *testing.T) {
		blank := cfg
		blank.Listen = ""
		if got := listenAddress(blank, options{}); got != config.DefaultListen {
			t.Fatalf("listen %s", got)
		}
	})
	t.Run("env when config listen is empty", func(t *testing.T) {
		t.Setenv("BARNACLE_LISTEN", ":9093")
		blank := cfg
		blank.Listen = ""
		if got := listenAddress(blank, options{}); got != ":9093" {
			t.Fatalf("listen %s", got)
		}
	})
}

func loggedListen(log string) string {
	const mark = "listen "
	i := strings.LastIndex(log, mark)
	if i < 0 {
		return ""
	}
	rest := log[i+len(mark):]
	if n := strings.IndexAny(rest, "\r\n"); n >= 0 {
		rest = rest[:n]
	}
	return strings.TrimSpace(rest)
}
