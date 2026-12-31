// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package hoststat_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"testing/fstest"
	"time"

	"github.com/seanmcadam/barnacle/internal/clock"
	"github.com/seanmcadam/barnacle/internal/collect/hoststat"
	"github.com/seanmcadam/barnacle/internal/model"
)

func TestNewRejectsAndDefaults(t *testing.T) {
	if _, err := hoststat.New(hoststat.Options{Proc: fstest.MapFS{}, Sys: fstest.MapFS{}}); err == nil {
		t.Fatal("missing name accepted")
	}
	if _, err := hoststat.New(hoststat.Options{Name: "host", Sys: fstest.MapFS{}}); err == nil {
		t.Fatal("missing proc accepted")
	}
	col, err := hoststat.New(hoststat.Options{
		Name: "host",
		Proc: fstest.MapFS{
			"stat":    &fstest.MapFile{Data: []byte("cpu 1 0 0 1 0 0 0 0\n")},
			"meminfo": &fstest.MapFile{Data: []byte("MemTotal: 1000 kB\nMemAvailable: 400 kB\n")},
			"loadavg": &fstest.MapFile{Data: []byte("0.10 0.20 0.30 1/2 3\n")},
		},
		Sys:     fstest.MapFS{},
		SkipNet: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if col.Name() != "host" || col.Identity() == "" {
		t.Fatalf("name %q identity %q", col.Name(), col.Identity())
	}
	got := mustCollect(t, col)
	if got.Problem != nil {
		t.Fatal(got.Problem)
	}
}

func TestProcAndSysReadErrors(t *testing.T) {
	root := t.TempDir()
	proc := filepath.Join(root, "proc")
	sys := filepath.Join(root, "sys")
	if err := os.MkdirAll(filepath.Join(proc, "net"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(sys, "class", "thermal"), 0o755); err != nil {
		t.Fatal(err)
	}
	write := func(path, body string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(proc, "stat"), "cpu broken\n")
	write(filepath.Join(proc, "meminfo"), "MemTotal: nope\n")
	write(filepath.Join(proc, "loadavg"), "bad\n")
	write(filepath.Join(proc, "net", "dev"), "not a netdev table\n")

	col, err := hoststat.New(hoststat.Options{
		Name:  "host",
		Proc:  os.DirFS(proc),
		Sys:   os.DirFS(sys),
		Disks: []string{filepath.Join(root, "missing-mount")},
		Clock: clock.NewFake(time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)),
	})
	if err != nil {
		t.Fatal(err)
	}
	got := mustCollect(t, col)
	if got.Problem == nil {
		t.Fatal("parse errors were not reported")
	}
	if index(got)[model.MetricProbeFail] != 1 {
		t.Fatalf("probe_fail = %+v", index(got))
	}

	missing, err := hoststat.New(hoststat.Options{
		Name:    "host",
		Proc:    os.DirFS(filepath.Join(root, "no-proc")),
		Sys:     os.DirFS(filepath.Join(root, "no-sys")),
		SkipNet: false,
		Clock:   clock.NewFake(time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)),
	})
	if err != nil {
		t.Fatal(err)
	}
	got = mustCollect(t, missing)
	if got.Problem == nil {
		t.Fatal("missing proc files were not reported")
	}
}

func TestThermalZoneEdges(t *testing.T) {
	root := t.TempDir()
	sys := filepath.Join(root, "sys")
	thermal := filepath.Join(sys, "class", "thermal")
	if err := os.MkdirAll(thermal, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(thermal, "cooling_device0"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(thermal, "thermal_zone0"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(thermal, "thermal_zone1"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(thermal, "thermal_zone1", "temp"), []byte("not-a-temp\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(thermal, "thermal_zone2"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(thermal, "thermal_zone2", "temp"), []byte("41000\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(thermal, "thermal_zone2", "type"), []byte("\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(thermal, "thermal_zone3"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(thermal, "thermal_zone3", "temp"), []byte("42000\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	long := make([]byte, 80)
	for i := range long {
		long[i] = 'a'
	}
	if err := os.WriteFile(filepath.Join(thermal, "thermal_zone3", "type"), long, 0o644); err != nil {
		t.Fatal(err)
	}

	col, err := hoststat.New(hoststat.Options{
		Name:    "host",
		Proc:    fstest.MapFS{},
		Sys:     os.DirFS(sys),
		SkipNet: true,
		StatFS:  func(string) (hoststat.Disk, error) { return hoststat.Disk{}, nil },
		Clock:   clock.NewFake(time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)),
	})
	if err != nil {
		t.Fatal(err)
	}
	got := index(mustCollect(t, col))
	assertValue(t, got, model.MetricHostTemp, "thermal_zone2", 41)
	assertValue(t, got, model.MetricHostTemp, "thermal_zone3", 42)
	if _, ok := got[model.MetricHostTemp+" thermal_zone0"]; ok {
		t.Fatal("zone without temp stored a sample")
	}
	if _, ok := got[model.MetricHostTemp+" thermal_zone1"]; ok {
		t.Fatal("unparsed temp stored a sample")
	}
}

func TestNetworkDropAndZeroInterval(t *testing.T) {
	when := time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)
	clk := clock.NewFake(when)
	proc := &swapFS{cur: fstest.MapFS{
		"stat":    &fstest.MapFile{Data: []byte("cpu 1 0 0 1 0 0 0 0\n")},
		"meminfo": &fstest.MapFile{Data: []byte("MemTotal: 1000 kB\nMemAvailable: 1200 kB\n")},
		"loadavg": &fstest.MapFile{Data: []byte("0.10 0.20 0.30 1/2 3\n")},
		"net/dev": &fstest.MapFile{Data: []byte("Inter-|   Receive                                                |  Transmit\n face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n  eth0: 1000 1 0 0 0 0 0 0 2000 1 0 0 0 0 0 0\n  eth1: 10 1 0 0 0 0 0 0 20 1 0 0 0 0 0 0\n")},
	}}
	col, err := hoststat.New(hoststat.Options{
		Name: "host", Proc: proc, Sys: fstest.MapFS{}, SkipNet: false,
		StatFS: func(string) (hoststat.Disk, error) { return hoststat.Disk{}, nil },
		Clock:  clk,
	})
	if err != nil {
		t.Fatal(err)
	}
	first := mustCollect(t, col)
	if index(first)[model.MetricHostMemUsed] != 0 {
		t.Fatalf("available above total used = %+v", index(first))
	}
	proc.set(fstest.MapFS{
		"stat":    &fstest.MapFile{Data: []byte("cpu 1 0 0 1 0 0 0 0\n")},
		"meminfo": &fstest.MapFile{Data: []byte("MemTotal: 0 kB\nMemAvailable: 0 kB\n")},
		"loadavg": &fstest.MapFile{Data: []byte("0.10 0.20 0.30 1/2 3\n")},
		"net/dev": &fstest.MapFile{Data: []byte("Inter-|   Receive                                                |  Transmit\n face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n  eth0: 10 1 0 0 0 0 0 0 20 1 0 0 0 0 0 0\n")},
	})
	second := mustCollect(t, col)
	got := index(second)
	if _, ok := got[model.MetricHostNetIn+" eth0"]; ok {
		t.Fatal("counter wrap stored a rate")
	}
	if _, ok := got[model.MetricHostNetIn+" eth1"]; ok {
		t.Fatal("departed interface stored a rate")
	}
	if got[model.MetricHostMemPercent] != 0 {
		t.Fatalf("zero total percent = %+v", got)
	}
}

func TestCollectCancelAndStatErrors(t *testing.T) {
	col, err := hoststat.New(hoststat.Options{
		Name: "host", Proc: fstest.MapFS{}, Sys: fstest.MapFS{}, SkipNet: true,
		StatFS: func(string) (hoststat.Disk, error) { return hoststat.Disk{}, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := col.Collect(ctx); err == nil {
		t.Fatal("cancelled collect succeeded")
	}

	entered := make(chan struct{})
	release := make(chan struct{})
	blocked, err := hoststat.New(hoststat.Options{
		Name: "host", Proc: fstest.MapFS{}, Sys: fstest.MapFS{}, SkipNet: true,
		Disks: []string{"/mnt/slow"},
		StatFS: func(string) (hoststat.Disk, error) {
			close(entered)
			<-release
			return hoststat.Disk{Total: 8, Free: 2, Avail: 1}, nil
		},
		StatTimeout: time.Second,
		Clock:       clock.NewFake(time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)),
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel = context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		_, err := blocked.Collect(ctx)
		errCh <- err
	}()
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("statfs did not start")
	}
	cancel()
	select {
	case err := <-errCh:
		if err == nil {
			t.Fatal("cancel during statfs stored a result")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("cancel during statfs did not return")
	}
	close(release)

	failing, err := hoststat.New(hoststat.Options{
		Name: "host", Proc: fstest.MapFS{}, Sys: fstest.MapFS{}, SkipNet: true,
		Disks: []string{"/data"},
		StatFS: func(string) (hoststat.Disk, error) {
			return hoststat.Disk{}, errors.New("statfs failed")
		},
		Clock: clock.NewFake(time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)),
	})
	if err != nil {
		t.Fatal(err)
	}
	got := mustCollect(t, failing)
	if got.Problem == nil {
		t.Fatal("statfs error was not reported")
	}

	disk, err := hoststat.Statfs(filepath.Join(t.TempDir(), "missing"))
	if err == nil {
		t.Fatalf("missing path statfs = %+v", disk)
	}
}

func TestDiskUsedWhenFreeExceedsTotal(t *testing.T) {
	col, err := hoststat.New(hoststat.Options{
		Name: "host", Proc: fstest.MapFS{}, Sys: fstest.MapFS{}, SkipNet: true,
		Disks: []string{"/odd"},
		StatFS: func(string) (hoststat.Disk, error) {
			return hoststat.Disk{Total: 10, Free: 20, Avail: 5}, nil
		},
		Clock: clock.NewFake(time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)),
	})
	if err != nil {
		t.Fatal(err)
	}
	got := index(mustCollect(t, col))
	assertValue(t, got, model.MetricHostDiskUsed, "/odd", 0)
}
