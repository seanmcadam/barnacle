// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package hoststat_test

import (
	"context"
	"io/fs"
	"path/filepath"
	"testing"
	"testing/fstest"
	"time"

	"github.com/seanmcadam/barnacle/internal/clock"
	"github.com/seanmcadam/barnacle/internal/collect"
	"github.com/seanmcadam/barnacle/internal/collect/hoststat"
	"github.com/seanmcadam/barnacle/internal/model"
	"github.com/seanmcadam/barnacle/internal/testutil"
)

func TestProcGoldens(t *testing.T) {
	t.Run("hoststat: /proc/stat and /proc/meminfo goldens produce CPU and memory samples", func(t *testing.T) {
		stat1 := readBody(t, "proc-stat.input")
		stat2 := readBody(t, "proc-stat-next.input")
		mem := readBody(t, "meminfo.input")
		load := readBody(t, "loadavg.input")
		net1 := readBody(t, "netdev.input")
		net2 := readBody(t, "netdev-next.input")
		proc := &swapFS{cur: procFS(stat1, mem, load, net1)}
		when := time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)
		clk := clock.NewFake(when)
		col, err := hoststat.New(hoststat.Options{
			Name:  "host",
			Proc:  proc,
			Sys:   fstest.MapFS{},
			Disks: []string{"/"},
			StatFS: func(path string) (hoststat.Disk, error) {
				if path != "/" {
					t.Fatalf("statfs %s", path)
				}
				return hoststat.Disk{Total: 1000, Free: 400, Avail: 300}, nil
			},
			Clock: clk,
		})
		if err != nil {
			t.Fatal(err)
		}
		first := mustCollect(t, col)
		if first.Problem != nil {
			t.Fatal(first.Problem)
		}
		got := index(first)
		if _, ok := got[model.MetricHostCPU]; ok {
			t.Fatal("first poll stored a CPU percent")
		}
		assertValue(t, got, model.MetricHostMemTotal, "", 16384*1024)
		assertValue(t, got, model.MetricHostMemAvailable, "", 8192*1024)
		assertValue(t, got, model.MetricHostMemUsed, "", 8192*1024)
		assertValue(t, got, model.MetricHostMemPercent, "", 50)
		assertValue(t, got, model.MetricHostLoad1, "", 0.5)
		assertValue(t, got, model.MetricHostLoad5, "", 0.25)
		assertValue(t, got, model.MetricHostLoad15, "", 0.1)
		assertValue(t, got, model.MetricHostDiskTotal, "/", 1000)
		assertValue(t, got, model.MetricHostDiskUsed, "/", 600)
		assertValue(t, got, model.MetricHostDiskAvail, "/", 300)
		assertValue(t, got, model.MetricHostDiskPercent, "/", 60)
		assertValue(t, got, model.MetricProbeFail, "", 0)
		if _, ok := got[model.MetricHostNetIn+" eth0"]; ok {
			t.Fatal("first poll stored a network rate")
		}

		proc.set(procFS(stat2, mem, load, net2))
		clk.Advance(time.Second)
		second := mustCollect(t, col)
		if second.Problem != nil {
			t.Fatal(second.Problem)
		}
		got = index(second)
		assertValue(t, got, model.MetricHostCPU, "", 50)
		assertValue(t, got, model.MetricHostNetIn, "eth0", 1000)
		assertValue(t, got, model.MetricHostNetOut, "eth0", 1000)
		assertValue(t, got, model.MetricHostNetIn, "lo", 0)
		assertValue(t, got, model.MetricHostMemTotal, "", 16384*1024)
		if second.Samples[0].Time != when.Add(time.Second) {
			t.Fatalf("time = %s", second.Samples[0].Time)
		}
	})
}

func TestStatfsRoot(t *testing.T) {
	disk, err := hoststat.Statfs("/")
	if err != nil {
		t.Fatal(err)
	}
	if disk.Total == 0 || disk.Free > disk.Total || disk.Avail > disk.Total {
		t.Fatalf("disk = %+v", disk)
	}
}

func TestTemperatureGolden(t *testing.T) {
	t.Run("hoststat: a temperature golden produces a sample", func(t *testing.T) {
		body := readBody(t, "temp.input")
		sys := fstest.MapFS{
			"class/thermal/thermal_zone0/temp": &fstest.MapFile{Data: body},
			"class/thermal/thermal_zone0/type": &fstest.MapFile{Data: []byte("cpu-thermal\n")},
		}
		col, err := hoststat.New(hoststat.Options{
			Name:   "host",
			Proc:   fstest.MapFS{},
			Sys:    sys,
			StatFS: func(string) (hoststat.Disk, error) { return hoststat.Disk{}, nil },
			Clock:  clock.NewFake(time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)),
		})
		if err != nil {
			t.Fatal(err)
		}
		got := index(mustCollect(t, col))
		assertValue(t, got, model.MetricHostTemp, "cpu-thermal", 42)
		assertValue(t, got, model.MetricProbeFail, "", 1)
	})
}

func readBody(t *testing.T, name string) []byte {
	t.Helper()
	_, body, err := testutil.ReadInput(filepath.Join("..", "..", "parse", "testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return body
}

func procFS(stat, mem, load, net []byte) fs.FS {
	return fstest.MapFS{
		"stat":    &fstest.MapFile{Data: stat},
		"meminfo": &fstest.MapFile{Data: mem},
		"loadavg": &fstest.MapFile{Data: load},
		"net/dev": &fstest.MapFile{Data: net},
	}
}

type swapFS struct {
	cur fs.FS
}

func (s *swapFS) set(fsys fs.FS) { s.cur = fsys }

func (s *swapFS) Open(name string) (fs.File, error) { return s.cur.Open(name) }

func mustCollect(t *testing.T, col *hoststat.Collector) collect.Result {
	t.Helper()
	got, err := col.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func index(res collect.Result) map[string]float64 {
	out := make(map[string]float64, len(res.Samples))
	for _, sample := range res.Samples {
		key := sample.Series.Name
		for _, label := range sample.Series.Labels {
			if label.Name == model.LabelTarget {
				continue
			}
			key += " " + label.Value
		}
		out[key] = sample.Value
	}
	return out
}

func assertValue(t *testing.T, got map[string]float64, name, extra string, want float64) {
	t.Helper()
	key := name
	if extra != "" {
		key += " " + extra
	}
	value, ok := got[key]
	if !ok || value != want {
		t.Fatalf("%s = %v ok %v, want %v\nmap %+v", key, value, ok, want, got)
	}
}
