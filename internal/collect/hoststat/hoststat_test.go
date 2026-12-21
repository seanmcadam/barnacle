// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package hoststat_test

import (
	"bytes"
	"context"
	"io/fs"
	"log"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"time"

	"github.com/seanmcadam/barnacle/internal/clock"
	"github.com/seanmcadam/barnacle/internal/collect"
	"github.com/seanmcadam/barnacle/internal/collect/hoststat"
	"github.com/seanmcadam/barnacle/internal/model"
	"github.com/seanmcadam/barnacle/internal/notify/null"
	"github.com/seanmcadam/barnacle/internal/storage"
	"github.com/seanmcadam/barnacle/internal/storage/mem"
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

func TestStatFSTimeoutSkipsWedgedMount(t *testing.T) {
	t.Run("hoststat: a wedged mount times out and is not statfs'd again", func(t *testing.T) {
		release := make(chan struct{})
		var once sync.Once
		unlatch := func() { once.Do(func() { close(release) }) }
		t.Cleanup(unlatch)
		var wedged atomic.Int32
		const slow = "/mnt/wedged"
		col := newDiskCollector(t, clock.NewFake(time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)), 40*time.Millisecond, func(path string) (hoststat.Disk, error) {
			if path == slow {
				wedged.Add(1)
				<-release
				return hoststat.Disk{Total: 8, Free: 2, Avail: 1}, nil
			}
			if path != "/data" {
				t.Errorf("statfs %s", path)
			}
			return hoststat.Disk{Total: 100, Free: 40, Avail: 30}, nil
		})
		started := time.Now()
		first := mustCollect(t, col)
		if time.Since(started) > time.Second {
			t.Fatalf("collect waited %s", time.Since(started))
		}
		if first.Problem == nil || !strings.Contains(first.Problem.Error(), slow) || !strings.Contains(first.Problem.Error(), "timed out") {
			t.Fatalf("problem %v", first.Problem)
		}
		got := index(first)
		assertValue(t, got, model.MetricHostDiskTotal, "/data", 100)
		if _, ok := got[model.MetricHostDiskTotal+" "+slow]; ok {
			t.Fatal("wedged mount stored a size")
		}
		waitStatCalls(t, &wedged, 1)

		second := mustCollect(t, col)
		if wedged.Load() != 1 {
			t.Fatalf("statfs calls %d", wedged.Load())
		}
		if second.Problem == nil || !strings.Contains(second.Problem.Error(), "still running") {
			t.Fatalf("problem %v", second.Problem)
		}
		assertValue(t, index(second), model.MetricHostDiskTotal, "/data", 100)

		unlatch()
		deadline := time.Now().Add(time.Second)
		var third collect.Result
		for time.Now().Before(deadline) {
			third = mustCollect(t, col)
			if wedged.Load() >= 2 && third.Problem == nil {
				break
			}
			time.Sleep(5 * time.Millisecond)
		}
		if wedged.Load() < 2 || third.Problem != nil {
			t.Fatalf("calls %d problem %v", wedged.Load(), third.Problem)
		}
		assertValue(t, index(third), model.MetricHostDiskTotal, slow, 8)
		assertValue(t, index(third), model.MetricHostDiskTotal, "/data", 100)
	})
}

func TestBlockedStatFSDoesNotStallPoll(t *testing.T) {
	t.Run("hoststat: other collectors run while statfs is blocked", func(t *testing.T) {
		release := make(chan struct{})
		var once sync.Once
		unlatch := func() { once.Do(func() { close(release) }) }
		entered := make(chan struct{})
		var returned atomic.Bool
		when := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
		col := newDiskCollector(t, clock.NewFake(when), 2*time.Second, func(path string) (hoststat.Disk, error) {
			if path == "/mnt/wedged" {
				close(entered)
				<-release
				returned.Store(true)
				return hoststat.Disk{Total: 8, Free: 2, Avail: 1}, nil
			}
			return hoststat.Disk{Total: 100, Free: 40, Avail: 30}, nil
		})
		otherStarted := make(chan struct{})
		other := &otherCollector{name: "ping", started: otherStarted, when: when}
		store := openStore(t)
		sched := newHostSched(t, store, when, []collect.Collector{col, other}, time.Minute, nil)
		errCh := make(chan error, 1)
		done := make(chan struct{})
		go func() {
			errCh <- sched.Poll(context.Background())
			close(done)
		}()
		t.Cleanup(func() {
			unlatch()
			<-done
		})
		select {
		case <-entered:
		case <-time.After(time.Second):
			t.Fatal("statfs did not start")
		}
		select {
		case <-otherStarted:
		case <-time.After(300 * time.Millisecond):
			t.Fatal("other collector waited for statfs")
		}
		if returned.Load() {
			t.Fatal("statfs returned before the other collector ran")
		}
		unlatch()
		select {
		case err := <-errCh:
			if err != nil {
				t.Fatal(err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("poll did not finish after statfs returned")
		}
		if n := countSamples(t, store, diskSeries(collect.HostIdentity, "/data")); n != 1 {
			t.Fatalf("healthy disk samples %d", n)
		}
		if n := countSamples(t, store, diskSeries(collect.HostIdentity, "/mnt/wedged")); n != 1 {
			t.Fatalf("wedged disk samples %d", n)
		}
		if n := countSamples(t, store, other.series()); n != 1 {
			t.Fatalf("other samples %d", n)
		}
	})

	t.Run("hoststat: repeated polls do not start another statfs while one is wedged", func(t *testing.T) {
		release := make(chan struct{})
		var once sync.Once
		unlatch := func() { once.Do(func() { close(release) }) }
		t.Cleanup(unlatch)
		var wedged atomic.Int32
		when := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
		clk := clock.NewFake(when)
		col := newDiskCollector(t, clk, 50*time.Millisecond, func(path string) (hoststat.Disk, error) {
			if path == "/mnt/wedged" {
				wedged.Add(1)
				<-release
				return hoststat.Disk{Total: 8, Free: 2, Avail: 1}, nil
			}
			return hoststat.Disk{Total: 100, Free: 40, Avail: 30}, nil
		})
		other := &otherCollector{name: "ping", started: make(chan struct{}), when: when}
		store := openStore(t)
		var logBuf bytes.Buffer
		sched := newHostSched(t, store, when, []collect.Collector{col, other}, time.Minute, log.New(&logBuf, "", 0))
		ctx := context.Background()

		started := time.Now()
		if err := sched.Poll(ctx); err != nil {
			t.Fatal(err)
		}
		if time.Since(started) > time.Second {
			t.Fatalf("poll waited %s", time.Since(started))
		}
		waitStatCalls(t, &wedged, 1)
		if other.calls.Load() != 1 {
			t.Fatalf("other calls %d", other.calls.Load())
		}
		if n := countSamples(t, store, diskSeries(collect.HostIdentity, "/data")); n != 1 {
			t.Fatalf("healthy disk samples %d", n)
		}
		if n := countSamples(t, store, diskSeries(collect.HostIdentity, "/mnt/wedged")); n != 0 {
			t.Fatalf("wedged disk samples %d", n)
		}
		if n := countSamples(t, store, other.series()); n != 1 {
			t.Fatalf("other samples %d", n)
		}

		clk.Advance(time.Second)
		other.when = other.when.Add(time.Second)
		again := time.Now()
		if err := sched.Poll(ctx); err != nil {
			t.Fatal(err)
		}
		if time.Since(again) > 500*time.Millisecond {
			t.Fatalf("second poll waited %s", time.Since(again))
		}
		if wedged.Load() != 1 || other.calls.Load() != 2 {
			t.Fatalf("wedged %d other %d", wedged.Load(), other.calls.Load())
		}
		if n := countSamples(t, store, diskSeries(collect.HostIdentity, "/data")); n != 2 {
			t.Fatalf("healthy disk samples %d", n)
		}
		logText := logBuf.String()
		if !strings.Contains(logText, "timed out") || !strings.Contains(logText, "still running") {
			t.Fatalf("log %q", logText)
		}

		unlatch()
		deadline := time.Now().Add(time.Second)
		for time.Now().Before(deadline) && countSamples(t, store, diskSeries(collect.HostIdentity, "/mnt/wedged")) == 0 {
			if err := sched.Poll(ctx); err != nil {
				t.Fatal(err)
			}
			time.Sleep(5 * time.Millisecond)
		}
		if wedged.Load() < 2 {
			t.Fatalf("statfs calls %d", wedged.Load())
		}
		if countSamples(t, store, diskSeries(collect.HostIdentity, "/mnt/wedged")) == 0 {
			t.Fatal("wedged mount never stored a size")
		}
	})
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

func newDiskCollector(t *testing.T, clk clock.Clock, timeout time.Duration, stat hoststat.StatFS) *hoststat.Collector {
	t.Helper()
	col, err := hoststat.New(hoststat.Options{
		Name: "host",
		Proc: fstest.MapFS{
			"stat":    &fstest.MapFile{Data: []byte("cpu 1 0 0 1 0 0 0 0\n")},
			"meminfo": &fstest.MapFile{Data: []byte("MemTotal: 1000 kB\nMemAvailable: 400 kB\n")},
			"loadavg": &fstest.MapFile{Data: []byte("0.10 0.20 0.30 1/2 3\n")},
		},
		Sys:         fstest.MapFS{},
		Disks:       []string{"/mnt/wedged", "/data"},
		SkipNet:     true,
		StatFS:      stat,
		StatTimeout: timeout,
		Clock:       clk,
	})
	if err != nil {
		t.Fatal(err)
	}
	return col
}

func openStore(t *testing.T) storage.Store {
	t.Helper()
	store, err := mem.Open()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Error(err)
		}
	})
	return store
}

func newHostSched(t *testing.T, store storage.Store, when time.Time, cols []collect.Collector, interval time.Duration, logger *log.Logger) *collect.Scheduler {
	t.Helper()
	sched, err := collect.New(collect.Options{
		Store:      store,
		Notifier:   null.Notifier{},
		Clock:      clock.NewFake(when),
		Interval:   interval,
		Collectors: cols,
		Log:        logger,
	})
	if err != nil {
		t.Fatal(err)
	}
	return sched
}

func diskSeries(target, mount string) model.Series {
	return model.Series{
		Name: model.MetricHostDiskTotal,
		Labels: []model.Label{
			{Name: model.LabelTarget, Value: target},
			{Name: model.LabelMount, Value: mount},
		},
	}
}

func countSamples(t *testing.T, store storage.Store, series model.Series) int {
	t.Helper()
	got, err := store.QuerySamples(context.Background(), series, time.Time{}, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	return len(got)
}

func waitStatCalls(t *testing.T, calls *atomic.Int32, n int32) {
	t.Helper()
	deadline := time.Now().Add(time.Second)
	for calls.Load() < n {
		if time.Now().After(deadline) {
			t.Fatalf("statfs calls = %d, want %d", calls.Load(), n)
		}
		time.Sleep(time.Millisecond)
	}
}

type otherCollector struct {
	name    string
	started chan struct{}
	when    time.Time
	calls   atomic.Int32
}

func (o *otherCollector) Name() string { return o.name }

func (o *otherCollector) Identity() string { return o.name }

func (o *otherCollector) series() model.Series {
	return model.Series{Name: "other", Labels: []model.Label{{Name: "target", Value: o.name}}}
}

func (o *otherCollector) Collect(ctx context.Context) (collect.Result, error) {
	if err := ctx.Err(); err != nil {
		return collect.Result{}, err
	}
	o.calls.Add(1)
	if o.started != nil {
		select {
		case <-o.started:
		default:
			close(o.started)
		}
	}
	return collect.Result{Success: true, Samples: []model.Sample{{
		Series: o.series(),
		Time:   o.when,
		Value:  1,
	}}}, nil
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
