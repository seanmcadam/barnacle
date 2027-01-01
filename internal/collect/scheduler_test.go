// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package collect

import (
	"bytes"
	"context"
	"errors"
	"log"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/seanmcadam/barnacle/internal/alert"
	"github.com/seanmcadam/barnacle/internal/clock"
	"github.com/seanmcadam/barnacle/internal/model"
	"github.com/seanmcadam/barnacle/internal/notify"
	"github.com/seanmcadam/barnacle/internal/notify/null"
	"github.com/seanmcadam/barnacle/internal/storage"
	"github.com/seanmcadam/barnacle/internal/storage/mem"
	"github.com/seanmcadam/barnacle/internal/updown"
)

type fakeCollector struct {
	name   string
	result Result
	err    error
	calls  int
}

func (f *fakeCollector) Name() string { return f.name }

func (f *fakeCollector) Identity() string { return f.name }

func (f *fakeCollector) Collect(ctx context.Context) (Result, error) {
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	f.calls++
	if f.err != nil {
		return Result{}, f.err
	}
	return f.result, nil
}

type failNotifier struct{}

func (failNotifier) Notify(context.Context, model.Alert) error {
	return errors.New("notify down")
}

type identifiedCollector struct {
	fakeCollector
	id string
}

func (c *identifiedCollector) Identity() string { return c.id }

func TestSchedulerOutageUsesIdentity(t *testing.T) {
	t.Run("updown: outage target is the canonical IP", func(t *testing.T) {
		ctx := context.Background()
		store := openMem(t)
		when := time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)
		col := &identifiedCollector{
			fakeCollector: fakeCollector{name: "blackhole", result: Result{
				Samples: []model.Sample{{
					Series: model.Series{Name: "ping_unreachable", Labels: []model.Label{{Name: "target", Value: "192.0.2.1"}}},
					Time:   when,
					Value:  1,
				}},
				Success: false,
			}},
			id: "192.0.2.1",
		}
		sched := newSched(t, store, null.Notifier{}, clock.NewFake(when), []Collector{col}, map[string]Policy{
			"blackhole": {DownAfter: 1, UpAfter: 1},
		}, nil)
		if err := sched.Poll(ctx); err != nil {
			t.Fatal(err)
		}
		outages, err := store.ListOutages(ctx, "192.0.2.1")
		if err != nil {
			t.Fatal(err)
		}
		if len(outages) != 1 || outages[0].Target != "192.0.2.1" {
			t.Fatalf("outages = %+v", outages)
		}
		alerts, err := store.QueryAlerts(ctx, time.Time{}, time.Time{})
		if err != nil {
			t.Fatal(err)
		}
		if len(alerts) != 1 || alerts[0].Target != "192.0.2.1" {
			t.Fatalf("alerts = %+v", alerts)
		}
		meta, ok, err := store.GetTargetMeta(ctx, "192.0.2.1")
		if err != nil || !ok || meta.Name != "blackhole" {
			t.Fatalf("meta %+v ok=%v err=%v", meta, ok, err)
		}
	})
}

func TestSchedulerWritesSamples(t *testing.T) {
	t.Run("collector results are written to the store", func(t *testing.T) {
		ctx := context.Background()
		store := openMem(t)
		when := time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)
		series := model.Series{Name: "ping_loss_percent", Labels: []model.Label{{Name: "target", Value: "pi"}}}
		col := &fakeCollector{name: "pi", result: Result{
			Samples: []model.Sample{{Series: series, Time: when, Value: 0}},
			Success: true,
		}}
		sched := newSched(t, store, null.Notifier{}, clock.NewFake(when), []Collector{col}, nil, nil)
		if err := sched.Poll(ctx); err != nil {
			t.Fatal(err)
		}
		got, err := store.QuerySamples(ctx, series, time.Time{}, time.Time{})
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != 1 || got[0].Value != 0 || !got[0].Time.Equal(when) {
			t.Fatalf("samples = %+v", got)
		}
		if col.calls != 1 {
			t.Fatalf("calls = %d", col.calls)
		}
	})
}

func TestSchedulerKeepsAlertWhenNotifyFails(t *testing.T) {
	t.Run("the alert is in the store when Notify returns an error", func(t *testing.T) {
		ctx := context.Background()
		store := openMem(t)
		when := time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)
		series := model.Series{Name: "ping_rtt_avg_ms", Labels: []model.Label{{Name: "target", Value: "pi"}}}
		col := &fakeCollector{name: "pi", result: Result{
			Samples: []model.Sample{{Series: series, Time: when, Value: 150}},
			Success: true,
		}}
		var logBuf bytes.Buffer
		logger := log.New(&logBuf, "", 0)
		sched := newSched(t, store, failNotifier{}, clock.NewFake(when), []Collector{col}, map[string]Policy{
			"pi": {
				DownAfter: 3,
				UpAfter:   2,
				Metrics: []Metric{{
					Series:    series.Name,
					Name:      alert.NameLatency,
					Threshold: alert.Threshold{Warn: 50, Critical: 100},
				}},
			},
		}, logger)
		if err := sched.Poll(ctx); err != nil {
			t.Fatal(err)
		}
		alerts, err := store.QueryAlerts(ctx, time.Time{}, time.Time{})
		if err != nil {
			t.Fatal(err)
		}
		if len(alerts) != 1 {
			t.Fatalf("alerts = %+v", alerts)
		}
		got := alerts[0]
		if got.Target != "pi" || got.Name != alert.NameLatency || got.State != model.StateCritical || !got.Time.Equal(when) {
			t.Fatalf("alert = %+v", got)
		}
		if !bytes.Contains(logBuf.Bytes(), []byte("notify down")) {
			t.Fatalf("log %q", logBuf.String())
		}
		outages, err := store.ListOutages(ctx, "pi")
		if err != nil {
			t.Fatal(err)
		}
		if len(outages) != 0 {
			t.Fatalf("success stored an outage: %+v", outages)
		}
	})
}

func TestSchedulerNullNotifierStoresOutage(t *testing.T) {
	ctx := context.Background()
	store := openMem(t)
	clk := clock.NewFake(time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC))
	upSeries := model.Series{Name: "ping_unreachable", Labels: []model.Label{{Name: "target", Value: "up"}}}
	downSeries := model.Series{Name: "ping_unreachable", Labels: []model.Label{{Name: "target", Value: "blackhole"}}}
	up := &fakeCollector{name: "up", result: Result{
		Samples: []model.Sample{{Series: upSeries, Time: clk.Now(), Value: 0}},
		Success: true,
	}}
	down := &fakeCollector{name: "blackhole", result: Result{
		Samples: []model.Sample{{Series: downSeries, Time: clk.Now(), Value: 1}},
		Success: false,
	}}
	policies := map[string]Policy{
		"up":        {DownAfter: 3, UpAfter: 2},
		"blackhole": {DownAfter: 2, UpAfter: 2},
	}
	sched := newSched(t, store, null.Notifier{}, clk, []Collector{up, down}, policies, nil)
	for i := 0; i < 2; i++ {
		up.result.Samples[0].Time = clk.Now()
		down.result.Samples[0].Time = clk.Now()
		if err := sched.Poll(ctx); err != nil {
			t.Fatal(err)
		}
		clk.Advance(time.Second)
	}
	upOut, err := store.ListOutages(ctx, "up")
	if err != nil {
		t.Fatal(err)
	}
	if len(upOut) != 0 {
		t.Fatalf("up outages = %+v", upOut)
	}
	downOut, err := store.ListOutages(ctx, "blackhole")
	if err != nil {
		t.Fatal(err)
	}
	if len(downOut) != 1 || !downOut[0].End.IsZero() || downOut[0].Target != "blackhole" {
		t.Fatalf("outages = %+v", downOut)
	}
	alerts, err := store.QueryAlerts(ctx, time.Time{}, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if len(alerts) != 1 || alerts[0].State != model.StateCritical || alerts[0].Name != updown.AlertName {
		t.Fatalf("alerts = %+v", alerts)
	}
	got, err := store.QuerySamples(ctx, upSeries, time.Time{}, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("up samples = %+v", got)
	}
}

func TestSchedulerUsesPollClock(t *testing.T) {
	t.Run("scheduler: up/down timestamps come from the poll clock, not Samples[0]", func(t *testing.T) {
		ctx := context.Background()
		store := openMem(t)
		when := time.Date(2026, 12, 26, 15, 0, 0, 0, time.UTC)
		clk := clock.NewFake(when)
		past := when.Add(-5 * time.Second)
		col := &fakeCollector{name: "dish", result: Result{
			Success: false,
			Samples: []model.Sample{{
				Series: model.Series{Name: model.MetricProbeFail, Labels: []model.Label{{Name: "target", Value: "dish"}}},
				Time:   past,
				Value:  1,
			}},
		}}
		sched := newSched(t, store, null.Notifier{}, clk, []Collector{col}, map[string]Policy{
			"dish": {DownAfter: 1, UpAfter: 1},
		}, nil)
		if err := sched.Poll(ctx); err != nil {
			t.Fatal(err)
		}
		outages, err := store.ListOutages(ctx, "dish")
		if err != nil {
			t.Fatal(err)
		}
		if len(outages) != 1 || !outages[0].Start.Equal(when) {
			t.Fatalf("down outage = %+v, want start %s", outages, when)
		}
		alerts, err := store.QueryAlerts(ctx, time.Time{}, time.Time{})
		if err != nil {
			t.Fatal(err)
		}
		if len(alerts) != 1 || !alerts[0].Time.Equal(when) {
			t.Fatalf("down alert = %+v, want time %s", alerts, when)
		}

		recoverAt := when.Add(time.Second)
		clk.Advance(time.Second)
		col.result.Success = true
		col.result.Samples[0].Time = recoverAt.Add(-4 * time.Second)
		col.result.Samples[0].Value = 0
		if err := sched.Poll(ctx); err != nil {
			t.Fatal(err)
		}
		outages, err = store.ListOutages(ctx, "dish")
		if err != nil {
			t.Fatal(err)
		}
		if len(outages) != 1 || outages[0].End.IsZero() || !outages[0].End.Equal(recoverAt) {
			t.Fatalf("recover outage = %+v, want end %s", outages, recoverAt)
		}
		alerts, err = store.QueryAlerts(ctx, time.Time{}, time.Time{})
		if err != nil {
			t.Fatal(err)
		}
		if len(alerts) != 2 || !alerts[1].Time.Equal(recoverAt) || alerts[1].State != model.StateRecovered {
			t.Fatalf("recover alerts = %+v, want recovered at %s", alerts, recoverAt)
		}
	})
}

func TestSchedulerRestoresOpenOutage(t *testing.T) {
	ctx := context.Background()
	store := openMem(t)
	start := time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)
	if err := store.PutOutage(ctx, model.Outage{Target: "pi", Start: start}); err != nil {
		t.Fatal(err)
	}
	when := start.Add(time.Minute)
	col := &fakeCollector{name: "pi", result: Result{Success: true, Samples: []model.Sample{{
		Series: model.Series{Name: "ping_unreachable", Labels: []model.Label{{Name: "target", Value: "pi"}}},
		Time:   when,
		Value:  0,
	}}}}
	sched := newSched(t, store, null.Notifier{}, clock.NewFake(when), []Collector{col}, map[string]Policy{
		"pi": {DownAfter: 3, UpAfter: 2},
	}, nil)
	if err := sched.Poll(ctx); err != nil {
		t.Fatal(err)
	}
	outages, err := store.ListOutages(ctx, "pi")
	if err != nil {
		t.Fatal(err)
	}
	if len(outages) != 1 || !outages[0].End.IsZero() {
		t.Fatalf("one success closed the outage: %+v", outages)
	}
	recoveredAt := when.Add(time.Minute)
	col.result.Samples[0].Time = recoveredAt
	sched.clock = clock.NewFake(recoveredAt)
	if err := sched.Poll(ctx); err != nil {
		t.Fatal(err)
	}
	outages, err = store.ListOutages(ctx, "pi")
	if err != nil {
		t.Fatal(err)
	}
	if len(outages) != 1 || outages[0].End.IsZero() || outages[0].Duration() != recoveredAt.Sub(start) {
		t.Fatalf("outages = %+v", outages)
	}
}

func TestSchedulerLabelMatch(t *testing.T) {
	t.Run("bandwidth thresholds on two interfaces alert separately", func(t *testing.T) {
		ctx := context.Background()
		store := openMem(t)
		when := time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)
		labels := func(iface string) []model.Label {
			return []model.Label{{Name: model.LabelInterface, Value: iface}}
		}
		series := func(iface string, value float64) model.Sample {
			return model.Sample{
				Series: model.Series{Name: model.MetricIfInOctets, Labels: labels(iface)},
				Time:   when,
				Value:  value,
			}
		}
		col := &fakeCollector{name: "router", result: Result{
			Samples: []model.Sample{series("eth0", 10), series("eth1", 500)},
			Success: true,
		}}
		th := alert.Threshold{Warn: 100, Critical: 400}
		sched := newSched(t, store, null.Notifier{}, clock.NewFake(when), []Collector{col}, map[string]Policy{
			"router": {DownAfter: 3, UpAfter: 2, Metrics: []Metric{
				{Series: model.MetricIfInOctets, Labels: labels("eth0"), Name: "bandwidth-in/eth0", Threshold: th},
				{Series: model.MetricIfInOctets, Labels: labels("eth1"), Name: "bandwidth-in/eth1", Threshold: th},
			}},
		}, nil)
		if err := sched.Poll(ctx); err != nil {
			t.Fatal(err)
		}
		alerts, err := store.QueryAlerts(ctx, time.Time{}, time.Time{})
		if err != nil {
			t.Fatal(err)
		}
		if len(alerts) != 1 || alerts[0].Name != "bandwidth-in/eth1" || alerts[0].State != model.StateCritical {
			t.Fatalf("alerts = %+v", alerts)
		}
	})
}

func TestSchedulerRunStops(t *testing.T) {
	store := openMem(t)
	col := &fakeCollector{name: "pi", result: Result{Success: true}}
	sched := newSched(t, store, nil, clock.NewFake(time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)), []Collector{col}, nil, nil)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := sched.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if col.calls != 0 {
		t.Fatalf("cancelled run polled %d times", col.calls)
	}
}

func TestNewRejects(t *testing.T) {
	store := openMem(t)
	if _, err := New(Options{Interval: time.Second}); err == nil {
		t.Fatal("missing store")
	}
	if _, err := New(Options{Store: store}); err == nil {
		t.Fatal("missing interval")
	}
	if _, err := New(Options{Store: store, Interval: time.Second, Collectors: []Collector{&fakeCollector{}}}); err == nil {
		t.Fatal("empty name")
	}
}

func openMem(t *testing.T) storage.Store {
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

func TestSchedulerStoresCollectorAlerts(t *testing.T) {
	ctx := context.Background()
	store := openMem(t)
	when := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	col := &fakeCollector{name: "pc", result: Result{
		Success: true,
		Alerts: []model.Alert{{
			Time: when, Target: "pc", Name: "smart-reallocated/sda",
			State: model.StateCritical, Message: "Reallocated_Sector_Ct increased",
		}},
	}}
	sched := newSched(t, store, null.Notifier{}, clock.NewFake(when), []Collector{col}, nil, nil)
	if err := sched.Poll(ctx); err != nil {
		t.Fatal(err)
	}
	alerts, err := store.QueryAlerts(ctx, time.Time{}, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if len(alerts) != 1 || alerts[0].Name != "smart-reallocated/sda" || alerts[0].State != model.StateCritical {
		t.Fatalf("%+v", alerts)
	}
}

func TestSchedulerNotifyReenters(t *testing.T) {
	t.Run("a notifier can call back into the scheduler", func(t *testing.T) {
		ctx := context.Background()
		store := openMem(t)
		when := time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)
		series := model.Series{Name: "ping_rtt_avg_ms", Labels: []model.Label{{Name: "target", Value: "pi"}}}
		col := &fakeCollector{name: "pi", result: Result{
			Samples: []model.Sample{{Series: series, Time: when, Value: 150}},
			Success: true,
		}}
		hook := &reenterNotifier{}
		sched := newSched(t, store, hook, clock.NewFake(when), []Collector{col}, map[string]Policy{
			"pi": {Metrics: []Metric{{
				Series:    series.Name,
				Name:      alert.NameLatency,
				Threshold: alert.Threshold{Warn: 50, Critical: 100},
			}}},
		}, nil)
		hook.sched = sched
		errCh := make(chan error, 1)
		go func() { errCh <- sched.Poll(ctx) }()
		select {
		case err := <-errCh:
			if err != nil {
				t.Fatal(err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("notifier re-entered the scheduler and stalled")
		}
		alerts, err := store.QueryAlerts(ctx, time.Time{}, time.Time{})
		if err != nil {
			t.Fatal(err)
		}
		if len(alerts) != 3 {
			t.Fatalf("alerts = %+v", alerts)
		}
	})
}

type reenterNotifier struct {
	sched   *Scheduler
	entered atomic.Bool
}

func (r *reenterNotifier) Notify(ctx context.Context, al model.Alert) error {
	if !r.entered.CompareAndSwap(false, true) {
		return nil
	}
	if err := r.sched.Alert(ctx, model.Alert{
		Time: al.Time, Target: al.Target, Name: "hook", State: model.StateWarn, Message: "hook",
	}); err != nil {
		return err
	}
	return r.sched.ApplyLink(ctx, al.Target+"/eth0", false, al.Time)
}

func TestReplace(t *testing.T) {
	t.Run("scheduler: replace swaps the collector used on the next poll", func(t *testing.T) {
		store := openMem(t)
		first := &fakeCollector{name: "old", result: Result{Success: true}}
		sched := newSched(t, store, nil, clock.NewFake(time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)), []Collector{first}, nil, nil)
		next := &fakeCollector{name: "new", result: Result{Success: true}}
		if err := sched.Replace([]Collector{next}, nil, time.Second, nil); err != nil {
			t.Fatal(err)
		}
		if err := sched.Poll(context.Background()); err != nil {
			t.Fatal(err)
		}
		if first.calls != 0 || next.calls != 1 {
			t.Fatalf("old %d new %d", first.calls, next.calls)
		}
	})
}

func TestPollWedgedCollectorDoesNotStall(t *testing.T) {
	t.Run("scheduler: a wedged collector does not stall the rest of the poll", func(t *testing.T) {
		ctx := context.Background()
		store := openMem(t)
		when := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
		release := make(chan struct{})
		var once sync.Once
		unlatch := func() { once.Do(func() { close(release) }) }
		wedged := &stallCollector{name: "wedged", release: release}
		other := &stallCollector{name: "other", sample: true, when: when}
		var logBuf bytes.Buffer
		sched := newSchedInterval(t, store, clock.NewFake(when), []Collector{wedged, other}, 150*time.Millisecond, log.New(&logBuf, "", 0))
		t.Cleanup(func() {
			unlatch()
			waitCollector(t, sched, &wedged.calls, 2)
		})

		started := time.Now()
		err := sched.Poll(ctx)
		elapsed := time.Since(started)
		if err == nil || !strings.Contains(err.Error(), "wedged") || !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("poll error %v", err)
		}
		if elapsed > time.Second {
			t.Fatalf("poll waited %s for the wedged collector", elapsed)
		}
		if wedged.calls.Load() != 1 || other.calls.Load() != 1 {
			t.Fatalf("wedged %d other %d", wedged.calls.Load(), other.calls.Load())
		}
		got, err := store.QuerySamples(ctx, other.series(), time.Time{}, time.Time{})
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != 1 || got[0].Value != 1 {
			t.Fatalf("other samples %+v", got)
		}
		miss, err := store.QuerySamples(ctx, wedged.series(), time.Time{}, time.Time{})
		if err != nil {
			t.Fatal(err)
		}
		if len(miss) != 0 {
			t.Fatalf("wedged stored %+v while still blocked", miss)
		}

		again := time.Now()
		if err := sched.Poll(ctx); err != nil {
			t.Fatal(err)
		}
		if time.Since(again) > 500*time.Millisecond {
			t.Fatalf("second poll waited %s", time.Since(again))
		}
		if wedged.calls.Load() != 1 || other.calls.Load() != 2 {
			t.Fatalf("after skip wedged %d other %d", wedged.calls.Load(), other.calls.Load())
		}
		if !strings.Contains(logBuf.String(), "previous poll still running") {
			t.Fatalf("log %q", logBuf.String())
		}
	})
}

func TestPollCancelDoesNotWait(t *testing.T) {
	t.Run("scheduler: shutdown does not wait for a wedged collector", func(t *testing.T) {
		store := openMem(t)
		release := make(chan struct{})
		var once sync.Once
		unlatch := func() { once.Do(func() { close(release) }) }
		wedged := &stallCollector{name: "wedged", release: release}
		sched := newSchedInterval(t, store, clock.NewFake(time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)), []Collector{wedged}, time.Minute, nil)
		t.Cleanup(func() {
			unlatch()
			waitCollector(t, sched, &wedged.calls, 2)
		})
		ctx, cancel := context.WithCancel(context.Background())
		errCh := make(chan error, 1)
		go func() { errCh <- sched.Poll(ctx) }()
		waitCalls(t, &wedged.calls, 1)
		cancel()
		select {
		case err := <-errCh:
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("poll error %v", err)
			}
		case <-time.After(time.Second):
			t.Fatal("shutdown waited for the wedged collector")
		}
	})
}

func TestPollConcurrentCollectors(t *testing.T) {
	t.Run("scheduler: collectors in one poll store together", func(t *testing.T) {
		ctx := context.Background()
		store := openMem(t)
		when := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
		const n = 8
		cols := make([]Collector, n)
		policies := make(map[string]Policy, n)
		for i := 0; i < n; i++ {
			name := "t" + string(rune('a'+i))
			cols[i] = &stallCollector{name: name, sample: true, when: when, value: float64(i + 1)}
			policies[name] = Policy{
				DownAfter: 2,
				UpAfter:   2,
				Metrics: []Metric{{
					Series:    "other",
					Name:      "latency",
					Threshold: alert.Threshold{Warn: 0, Critical: 100},
				}},
			}
		}
		sched := newSchedInterval(t, store, clock.NewFake(when), cols, time.Minute, nil)
		sched.policies = policies
		if err := sched.Poll(ctx); err != nil {
			t.Fatal(err)
		}
		for i := 0; i < n; i++ {
			col := cols[i].(*stallCollector)
			if col.calls.Load() != 1 {
				t.Fatalf("%s calls %d", col.name, col.calls.Load())
			}
			got, err := store.QuerySamples(ctx, col.series(), time.Time{}, time.Time{})
			if err != nil {
				t.Fatal(err)
			}
			if len(got) != 1 || got[0].Value != col.value {
				t.Fatalf("%s samples %+v", col.name, got)
			}
		}
		alerts, err := store.QueryAlerts(ctx, time.Time{}, time.Time{})
		if err != nil {
			t.Fatal(err)
		}
		if len(alerts) != n {
			t.Fatalf("alerts %d %+v", len(alerts), alerts)
		}
	})
}

// stallCollector blocks until release. A nil release returns immediately.
type stallCollector struct {
	name    string
	release <-chan struct{}
	sample  bool
	when    time.Time
	value   float64
	calls   atomic.Int32
}

func (s *stallCollector) Name() string { return s.name }

func (s *stallCollector) Identity() string { return s.name }

func (s *stallCollector) series() model.Series {
	return model.Series{Name: "other", Labels: []model.Label{{Name: "target", Value: s.name}}}
}

func (s *stallCollector) Collect(ctx context.Context) (Result, error) {
	s.calls.Add(1)
	if s.release != nil {
		<-s.release
	}
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	if !s.sample {
		return Result{Success: true}, nil
	}
	value := s.value
	if value == 0 {
		value = 1
	}
	when := s.when
	if when.IsZero() {
		when = time.Unix(0, 0).UTC()
	}
	return Result{Success: true, Samples: []model.Sample{{
		Series: s.series(),
		Time:   when,
		Value:  value,
	}}}, nil
}

func waitCalls(t *testing.T, calls *atomic.Int32, n int32) {
	t.Helper()
	deadline := time.Now().Add(time.Second)
	for calls.Load() < n {
		if time.Now().After(deadline) {
			t.Fatalf("calls = %d, want %d", calls.Load(), n)
		}
		time.Sleep(time.Millisecond)
	}
}

// waitCollector polls until calls reaches n, which means the previous
// in-flight Collect has finished and a later one has run to completion.
func waitCollector(t *testing.T, sched *Scheduler, calls *atomic.Int32, n int32) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for calls.Load() < n && time.Now().Before(deadline) {
		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		_ = sched.Poll(ctx)
		cancel()
	}
	if calls.Load() < n {
		t.Errorf("collector did not go idle, calls=%d", calls.Load())
	}
}

func newSchedInterval(t *testing.T, store storage.Store, clk clock.Clock, cols []Collector, interval time.Duration, logger *log.Logger) *Scheduler {
	t.Helper()
	sched, err := New(Options{
		Store:      store,
		Notifier:   null.Notifier{},
		Clock:      clk,
		Interval:   interval,
		Collectors: cols,
		Log:        logger,
	})
	if err != nil {
		t.Fatal(err)
	}
	return sched
}

func newSched(t *testing.T, store storage.Store, n notify.Notifier, clk clock.Clock, cols []Collector, policies map[string]Policy, logger *log.Logger) *Scheduler {
	t.Helper()
	sched, err := New(Options{
		Store:      store,
		Notifier:   n,
		Clock:      clk,
		Interval:   time.Minute,
		Collectors: cols,
		Policies:   policies,
		Log:        logger,
	})
	if err != nil {
		t.Fatal(err)
	}
	return sched
}

type hierarchyCollector struct {
	name    string
	id      string
	success bool
	calls   int
	samples []model.Sample
	alerts  []model.Alert
	before  func()
	collect func(context.Context) (Result, error)
}

func (h *hierarchyCollector) Name() string { return h.name }

func (h *hierarchyCollector) Identity() string {
	if h.id != "" {
		return h.id
	}
	return h.name
}

func (h *hierarchyCollector) Collect(ctx context.Context) (Result, error) {
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	if h.collect != nil {
		return h.collect(ctx)
	}
	if h.before != nil {
		h.before()
	}
	h.calls++
	return Result{Success: h.success, Samples: h.samples, Alerts: h.alerts}, nil
}

func TestDeviceHierarchy(t *testing.T) {
	when := time.Date(2026, 12, 21, 2, 0, 0, 0, time.UTC)
	ctx := context.Background()

	t.Run("scheduler: a down gateway skips ping and later checks on devices that depend on it", func(t *testing.T) {
		store := openMem(t)
		if err := store.PutOutage(ctx, model.Outage{Target: "192.0.2.1", Start: when.Add(-time.Minute)}); err != nil {
			t.Fatal(err)
		}
		release := make(chan struct{})
		var once sync.Once
		t.Cleanup(func() { once.Do(func() { close(release) }) })
		gw := &hierarchyCollector{name: "gateway", id: "192.0.2.1", success: false}
		cam := &stallCollector{name: "camera", release: release}
		var logBuf bytes.Buffer
		sched := newSchedInterval(t, store, clock.NewFake(when), []Collector{gw, cam}, 200*time.Millisecond, log.New(&logBuf, "", 0))
		sched.policies = map[string]Policy{
			"gateway": {DownAfter: 1, UpAfter: 1},
			"camera":  {DownAfter: 1, UpAfter: 1, Parent: "gateway"},
		}
		started := time.Now()
		if err := sched.Poll(ctx); err != nil {
			t.Fatal(err)
		}
		if time.Since(started) >= 500*time.Millisecond {
			t.Fatalf("poll waited %s", time.Since(started))
		}
		if gw.calls != 1 || cam.calls.Load() != 0 {
			t.Fatalf("gateway %d camera %d", gw.calls, cam.calls.Load())
		}
		if !strings.Contains(logBuf.String(), "collect camera: skipped, upstream down") {
			t.Fatalf("log %q", logBuf.String())
		}
		samples, err := store.QuerySamples(ctx, model.Series{Name: "ping_unreachable", Labels: []model.Label{{Name: "target", Value: "192.0.2.10"}}}, time.Time{}, time.Time{})
		if err != nil {
			t.Fatal(err)
		}
		if len(samples) != 0 {
			t.Fatalf("samples %+v", samples)
		}
	})

	t.Run("scheduler: an up gateway still polls the downstream devices", func(t *testing.T) {
		store := openMem(t)
		gw := &hierarchyCollector{name: "gateway", id: "192.0.2.1", success: true}
		cam := &hierarchyCollector{name: "camera", id: "192.0.2.10", success: true, samples: []model.Sample{{
			Series: model.Series{Name: "ping_unreachable", Labels: []model.Label{{Name: "target", Value: "192.0.2.10"}}},
			Time:   when, Value: 0,
		}}}
		sched := newSched(t, store, null.Notifier{}, clock.NewFake(when), []Collector{cam, gw}, map[string]Policy{
			"gateway": {DownAfter: 1, UpAfter: 1},
			"camera":  {DownAfter: 1, UpAfter: 1, Parent: "gateway"},
		}, nil)
		if err := sched.Poll(ctx); err != nil {
			t.Fatal(err)
		}
		if gw.calls != 1 || cam.calls != 1 {
			t.Fatalf("gateway %d camera %d", gw.calls, cam.calls)
		}
		samples, err := store.QuerySamples(ctx, cam.samples[0].Series, time.Time{}, time.Time{})
		if err != nil {
			t.Fatal(err)
		}
		if len(samples) != 1 {
			t.Fatalf("samples %+v", samples)
		}
	})

	t.Run("scheduler: a down gateway skips a transitive downstream device", func(t *testing.T) {
		store := openMem(t)
		if err := store.PutOutage(ctx, model.Outage{Target: "192.0.2.1", Start: when.Add(-time.Minute)}); err != nil {
			t.Fatal(err)
		}
		gw := &hierarchyCollector{name: "gateway", id: "192.0.2.1", success: false}
		sw := &hierarchyCollector{name: "switch", id: "192.0.2.2", success: true}
		cam := &hierarchyCollector{name: "camera", id: "192.0.2.3", success: true}
		sched := newSched(t, store, null.Notifier{}, clock.NewFake(when), []Collector{cam, sw, gw}, map[string]Policy{
			"gateway": {DownAfter: 1, UpAfter: 1},
			"switch":  {DownAfter: 1, UpAfter: 1, Parent: "gateway"},
			"camera":  {DownAfter: 1, UpAfter: 1, Parent: "switch"},
		}, nil)
		if err := sched.Poll(ctx); err != nil {
			t.Fatal(err)
		}
		if gw.calls != 1 || sw.calls != 0 || cam.calls != 0 {
			t.Fatalf("gateway %d switch %d camera %d", gw.calls, sw.calls, cam.calls)
		}
		for _, id := range []string{"192.0.2.2", "192.0.2.3"} {
			outages, err := store.ListOutages(ctx, id)
			if err != nil {
				t.Fatal(err)
			}
			if len(outages) != 0 {
				t.Fatalf("%s outages %+v", id, outages)
			}
		}
	})

	t.Run("scheduler: an upstream that comes back up checks downstream devices in order", func(t *testing.T) {
		store := openMem(t)
		if err := store.PutOutage(ctx, model.Outage{Target: "192.0.2.1", Start: when.Add(-time.Minute)}); err != nil {
			t.Fatal(err)
		}
		gw := &hierarchyCollector{name: "gateway", id: "192.0.2.1", success: true}
		sw := &hierarchyCollector{name: "switch", id: "192.0.2.2", success: true}
		cam := &hierarchyCollector{name: "camera", id: "192.0.2.3", success: true}
		cam.before = func() {
			if sw.calls != 1 {
				t.Errorf("camera ran before the switch finished, switch calls %d", sw.calls)
			}
		}
		sched := newSched(t, store, null.Notifier{}, clock.NewFake(when), []Collector{cam, sw, gw}, map[string]Policy{
			"gateway": {DownAfter: 1, UpAfter: 1},
			"switch":  {DownAfter: 1, UpAfter: 1, Parent: "gateway"},
			"camera":  {DownAfter: 1, UpAfter: 1, Parent: "switch"},
		}, nil)
		if err := sched.Poll(ctx); err != nil {
			t.Fatal(err)
		}
		if gw.calls != 1 || sw.calls != 1 || cam.calls != 1 {
			t.Fatalf("gateway %d switch %d camera %d", gw.calls, sw.calls, cam.calls)
		}
		outages, err := store.ListOutages(ctx, "192.0.2.1")
		if err != nil {
			t.Fatal(err)
		}
		if len(outages) != 1 || outages[0].End.IsZero() {
			t.Fatalf("gateway outage %+v", outages)
		}
		for _, id := range []string{"192.0.2.2", "192.0.2.3"} {
			rows, err := store.ListOutages(ctx, id)
			if err != nil {
				t.Fatal(err)
			}
			if len(rows) != 0 {
				t.Fatalf("%s outages %+v", id, rows)
			}
		}
	})

	t.Run("scheduler: a middle device that is down keeps its child skipped", func(t *testing.T) {
		store := openMem(t)
		if err := store.PutOutage(ctx, model.Outage{Target: "192.0.2.1", Start: when.Add(-time.Minute)}); err != nil {
			t.Fatal(err)
		}
		gw := &hierarchyCollector{name: "gateway", id: "192.0.2.1", success: true}
		sw := &hierarchyCollector{name: "switch", id: "192.0.2.2", success: false}
		cam := &hierarchyCollector{name: "camera", id: "192.0.2.3", success: true}
		sched := newSched(t, store, null.Notifier{}, clock.NewFake(when), []Collector{gw, sw, cam}, map[string]Policy{
			"gateway": {DownAfter: 1, UpAfter: 1},
			"switch":  {DownAfter: 1, UpAfter: 1, Parent: "gateway"},
			"camera":  {DownAfter: 1, UpAfter: 1, Parent: "switch"},
		}, nil)
		if err := sched.Poll(ctx); err != nil {
			t.Fatal(err)
		}
		if gw.calls != 1 || sw.calls != 1 || cam.calls != 0 {
			t.Fatalf("gateway %d switch %d camera %d", gw.calls, sw.calls, cam.calls)
		}
		outages, err := store.ListOutages(ctx, "192.0.2.2")
		if err != nil {
			t.Fatal(err)
		}
		if len(outages) != 1 || !outages[0].End.IsZero() {
			t.Fatalf("switch outage %+v", outages)
		}
	})

	t.Run("scheduler: a skipped device keeps its streak and open outage", func(t *testing.T) {
		store := openMem(t)
		gw := &hierarchyCollector{name: "gateway", id: "192.0.2.1", success: true}
		cam := &hierarchyCollector{name: "camera", id: "192.0.2.10", success: false}
		sched := newSched(t, store, null.Notifier{}, clock.NewFake(when), []Collector{gw, cam}, map[string]Policy{
			"gateway": {DownAfter: 1, UpAfter: 1},
			"camera":  {DownAfter: 2, UpAfter: 1, Parent: "gateway"},
		}, nil)
		if err := sched.Poll(ctx); err != nil {
			t.Fatal(err)
		}
		if cam.calls != 1 {
			t.Fatalf("calls %d", cam.calls)
		}
		outages, err := store.ListOutages(ctx, "192.0.2.10")
		if err != nil {
			t.Fatal(err)
		}
		if len(outages) != 0 {
			t.Fatalf("streak opened %+v", outages)
		}

		gw.success = false
		sched.mu.Lock()
		sched.states["gateway"] = updown.State{Status: updown.StatusDown, Since: when}
		sched.mu.Unlock()
		if err := sched.Poll(ctx); err != nil {
			t.Fatal(err)
		}
		if cam.calls != 1 {
			t.Fatalf("skipped calls %d", cam.calls)
		}

		gw.success = true
		if err := sched.Poll(ctx); err != nil {
			t.Fatal(err)
		}
		if cam.calls != 2 {
			t.Fatalf("resumed calls %d", cam.calls)
		}
		outages, err = store.ListOutages(ctx, "192.0.2.10")
		if err != nil {
			t.Fatal(err)
		}
		if len(outages) != 1 || !outages[0].End.IsZero() {
			t.Fatalf("outage after resume %+v", outages)
		}

		openStore := openMem(t)
		if err := openStore.PutOutage(ctx, model.Outage{Target: "192.0.2.1", Start: when.Add(-2 * time.Minute)}); err != nil {
			t.Fatal(err)
		}
		if err := openStore.PutOutage(ctx, model.Outage{Target: "192.0.2.10", Start: when.Add(-time.Minute)}); err != nil {
			t.Fatal(err)
		}
		gw = &hierarchyCollector{name: "gateway", id: "192.0.2.1", success: false}
		cam = &hierarchyCollector{name: "camera", id: "192.0.2.10", success: true}
		held := newSched(t, openStore, null.Notifier{}, clock.NewFake(when), []Collector{gw, cam}, map[string]Policy{
			"gateway": {DownAfter: 1, UpAfter: 1},
			"camera":  {DownAfter: 1, UpAfter: 1, Parent: "gateway"},
		}, nil)
		if err := held.Poll(ctx); err != nil {
			t.Fatal(err)
		}
		if cam.calls != 0 {
			t.Fatalf("held calls %d", cam.calls)
		}
		rows, err := openStore.ListOutages(ctx, "192.0.2.10")
		if err != nil {
			t.Fatal(err)
		}
		if len(rows) != 1 || !rows[0].End.IsZero() {
			t.Fatalf("held outage %+v", rows)
		}
		gw.success = true
		if err := held.Poll(ctx); err != nil {
			t.Fatal(err)
		}
		if cam.calls != 1 {
			t.Fatalf("release calls %d", cam.calls)
		}
		rows, err = openStore.ListOutages(ctx, "192.0.2.10")
		if err != nil {
			t.Fatal(err)
		}
		if len(rows) != 1 || rows[0].End.IsZero() {
			t.Fatalf("closed outage %+v", rows)
		}
	})

	t.Run("scheduler: one success does not release a downstream device before the upstream is up", func(t *testing.T) {
		store := openMem(t)
		if err := store.PutOutage(ctx, model.Outage{Target: "192.0.2.1", Start: when.Add(-time.Minute)}); err != nil {
			t.Fatal(err)
		}
		gw := &hierarchyCollector{name: "gateway", id: "192.0.2.1", success: true}
		cam := &hierarchyCollector{name: "camera", id: "192.0.2.10", success: true}
		sched := newSched(t, store, null.Notifier{}, clock.NewFake(when), []Collector{gw, cam}, map[string]Policy{
			"gateway": {DownAfter: 1, UpAfter: 2},
			"camera":  {DownAfter: 1, UpAfter: 1, Parent: "gateway"},
		}, nil)
		if err := sched.Poll(ctx); err != nil {
			t.Fatal(err)
		}
		if cam.calls != 0 {
			t.Fatalf("released early, calls %d", cam.calls)
		}
		if err := sched.Poll(ctx); err != nil {
			t.Fatal(err)
		}
		if cam.calls != 1 {
			t.Fatalf("calls %d", cam.calls)
		}
	})
}
