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
