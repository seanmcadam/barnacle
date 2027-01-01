// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package collect

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/seanmcadam/barnacle/internal/alert"
	"github.com/seanmcadam/barnacle/internal/clock"
	"github.com/seanmcadam/barnacle/internal/model"
	"github.com/seanmcadam/barnacle/internal/notify/recording"
	"github.com/seanmcadam/barnacle/internal/updown"
)

type adoptCollector struct {
	mu      sync.Mutex
	name    string
	id      string
	success bool
	problem error
	samples []model.Sample
	started chan struct{}
	release chan struct{}
}

func (c *adoptCollector) Name() string { return c.name }

func (c *adoptCollector) Identity() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.id
}

func (c *adoptCollector) setIdentity(id string) {
	c.mu.Lock()
	c.id = id
	c.mu.Unlock()
}

func (c *adoptCollector) setSuccess(success bool) {
	c.mu.Lock()
	c.success = success
	c.mu.Unlock()
}

func (c *adoptCollector) Collect(ctx context.Context) (Result, error) {
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	c.mu.Lock()
	started, release := c.started, c.release
	success, problem := c.success, c.problem
	samples := append([]model.Sample(nil), c.samples...)
	c.mu.Unlock()
	if started != nil {
		select {
		case <-started:
		default:
			close(started)
		}
	}
	if release != nil {
		select {
		case <-release:
		case <-ctx.Done():
			return Result{}, ctx.Err()
		}
	}
	return Result{Success: success, Problem: problem, Samples: samples}, nil
}

func latestNamed(alerts []model.Alert, target, name string) model.Alert {
	var latest model.Alert
	for _, al := range alerts {
		if al.Target == target && al.Name == name {
			latest = al
		}
	}
	return latest
}

func firingCount(alerts []model.Alert) int {
	latest := map[string]model.Alert{}
	for _, al := range alerts {
		latest[al.Target+"\x00"+al.Name] = al
	}
	n := 0
	for _, al := range latest {
		if al.State == model.StateWarn || al.State == model.StateCritical {
			n++
		}
	}
	return n
}

func TestIssue305AdoptionResolvesOldAlert(t *testing.T) {
	sources := []struct {
		name    string
		problem error
	}{
		{name: "ping-down", problem: errors.New("ping: unreachable")},
		{name: "ssh-banner-down", problem: errors.New("ssh banner timeout")},
	}
	for _, src := range sources {
		t.Run(src.name+": down then adopted then up recovers the old alert", func(t *testing.T) {
			ctx := context.Background()
			store := openMem(t)
			when := time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)
			clk := clock.NewFake(when)
			note := &recording.Recording{}
			col := &adoptCollector{name: "gateway", problem: src.problem}
			sched := newSched(t, store, note, clk, []Collector{col}, map[string]Policy{
				"gateway": {DownAfter: 1, UpAfter: 1},
			}, nil)
			if err := sched.Poll(ctx); err != nil {
				t.Fatal(err)
			}
			alerts, err := store.QueryAlerts(ctx, time.Time{}, time.Time{})
			if err != nil {
				t.Fatal(err)
			}
			if latestNamed(alerts, "gateway", updown.AlertName).State != model.StateCritical {
				t.Fatalf("pre-adopt alerts = %+v", alerts)
			}

			col.setIdentity("192.0.2.10")
			col.setSuccess(true)
			clk.Advance(time.Second)
			if err := sched.Poll(ctx); err != nil {
				t.Fatal(err)
			}
			named, err := store.ListOutages(ctx, "gateway")
			if err != nil {
				t.Fatal(err)
			}
			if len(named) != 1 || named[0].End.IsZero() {
				t.Fatalf("name outage stayed open: %+v", named)
			}
			alerts, err = store.QueryAlerts(ctx, time.Time{}, time.Time{})
			if err != nil {
				t.Fatal(err)
			}
			if latestNamed(alerts, "gateway", updown.AlertName).State != model.StateRecovered {
				t.Fatalf("old identity alert stayed firing: %+v", alerts)
			}
			if latestNamed(alerts, "192.0.2.10", updown.AlertName).State == model.StateCritical {
				t.Fatalf("new identity stayed critical after coming up: %+v", alerts)
			}
			if firingCount(alerts) != 0 {
				t.Fatalf("firing alerts remain: %+v", alerts)
			}
			var resolved bool
			for _, al := range note.Alerts() {
				if al.Target == "gateway" && al.Name == updown.AlertName && al.State == model.StateRecovered {
					resolved = true
				}
			}
			if !resolved {
				t.Fatalf("notifier never got a resolve: %+v", note.Alerts())
			}
		})

		t.Run(src.name+": down then adopted then still down keeps one firing alert", func(t *testing.T) {
			ctx := context.Background()
			store := openMem(t)
			when := time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)
			clk := clock.NewFake(when)
			note := &recording.Recording{}
			col := &adoptCollector{name: "gateway", problem: src.problem}
			sched := newSched(t, store, note, clk, []Collector{col}, map[string]Policy{
				"gateway": {DownAfter: 3, UpAfter: 1},
			}, nil)
			for i := 0; i < 3; i++ {
				if err := sched.Poll(ctx); err != nil {
					t.Fatal(err)
				}
				clk.Advance(time.Second)
			}
			col.setIdentity("192.0.2.10")
			if err := sched.Poll(ctx); err != nil {
				t.Fatal(err)
			}
			alerts, err := store.QueryAlerts(ctx, time.Time{}, time.Time{})
			if err != nil {
				t.Fatal(err)
			}
			if latestNamed(alerts, "gateway", updown.AlertName).State != model.StateRecovered {
				t.Fatalf("old identity alert stayed firing: %+v", alerts)
			}
			if latestNamed(alerts, "192.0.2.10", updown.AlertName).State != model.StateCritical {
				t.Fatalf("new identity lost down alert: %+v", alerts)
			}
			if firingCount(alerts) != 1 {
				t.Fatalf("want one firing alert, got %+v", alerts)
			}
			ipOut, err := store.ListOutages(ctx, "192.0.2.10")
			if err != nil {
				t.Fatal(err)
			}
			if len(ipOut) != 1 || !ipOut[0].End.IsZero() {
				t.Fatalf("new identity lost down outage: %+v", ipOut)
			}
			named, err := store.ListOutages(ctx, "gateway")
			if err != nil {
				t.Fatal(err)
			}
			if len(named) != 1 || named[0].End.IsZero() {
				t.Fatalf("old outage stayed open: %+v", named)
			}
		})
	}

	t.Run("not down then adopted leaves alerts unchanged", func(t *testing.T) {
		ctx := context.Background()
		store := openMem(t)
		when := time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)
		clk := clock.NewFake(when)
		note := &recording.Recording{}
		col := &adoptCollector{name: "gateway", success: true}
		sched := newSched(t, store, note, clk, []Collector{col}, map[string]Policy{
			"gateway": {DownAfter: 1, UpAfter: 1},
		}, nil)
		if err := sched.Poll(ctx); err != nil {
			t.Fatal(err)
		}
		col.setIdentity("192.0.2.10")
		clk.Advance(time.Second)
		if err := sched.Poll(ctx); err != nil {
			t.Fatal(err)
		}
		alerts, err := store.QueryAlerts(ctx, time.Time{}, time.Time{})
		if err != nil {
			t.Fatal(err)
		}
		if len(alerts) != 0 {
			t.Fatalf("alerts changed: %+v", alerts)
		}
		if len(note.Alerts()) != 0 {
			t.Fatalf("notifier got %+v", note.Alerts())
		}
	})

	t.Run("multiple firing alerts recover on the old identity", func(t *testing.T) {
		ctx := context.Background()
		store := openMem(t)
		when := time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)
		clk := clock.NewFake(when)
		series := model.Series{Name: "ping_rtt_avg_ms", Labels: []model.Label{{Name: "target", Value: "gateway"}}}
		col := &adoptCollector{
			name: "gateway",
			samples: []model.Sample{{
				Series: series, Time: when, Value: 150,
			}},
		}
		sched := newSched(t, store, &recording.Recording{}, clk, []Collector{col}, map[string]Policy{
			"gateway": {
				DownAfter: 1, UpAfter: 1,
				Metrics: []Metric{{
					Series:    series.Name,
					Name:      alert.NameLatency,
					Threshold: alert.Threshold{Warn: 50, Critical: 100},
				}},
			},
		}, nil)
		if err := sched.Poll(ctx); err != nil {
			t.Fatal(err)
		}
		alerts, err := store.QueryAlerts(ctx, time.Time{}, time.Time{})
		if err != nil {
			t.Fatal(err)
		}
		if latestNamed(alerts, "gateway", updown.AlertName).State != model.StateCritical {
			t.Fatalf("missing down alert: %+v", alerts)
		}
		if latestNamed(alerts, "gateway", alert.NameLatency).State != model.StateCritical {
			t.Fatalf("missing latency alert: %+v", alerts)
		}

		col.setIdentity("192.0.2.10")
		col.setSuccess(true)
		col.mu.Lock()
		col.samples = []model.Sample{{
			Series: model.Series{Name: "ping_rtt_avg_ms", Labels: []model.Label{{Name: "target", Value: "192.0.2.10"}}},
			Time:   when.Add(time.Second),
			Value:  10,
		}}
		col.mu.Unlock()
		clk.Advance(time.Second)
		if err := sched.Poll(ctx); err != nil {
			t.Fatal(err)
		}
		alerts, err = store.QueryAlerts(ctx, time.Time{}, time.Time{})
		if err != nil {
			t.Fatal(err)
		}
		if latestNamed(alerts, "gateway", updown.AlertName).State != model.StateRecovered {
			t.Fatalf("old updown stayed firing: %+v", alerts)
		}
		if latestNamed(alerts, "gateway", alert.NameLatency).State != model.StateRecovered {
			t.Fatalf("old latency stayed firing: %+v", alerts)
		}
		if firingCount(alerts) != 0 {
			t.Fatalf("firing alerts remain: %+v", alerts)
		}
	})

	t.Run("restart after adoption keeps persisted alert state", func(t *testing.T) {
		ctx := context.Background()
		store := openMem(t)
		when := time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)
		clk := clock.NewFake(when)
		col := &adoptCollector{name: "gateway"}
		sched := newSched(t, store, &recording.Recording{}, clk, []Collector{col}, map[string]Policy{
			"gateway": {DownAfter: 1, UpAfter: 1},
		}, nil)
		if err := sched.Poll(ctx); err != nil {
			t.Fatal(err)
		}
		col.setIdentity("192.0.2.10")
		clk.Advance(time.Second)
		if err := sched.Poll(ctx); err != nil {
			t.Fatal(err)
		}

		restarted := &adoptCollector{name: "gateway", id: "192.0.2.10"}
		note := &recording.Recording{}
		sched = newSched(t, store, note, clk, []Collector{restarted}, map[string]Policy{
			"gateway": {DownAfter: 1, UpAfter: 1},
		}, nil)
		clk.Advance(time.Second)
		if err := sched.Poll(ctx); err != nil {
			t.Fatal(err)
		}
		alerts, err := store.QueryAlerts(ctx, time.Time{}, time.Time{})
		if err != nil {
			t.Fatal(err)
		}
		if latestNamed(alerts, "gateway", updown.AlertName).State != model.StateRecovered {
			t.Fatalf("restart revived old alert: %+v", alerts)
		}
		if latestNamed(alerts, "192.0.2.10", updown.AlertName).State != model.StateCritical {
			t.Fatalf("restart lost new down alert: %+v", alerts)
		}
		if firingCount(alerts) != 1 {
			t.Fatalf("restart firing alerts = %+v", alerts)
		}
		for _, al := range note.Alerts() {
			if al.Name == updown.AlertName && al.State == model.StateCritical {
				t.Fatalf("restart fired a duplicate down alert: %+v", note.Alerts())
			}
		}

		restarted.setSuccess(true)
		clk.Advance(time.Second)
		if err := sched.Poll(ctx); err != nil {
			t.Fatal(err)
		}
		alerts, err = store.QueryAlerts(ctx, time.Time{}, time.Time{})
		if err != nil {
			t.Fatal(err)
		}
		if firingCount(alerts) != 0 {
			t.Fatalf("recovery after restart left firing alerts: %+v", alerts)
		}
	})

	t.Run("adoption during an in-flight collection resolves the old alert", func(t *testing.T) {
		ctx := context.Background()
		store := openMem(t)
		when := time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)
		clk := clock.NewFake(when)
		note := &recording.Recording{}
		col := &adoptCollector{name: "gateway"}
		sched := newSched(t, store, note, clk, []Collector{col}, map[string]Policy{
			"gateway": {DownAfter: 1, UpAfter: 1},
		}, nil)
		if err := sched.Poll(ctx); err != nil {
			t.Fatal(err)
		}

		col.mu.Lock()
		col.started = make(chan struct{})
		col.release = make(chan struct{})
		col.mu.Unlock()
		errCh := make(chan error, 1)
		go func() { errCh <- sched.Poll(ctx) }()
		select {
		case <-col.started:
		case <-time.After(2 * time.Second):
			t.Fatal("collection did not start")
		}
		col.setIdentity("192.0.2.10")
		close(col.release)
		select {
		case err := <-errCh:
			if err != nil {
				t.Fatal(err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("poll stalled")
		}
		alerts, err := store.QueryAlerts(ctx, time.Time{}, time.Time{})
		if err != nil {
			t.Fatal(err)
		}
		if latestNamed(alerts, "gateway", updown.AlertName).State != model.StateRecovered {
			t.Fatalf("in-flight adoption left old alert firing: %+v", alerts)
		}
		if latestNamed(alerts, "192.0.2.10", updown.AlertName).State != model.StateCritical {
			t.Fatalf("in-flight adoption lost down state: %+v", alerts)
		}
		if firingCount(alerts) != 1 {
			t.Fatalf("in-flight firing alerts = %+v", alerts)
		}
	})

	t.Run("address replace recovers the previous identity", func(t *testing.T) {
		ctx := context.Background()
		store := openMem(t)
		when := time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)
		clk := clock.NewFake(when)
		note := &recording.Recording{}
		first := &adoptCollector{name: "gateway", id: "192.0.2.1"}
		sched := newSched(t, store, note, clk, []Collector{first}, map[string]Policy{
			"gateway": {DownAfter: 1, UpAfter: 1},
		}, nil)
		if err := sched.Poll(ctx); err != nil {
			t.Fatal(err)
		}
		next := &adoptCollector{name: "gateway", id: "192.0.2.2"}
		if err := sched.Replace([]Collector{next}, map[string]Policy{
			"gateway": {DownAfter: 1, UpAfter: 1},
		}, time.Minute, note); err != nil {
			t.Fatal(err)
		}
		clk.Advance(time.Second)
		if err := sched.Poll(ctx); err != nil {
			t.Fatal(err)
		}
		oldOut, err := store.ListOutages(ctx, "192.0.2.1")
		if err != nil {
			t.Fatal(err)
		}
		if len(oldOut) != 1 || oldOut[0].End.IsZero() {
			t.Fatalf("old address outage stayed open: %+v", oldOut)
		}
		alerts, err := store.QueryAlerts(ctx, time.Time{}, time.Time{})
		if err != nil {
			t.Fatal(err)
		}
		if latestNamed(alerts, "192.0.2.1", updown.AlertName).State != model.StateRecovered {
			t.Fatalf("old address alert stayed firing: %+v", alerts)
		}
		if latestNamed(alerts, "192.0.2.2", updown.AlertName).State != model.StateCritical {
			t.Fatalf("new address lost down alert: %+v", alerts)
		}
	})

	t.Run("rename recovers the previous name key", func(t *testing.T) {
		ctx := context.Background()
		store := openMem(t)
		when := time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)
		clk := clock.NewFake(when)
		note := &recording.Recording{}
		first := &adoptCollector{name: "gw"}
		sched := newSched(t, store, note, clk, []Collector{first}, map[string]Policy{
			"gw": {DownAfter: 1, UpAfter: 1},
		}, nil)
		if err := sched.Poll(ctx); err != nil {
			t.Fatal(err)
		}
		next := &adoptCollector{name: "gateway", success: true}
		if err := sched.Replace([]Collector{next}, map[string]Policy{
			"gateway": {DownAfter: 1, UpAfter: 1},
		}, time.Minute, note); err != nil {
			t.Fatal(err)
		}
		clk.Advance(time.Second)
		if err := sched.Poll(ctx); err != nil {
			t.Fatal(err)
		}
		oldOut, err := store.ListOutages(ctx, "gw")
		if err != nil {
			t.Fatal(err)
		}
		if len(oldOut) != 1 || oldOut[0].End.IsZero() {
			t.Fatalf("old name outage stayed open: %+v", oldOut)
		}
		alerts, err := store.QueryAlerts(ctx, time.Time{}, time.Time{})
		if err != nil {
			t.Fatal(err)
		}
		if latestNamed(alerts, "gw", updown.AlertName).State != model.StateRecovered {
			t.Fatalf("old name alert stayed firing: %+v", alerts)
		}
		if firingCount(alerts) != 0 {
			t.Fatalf("rename left firing alerts: %+v", alerts)
		}
	})

	t.Run("rename with the same IP keeps the live alert", func(t *testing.T) {
		ctx := context.Background()
		store := openMem(t)
		when := time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)
		clk := clock.NewFake(when)
		first := &adoptCollector{name: "gw", id: "192.0.2.10"}
		sched := newSched(t, store, &recording.Recording{}, clk, []Collector{first}, map[string]Policy{
			"gw": {DownAfter: 1, UpAfter: 1},
		}, nil)
		if err := sched.Poll(ctx); err != nil {
			t.Fatal(err)
		}
		next := &adoptCollector{name: "gateway", id: "192.0.2.10"}
		if err := sched.Replace([]Collector{next}, map[string]Policy{
			"gateway": {DownAfter: 1, UpAfter: 1},
		}, time.Minute, nil); err != nil {
			t.Fatal(err)
		}
		clk.Advance(time.Second)
		if err := sched.Poll(ctx); err != nil {
			t.Fatal(err)
		}
		outages, err := store.ListOutages(ctx, "192.0.2.10")
		if err != nil {
			t.Fatal(err)
		}
		if len(outages) != 1 || !outages[0].End.IsZero() {
			t.Fatalf("rename closed the live outage: %+v", outages)
		}
		alerts, err := store.QueryAlerts(ctx, time.Time{}, time.Time{})
		if err != nil {
			t.Fatal(err)
		}
		if latestNamed(alerts, "192.0.2.10", updown.AlertName).State != model.StateCritical {
			t.Fatalf("rename recovered the live alert: %+v", alerts)
		}
	})

	t.Run("warn alert on the old identity recovers", func(t *testing.T) {
		ctx := context.Background()
		store := openMem(t)
		when := time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)
		if err := store.AppendAlerts(ctx, []model.Alert{{
			Time: when, Target: "gateway", Name: "latency", State: model.StateWarn, Message: "latency",
		}}); err != nil {
			t.Fatal(err)
		}
		col := &adoptCollector{name: "gateway", success: true}
		sched := newSched(t, store, &recording.Recording{}, clock.NewFake(when), []Collector{col}, map[string]Policy{
			"gateway": {DownAfter: 1, UpAfter: 1},
		}, nil)
		if err := sched.Poll(ctx); err != nil {
			t.Fatal(err)
		}
		col.setIdentity("192.0.2.10")
		if err := sched.Poll(ctx); err != nil {
			t.Fatal(err)
		}
		alerts, err := store.QueryAlerts(ctx, time.Time{}, time.Time{})
		if err != nil {
			t.Fatal(err)
		}
		if latestNamed(alerts, "gateway", "latency").State != model.StateRecovered {
			t.Fatalf("warn alert stayed firing: %+v", alerts)
		}
	})

	t.Run("new identity already down does not open a second outage", func(t *testing.T) {
		ctx := context.Background()
		store := openMem(t)
		when := time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)
		if err := store.PutOutage(ctx, model.Outage{Target: "192.0.2.10", Start: when.Add(-time.Minute)}); err != nil {
			t.Fatal(err)
		}
		if err := store.AppendAlerts(ctx, []model.Alert{{
			Time: when.Add(-time.Minute), Target: "192.0.2.10", Name: updown.AlertName,
			State: model.StateCritical, Message: "down",
		}}); err != nil {
			t.Fatal(err)
		}
		col := &adoptCollector{name: "gateway"}
		sched := newSched(t, store, &recording.Recording{}, clock.NewFake(when), []Collector{col}, map[string]Policy{
			"gateway": {DownAfter: 1, UpAfter: 1},
		}, nil)
		if err := sched.Poll(ctx); err != nil {
			t.Fatal(err)
		}
		col.setIdentity("192.0.2.10")
		if err := sched.Poll(ctx); err != nil {
			t.Fatal(err)
		}
		outages, err := store.ListOutages(ctx, "192.0.2.10")
		if err != nil {
			t.Fatal(err)
		}
		open := 0
		for _, outage := range outages {
			if outage.End.IsZero() {
				open++
			}
		}
		if open != 1 {
			t.Fatalf("open outages = %+v", outages)
		}
		alerts, err := store.QueryAlerts(ctx, time.Time{}, time.Time{})
		if err != nil {
			t.Fatal(err)
		}
		if firingCount(alerts) != 1 {
			t.Fatalf("duplicate firing alerts: %+v", alerts)
		}
	})
}

func TestCarryDownStartFallbacks(t *testing.T) {
	ctx := context.Background()
	store := openMem(t)
	when := time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)
	sched := newSched(t, store, &recording.Recording{}, clock.NewFake(when), nil, nil, nil)
	sched.mu.Lock()
	defer sched.mu.Unlock()
	if _, err := sched.carryDown(ctx, "192.0.2.10", updown.State{Status: updown.StatusDown, Since: when.Add(-time.Minute)}, when); err != nil {
		t.Fatal(err)
	}
	if _, err := sched.carryDown(ctx, "192.0.2.11", updown.State{Status: updown.StatusDown}, when); err != nil {
		t.Fatal(err)
	}
	outages, err := store.ListOutages(ctx, "192.0.2.10")
	if err != nil {
		t.Fatal(err)
	}
	if len(outages) != 1 || !outages[0].Start.Equal(when.Add(-time.Minute)) {
		t.Fatalf("since fallback = %+v", outages)
	}
	outages, err = store.ListOutages(ctx, "192.0.2.11")
	if err != nil {
		t.Fatal(err)
	}
	if len(outages) != 1 || !outages[0].Start.Equal(when) {
		t.Fatalf("now fallback = %+v", outages)
	}
	if _, err := sched.carryDown(ctx, "192.0.2.10", updown.State{Status: updown.StatusDown, OutageStart: when}, when); err != nil {
		t.Fatal(err)
	}
}

func TestIssue305AdoptCover(t *testing.T) {
	ctx := context.Background()
	when := time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)

	t.Run("retired skips empty and live keys", func(t *testing.T) {
		store := openMem(t)
		col := &adoptCollector{name: "gateway", id: "192.0.2.10", success: true}
		sched := newSched(t, store, &recording.Recording{}, clock.NewFake(when), []Collector{col}, nil, nil)
		sched.mu.Lock()
		sched.retiredKeys = []string{"", "192.0.2.10"}
		alerts, err := sched.closeRetired(ctx, when)
		sched.mu.Unlock()
		if err != nil {
			t.Fatal(err)
		}
		if len(alerts) != 0 {
			t.Fatalf("alerts %+v", alerts)
		}
	})

	t.Run("retire load error", func(t *testing.T) {
		store := &failStore{Store: openMem(t), queryAlerts: errStoreDown}
		sched := newSched(t, store, &recording.Recording{}, clock.NewFake(when), nil, nil, nil)
		sched.mu.Lock()
		_, err := sched.retireIdentity(ctx, "gateway", "192.0.2.10", when)
		sched.mu.Unlock()
		if !errors.Is(err, errStoreDown) {
			t.Fatalf("err %v", err)
		}
	})

	t.Run("recover skips a recovered alert", func(t *testing.T) {
		store := openMem(t)
		if err := store.AppendAlerts(ctx, []model.Alert{{
			Time: when, Target: "gateway", Name: "latency", State: model.StateRecovered, Message: "ok",
		}}); err != nil {
			t.Fatal(err)
		}
		sched := newSched(t, store, &recording.Recording{}, clock.NewFake(when), nil, nil, nil)
		sched.mu.Lock()
		alerts, err := sched.recoverIdentityAlerts(ctx, "gateway", when)
		sched.mu.Unlock()
		if err != nil {
			t.Fatal(err)
		}
		if len(alerts) != 0 {
			t.Fatalf("alerts %+v", alerts)
		}
	})

	t.Run("carry down skips a firing alert", func(t *testing.T) {
		store := openMem(t)
		if err := store.AppendAlerts(ctx, []model.Alert{{
			Time: when, Target: "192.0.2.10", Name: updown.AlertName, State: model.StateCritical, Message: "down",
		}}); err != nil {
			t.Fatal(err)
		}
		sched := newSched(t, store, &recording.Recording{}, clock.NewFake(when), nil, nil, nil)
		sched.mu.Lock()
		alerts, err := sched.carryDown(ctx, "192.0.2.10", updown.State{Status: updown.StatusDown, OutageStart: when}, when)
		sched.mu.Unlock()
		if err != nil {
			t.Fatal(err)
		}
		if len(alerts) != 0 {
			t.Fatalf("alerts %+v", alerts)
		}
	})

	t.Run("carry down emit error", func(t *testing.T) {
		store := &failStore{Store: openMem(t), appendAlerts: errStoreDown}
		sched := newSched(t, store, &recording.Recording{}, clock.NewFake(when), nil, nil, nil)
		sched.mu.Lock()
		_, err := sched.carryDown(ctx, "192.0.2.10", updown.State{Status: updown.StatusDown, OutageStart: when}, when)
		sched.mu.Unlock()
		if !errors.Is(err, errStoreDown) {
			t.Fatalf("err %v", err)
		}
	})

	t.Run("alert firing query error", func(t *testing.T) {
		store := &failStore{Store: openMem(t), queryAlerts: errStoreDown}
		sched := newSched(t, store, &recording.Recording{}, clock.NewFake(when), nil, nil, nil)
		sched.mu.Lock()
		_, err := sched.alertFiring(ctx, "gateway", updown.AlertName)
		sched.mu.Unlock()
		if !errors.Is(err, errStoreDown) {
			t.Fatalf("err %v", err)
		}
	})

	t.Run("close outages list error", func(t *testing.T) {
		store := &failStore{Store: openMem(t), listOutages: errStoreDown}
		sched := newSched(t, store, &recording.Recording{}, clock.NewFake(when), nil, nil, nil)
		sched.mu.Lock()
		err := sched.closeOpenOutages(ctx, "gateway", when)
		sched.mu.Unlock()
		if !errors.Is(err, errStoreDown) {
			t.Fatalf("err %v", err)
		}
	})
}
