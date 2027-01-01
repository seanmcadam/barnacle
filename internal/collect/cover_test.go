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
	"testing"
	"time"

	"github.com/seanmcadam/barnacle/internal/alert"
	"github.com/seanmcadam/barnacle/internal/clock"
	"github.com/seanmcadam/barnacle/internal/model"
	"github.com/seanmcadam/barnacle/internal/notify/null"
	"github.com/seanmcadam/barnacle/internal/storage"
)

var errStoreDown = errors.New("store down")

type failStore struct {
	storage.Store
	mu sync.Mutex

	queryAlerts   error
	listOutages   error
	appendSamples error
	putBlob       error
	putMeta       error
	putOutage     error
	appendAlerts  error

	listOutagesN       int
	failListOutagesOn  int
	queryAlertsN       int
	failQueryAlertsOn  int
	putOutageN         int
	failPutOutageOn    int
	appendAlertsN      int
	failAppendAlertsOn int
}

func (f *failStore) QueryAlerts(ctx context.Context, start, end time.Time) ([]model.Alert, error) {
	f.mu.Lock()
	f.queryAlertsN++
	n := f.queryAlertsN
	failOn := f.failQueryAlertsOn
	err := f.queryAlerts
	f.mu.Unlock()
	if err != nil && (failOn == 0 || n == failOn) {
		return nil, err
	}
	return f.Store.QueryAlerts(ctx, start, end)
}

func (f *failStore) ListOutages(ctx context.Context, target string) ([]model.Outage, error) {
	f.mu.Lock()
	f.listOutagesN++
	n := f.listOutagesN
	failOn := f.failListOutagesOn
	err := f.listOutages
	f.mu.Unlock()
	if err != nil && (failOn == 0 || n == failOn) {
		return nil, err
	}
	return f.Store.ListOutages(ctx, target)
}

func (f *failStore) AppendSamples(ctx context.Context, samples []model.Sample) error {
	if f.appendSamples != nil {
		return f.appendSamples
	}
	return f.Store.AppendSamples(ctx, samples)
}

func (f *failStore) PutBlob(ctx context.Context, blob model.Blob) error {
	if f.putBlob != nil {
		return f.putBlob
	}
	return f.Store.PutBlob(ctx, blob)
}

func (f *failStore) PutTargetMeta(ctx context.Context, meta model.TargetMeta) error {
	if f.putMeta != nil {
		return f.putMeta
	}
	return f.Store.PutTargetMeta(ctx, meta)
}

func (f *failStore) PutOutage(ctx context.Context, outage model.Outage) error {
	f.mu.Lock()
	f.putOutageN++
	n := f.putOutageN
	failOn := f.failPutOutageOn
	err := f.putOutage
	f.mu.Unlock()
	if err != nil && (failOn == 0 || n == failOn) {
		return err
	}
	return f.Store.PutOutage(ctx, outage)
}

func (f *failStore) AppendAlerts(ctx context.Context, alerts []model.Alert) error {
	f.mu.Lock()
	f.appendAlertsN++
	n := f.appendAlertsN
	failOn := f.failAppendAlertsOn
	err := f.appendAlerts
	f.mu.Unlock()
	if err != nil && (failOn == 0 || n == failOn) {
		return err
	}
	return f.Store.AppendAlerts(ctx, alerts)
}

type keyedCollector struct {
	fakeCollector
	key string
}

func (c *keyedCollector) StoreKey() string { return c.key }

type blobCollector struct {
	fakeCollector
	blob model.Blob
}

func (c *blobCollector) Collect(ctx context.Context) (Result, error) {
	res, err := c.fakeCollector.Collect(ctx)
	if err != nil {
		return res, err
	}
	res.Blobs = []model.Blob{c.blob}
	return res, nil
}

func TestNewRejectsDuplicateAndNilCollector(t *testing.T) {
	store := openMem(t)
	if _, err := New(Options{Store: store, Interval: time.Second, Collectors: []Collector{nil}}); err == nil {
		t.Fatal("nil collector accepted")
	}
	a := &fakeCollector{name: "pi", result: Result{Success: true}}
	b := &fakeCollector{name: "pi", result: Result{Success: true}}
	if _, err := New(Options{Store: store, Interval: time.Second, Collectors: []Collector{a, b}}); err == nil {
		t.Fatal("duplicate name accepted")
	}
}

func TestReplaceRejects(t *testing.T) {
	store := openMem(t)
	col := &fakeCollector{name: "pi", result: Result{Success: true}}
	sched := newSched(t, store, nil, clock.NewFake(time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)), []Collector{col}, nil, nil)
	if err := sched.Replace([]Collector{col}, nil, 0, nil); err == nil {
		t.Fatal("zero interval accepted")
	}
	if err := sched.Replace([]Collector{&fakeCollector{}}, nil, time.Second, nil); err == nil {
		t.Fatal("empty name accepted")
	}
}

func TestPollCancelledContext(t *testing.T) {
	store := openMem(t)
	col := &fakeCollector{name: "pi", result: Result{Success: true}}
	sched := newSched(t, store, nil, clock.NewFake(time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)), []Collector{col}, nil, nil)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := sched.Poll(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("poll error %v", err)
	}
	if col.calls != 0 {
		t.Fatalf("cancelled poll collected %d", col.calls)
	}
}

func TestPollLoadAndStateErrors(t *testing.T) {
	when := time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)
	col := &fakeCollector{name: "pi", result: Result{Success: true}}

	t.Run("query alerts", func(t *testing.T) {
		store := &failStore{Store: openMem(t), queryAlerts: errStoreDown}
		sched := newSched(t, store, nil, clock.NewFake(when), []Collector{col}, nil, nil)
		if err := sched.Poll(context.Background()); !errors.Is(err, errStoreDown) {
			t.Fatalf("poll error %v", err)
		}
	})
	t.Run("list outages", func(t *testing.T) {
		store := &failStore{Store: openMem(t), listOutages: errStoreDown}
		sched := newSched(t, store, nil, clock.NewFake(when), []Collector{col}, nil, nil)
		if err := sched.Poll(context.Background()); !errors.Is(err, errStoreDown) {
			t.Fatalf("poll error %v", err)
		}
	})
}

func TestPollStoreWriteErrors(t *testing.T) {
	when := time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)
	sample := model.Sample{
		Series: model.Series{Name: "ping_loss_percent", Labels: []model.Label{{Name: "target", Value: "192.0.2.10"}}},
		Time:   when,
		Value:  0,
	}

	t.Run("append samples", func(t *testing.T) {
		store := &failStore{Store: openMem(t), appendSamples: errStoreDown}
		col := &identifiedCollector{fakeCollector: fakeCollector{name: "pi", result: Result{Success: true, Samples: []model.Sample{sample}}}, id: "192.0.2.10"}
		sched := newSched(t, store, nil, clock.NewFake(when), []Collector{col}, nil, nil)
		if err := sched.Poll(context.Background()); !errors.Is(err, errStoreDown) {
			t.Fatalf("poll error %v", err)
		}
	})
	t.Run("put blob", func(t *testing.T) {
		store := &failStore{Store: openMem(t), putBlob: errStoreDown}
		col := &blobCollector{
			fakeCollector: fakeCollector{name: "pi", result: Result{Success: true}},
			blob:          model.Blob{Target: "pi", Kind: "info", Time: when, Data: []byte("{}")},
		}
		sched := newSched(t, store, nil, clock.NewFake(when), []Collector{col}, nil, nil)
		if err := sched.Poll(context.Background()); !errors.Is(err, errStoreDown) {
			t.Fatalf("poll error %v", err)
		}
	})
	t.Run("put target meta", func(t *testing.T) {
		store := &failStore{Store: openMem(t), putMeta: errStoreDown}
		col := &identifiedCollector{fakeCollector: fakeCollector{name: "pi", result: Result{Success: true}}, id: "192.0.2.10"}
		sched := newSched(t, store, nil, clock.NewFake(when), []Collector{col}, nil, nil)
		if err := sched.Poll(context.Background()); !errors.Is(err, errStoreDown) {
			t.Fatalf("poll error %v", err)
		}
	})
	t.Run("put outage", func(t *testing.T) {
		store := &failStore{Store: openMem(t), putOutage: errStoreDown}
		col := &fakeCollector{name: "pi", result: Result{Success: false}}
		sched := newSched(t, store, nil, clock.NewFake(when), []Collector{col}, map[string]Policy{
			"pi": {DownAfter: 1, UpAfter: 1},
		}, nil)
		if err := sched.Poll(context.Background()); !errors.Is(err, errStoreDown) {
			t.Fatalf("poll error %v", err)
		}
	})
	t.Run("collector alert", func(t *testing.T) {
		store := &failStore{Store: openMem(t), appendAlerts: errStoreDown}
		col := &fakeCollector{name: "pi", result: Result{
			Success: true,
			Alerts:  []model.Alert{{Time: when, Target: "pi", Name: "smart", State: model.StateCritical, Message: "disk"}},
		}}
		sched := newSched(t, store, nil, clock.NewFake(when), []Collector{col}, nil, nil)
		if err := sched.Poll(context.Background()); !errors.Is(err, errStoreDown) {
			t.Fatalf("poll error %v", err)
		}
	})
	t.Run("threshold alert", func(t *testing.T) {
		store := &failStore{Store: openMem(t), appendAlerts: errStoreDown}
		series := model.Series{Name: "ping_rtt_avg_ms", Labels: []model.Label{{Name: "target", Value: "pi"}}}
		col := &fakeCollector{name: "pi", result: Result{
			Success: true,
			Samples: []model.Sample{{Series: series, Time: when, Value: 150}},
		}}
		sched := newSched(t, store, nil, clock.NewFake(when), []Collector{col}, map[string]Policy{
			"pi": {Metrics: []Metric{{
				Series:    series.Name,
				Name:      alert.NameLatency,
				Threshold: alert.Threshold{Warn: 50, Critical: 100},
			}}},
		}, nil)
		if err := sched.Poll(context.Background()); !errors.Is(err, errStoreDown) {
			t.Fatalf("poll error %v", err)
		}
	})
	t.Run("updown alert", func(t *testing.T) {
		inner := openMem(t)
		store := &failStore{Store: inner}
		col := &fakeCollector{name: "pi", result: Result{Success: false}}
		sched := newSched(t, store, nil, clock.NewFake(when), []Collector{col}, map[string]Policy{
			"pi": {DownAfter: 1, UpAfter: 1},
		}, nil)
		store.appendAlerts = errStoreDown
		if err := sched.Poll(context.Background()); !errors.Is(err, errStoreDown) {
			t.Fatalf("poll error %v", err)
		}
	})
}

func TestRecordReloadsAfterReplace(t *testing.T) {
	when := time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)
	inner := openMem(t)
	store := &failStore{Store: inner}
	var sched *Scheduler
	col := &hierarchyCollector{name: "pi", success: true, before: func() {
		store.queryAlerts = errStoreDown
		if err := sched.Replace([]Collector{sched.collectors[0]}, nil, time.Minute, nil); err != nil {
			t.Errorf("replace: %v", err)
		}
	}}
	sched = newSched(t, store, nil, clock.NewFake(when), []Collector{col}, nil, nil)
	if err := sched.Poll(context.Background()); !errors.Is(err, errStoreDown) {
		t.Fatalf("poll error %v", err)
	}

	store.queryAlerts = nil
	store.listOutages = errStoreDown
	store.failListOutagesOn = 0
	col.before = func() {
		if err := sched.Replace([]Collector{col}, nil, time.Minute, nil); err != nil {
			t.Errorf("replace: %v", err)
		}
	}
	if err := sched.Poll(context.Background()); !errors.Is(err, errStoreDown) {
		t.Fatalf("state reload error %v", err)
	}
}

func TestAdoptIdentityErrors(t *testing.T) {
	when := time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)
	ctx := context.Background()

	t.Run("close previous outage", func(t *testing.T) {
		inner := openMem(t)
		store := &failStore{Store: inner}
		col := &shiftingCollector{name: "gateway", success: false}
		sched := newSched(t, store, null.Notifier{}, clock.NewFake(when), []Collector{col}, map[string]Policy{
			"gateway": {DownAfter: 1, UpAfter: 1},
		}, nil)
		if err := sched.Poll(ctx); err != nil {
			t.Fatal(err)
		}
		col.id = "192.0.2.10"
		store.listOutages = errStoreDown
		if err := sched.Poll(ctx); !errors.Is(err, errStoreDown) {
			t.Fatalf("poll error %v", err)
		}
	})
	t.Run("close put outage", func(t *testing.T) {
		inner := openMem(t)
		store := &failStore{Store: inner}
		col := &shiftingCollector{name: "gateway", success: false}
		sched := newSched(t, store, null.Notifier{}, clock.NewFake(when), []Collector{col}, map[string]Policy{
			"gateway": {DownAfter: 1, UpAfter: 1},
		}, nil)
		if err := sched.Poll(ctx); err != nil {
			t.Fatal(err)
		}
		col.id = "192.0.2.10"
		store.putOutage = errStoreDown
		if err := sched.Poll(ctx); !errors.Is(err, errStoreDown) {
			t.Fatalf("poll error %v", err)
		}
	})
	t.Run("read new identity", func(t *testing.T) {
		inner := openMem(t)
		store := &failStore{Store: inner}
		col := &shiftingCollector{name: "gateway", success: true}
		sched := newSched(t, store, null.Notifier{}, clock.NewFake(when), []Collector{col}, nil, nil)
		if err := sched.Poll(ctx); err != nil {
			t.Fatal(err)
		}
		col.id = "192.0.2.10"
		store.mu.Lock()
		store.listOutagesN = 0
		store.failListOutagesOn = 3
		store.listOutages = errStoreDown
		store.mu.Unlock()
		if err := sched.Poll(ctx); !errors.Is(err, errStoreDown) {
			t.Fatalf("poll error %v", err)
		}
	})
	t.Run("recover query alerts", func(t *testing.T) {
		inner := openMem(t)
		store := &failStore{Store: inner}
		col := &shiftingCollector{name: "gateway", success: false}
		sched := newSched(t, store, null.Notifier{}, clock.NewFake(when), []Collector{col}, map[string]Policy{
			"gateway": {DownAfter: 1, UpAfter: 1},
		}, nil)
		if err := sched.Poll(ctx); err != nil {
			t.Fatal(err)
		}
		col.id = "192.0.2.10"
		store.mu.Lock()
		store.queryAlertsN = 0
		store.failQueryAlertsOn = 1
		store.queryAlerts = errStoreDown
		store.mu.Unlock()
		if err := sched.Poll(ctx); !errors.Is(err, errStoreDown) {
			t.Fatalf("poll error %v", err)
		}
	})
	t.Run("recover append alerts", func(t *testing.T) {
		inner := openMem(t)
		store := &failStore{Store: inner}
		col := &shiftingCollector{name: "gateway", success: true}
		sched := newSched(t, store, null.Notifier{}, clock.NewFake(when), []Collector{col}, map[string]Policy{
			"gateway": {DownAfter: 1, UpAfter: 1},
		}, nil)
		if err := store.AppendAlerts(ctx, []model.Alert{{
			Time: when, Target: "gateway", Name: "latency", State: model.StateWarn, Message: "latency",
		}}); err != nil {
			t.Fatal(err)
		}
		if err := sched.Poll(ctx); err != nil {
			t.Fatal(err)
		}
		col.id = "192.0.2.10"
		store.mu.Lock()
		store.appendAlertsN = 0
		store.failAppendAlertsOn = 1
		store.appendAlerts = errStoreDown
		store.mu.Unlock()
		if err := sched.Poll(ctx); !errors.Is(err, errStoreDown) {
			t.Fatalf("poll error %v", err)
		}
	})
	t.Run("carry down put outage", func(t *testing.T) {
		inner := openMem(t)
		store := &failStore{Store: inner}
		col := &shiftingCollector{name: "gateway", success: false}
		sched := newSched(t, store, null.Notifier{}, clock.NewFake(when), []Collector{col}, map[string]Policy{
			"gateway": {DownAfter: 1, UpAfter: 1},
		}, nil)
		if err := sched.Poll(ctx); err != nil {
			t.Fatal(err)
		}
		col.id = "192.0.2.10"
		store.mu.Lock()
		store.putOutageN = 0
		store.failPutOutageOn = 2
		store.putOutage = errStoreDown
		store.mu.Unlock()
		if err := sched.Poll(ctx); !errors.Is(err, errStoreDown) {
			t.Fatalf("poll error %v", err)
		}
	})
	t.Run("carry down list next", func(t *testing.T) {
		inner := openMem(t)
		store := &failStore{Store: inner}
		col := &shiftingCollector{name: "gateway", success: false}
		sched := newSched(t, store, null.Notifier{}, clock.NewFake(when), []Collector{col}, map[string]Policy{
			"gateway": {DownAfter: 1, UpAfter: 1},
		}, nil)
		if err := sched.Poll(ctx); err != nil {
			t.Fatal(err)
		}
		col.id = "192.0.2.10"
		store.mu.Lock()
		store.listOutagesN = 0
		store.failListOutagesOn = 3
		store.listOutages = errStoreDown
		store.mu.Unlock()
		if err := sched.Poll(ctx); !errors.Is(err, errStoreDown) {
			t.Fatalf("poll error %v", err)
		}
	})
	t.Run("alert firing query", func(t *testing.T) {
		inner := openMem(t)
		store := &failStore{Store: inner}
		col := &shiftingCollector{name: "gateway", success: false}
		sched := newSched(t, store, null.Notifier{}, clock.NewFake(when), []Collector{col}, map[string]Policy{
			"gateway": {DownAfter: 1, UpAfter: 1},
		}, nil)
		if err := sched.Poll(ctx); err != nil {
			t.Fatal(err)
		}
		col.id = "192.0.2.10"
		store.mu.Lock()
		store.queryAlertsN = 0
		store.failQueryAlertsOn = 2
		store.queryAlerts = errStoreDown
		store.mu.Unlock()
		if err := sched.Poll(ctx); !errors.Is(err, errStoreDown) {
			t.Fatalf("poll error %v", err)
		}
	})
	t.Run("retired close error", func(t *testing.T) {
		inner := openMem(t)
		store := &failStore{Store: inner}
		col := &shiftingCollector{name: "gw", success: false}
		sched := newSched(t, store, null.Notifier{}, clock.NewFake(when), []Collector{col}, map[string]Policy{
			"gw": {DownAfter: 1, UpAfter: 1},
		}, nil)
		if err := sched.Poll(ctx); err != nil {
			t.Fatal(err)
		}
		next := &shiftingCollector{name: "gateway", success: true}
		if err := sched.Replace([]Collector{next}, map[string]Policy{
			"gateway": {DownAfter: 1, UpAfter: 1},
		}, time.Minute, nil); err != nil {
			t.Fatal(err)
		}
		store.listOutages = errStoreDown
		if err := sched.Poll(ctx); !errors.Is(err, errStoreDown) {
			t.Fatalf("poll error %v", err)
		}
	})
	t.Run("adopt put target meta", func(t *testing.T) {
		inner := openMem(t)
		store := &failStore{Store: inner}
		col := &shiftingCollector{name: "gateway", success: true}
		sched := newSched(t, store, null.Notifier{}, clock.NewFake(when), []Collector{col}, nil, nil)
		if err := sched.Poll(ctx); err != nil {
			t.Fatal(err)
		}
		col.id = "192.0.2.10"
		store.putMeta = errStoreDown
		if err := sched.Poll(ctx); !errors.Is(err, errStoreDown) {
			t.Fatalf("poll error %v", err)
		}
	})
}

func TestAlertAndApplyLinkErrors(t *testing.T) {
	when := time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)
	ctx := context.Background()
	al := model.Alert{Time: when, Target: "pi", Name: "disk", State: model.StateCritical, Message: "disk"}

	t.Run("alert store", func(t *testing.T) {
		store := &failStore{Store: openMem(t), appendAlerts: errStoreDown}
		sched := newSched(t, store, nil, clock.NewFake(when), nil, nil, nil)
		if err := sched.Alert(ctx, al); !errors.Is(err, errStoreDown) {
			t.Fatalf("alert error %v", err)
		}
	})
	t.Run("empty link target", func(t *testing.T) {
		sched := newSched(t, openMem(t), nil, clock.NewFake(when), nil, nil, nil)
		if err := sched.ApplyLink(ctx, "", false, when); err == nil {
			t.Fatal("empty target accepted")
		}
	})
	t.Run("link load", func(t *testing.T) {
		store := &failStore{Store: openMem(t), queryAlerts: errStoreDown}
		sched := newSched(t, store, nil, clock.NewFake(when), nil, nil, nil)
		if err := sched.ApplyLink(ctx, "192.0.2.1/eth0", false, when); !errors.Is(err, errStoreDown) {
			t.Fatalf("link error %v", err)
		}
	})
	t.Run("link state", func(t *testing.T) {
		store := &failStore{Store: openMem(t), listOutages: errStoreDown}
		sched := newSched(t, store, nil, clock.NewFake(when), nil, nil, nil)
		if err := sched.ApplyLink(ctx, "192.0.2.1/eth0", false, when); !errors.Is(err, errStoreDown) {
			t.Fatalf("link error %v", err)
		}
	})
	t.Run("link outage", func(t *testing.T) {
		store := &failStore{Store: openMem(t), putOutage: errStoreDown}
		sched := newSched(t, store, nil, clock.NewFake(when), nil, nil, nil)
		if err := sched.ApplyLink(ctx, "192.0.2.1/eth0", false, when); !errors.Is(err, errStoreDown) {
			t.Fatalf("link error %v", err)
		}
	})
	t.Run("link alert", func(t *testing.T) {
		store := &failStore{Store: openMem(t), appendAlerts: errStoreDown}
		sched := newSched(t, store, nil, clock.NewFake(when), nil, nil, nil)
		if err := sched.ApplyLink(ctx, "192.0.2.1/eth0", false, when); !errors.Is(err, errStoreDown) {
			t.Fatalf("link error %v", err)
		}
	})
	t.Run("link close", func(t *testing.T) {
		store := openMem(t)
		var logBuf bytes.Buffer
		sched := newSched(t, store, null.Notifier{}, clock.NewFake(when), nil, nil, log.New(&logBuf, "", 0))
		if err := sched.ApplyLink(ctx, "192.0.2.1/eth0", false, when); err != nil {
			t.Fatal(err)
		}
		if err := sched.ApplyLink(ctx, "192.0.2.1/eth0", true, when.Add(time.Second)); err != nil {
			t.Fatal(err)
		}
		outages, err := store.ListOutages(ctx, "192.0.2.1/eth0")
		if err != nil {
			t.Fatal(err)
		}
		if len(outages) != 1 || outages[0].End.IsZero() {
			t.Fatalf("outages %+v", outages)
		}
		if !strings.Contains(logBuf.String(), "outage close") {
			t.Fatalf("log %q", logBuf.String())
		}
		alerts, err := store.QueryAlerts(ctx, time.Time{}, time.Time{})
		if err != nil {
			t.Fatal(err)
		}
		if len(alerts) != 2 || alerts[0].Message != "link down" || alerts[1].Message != "link up" {
			t.Fatalf("alerts %+v", alerts)
		}
	})
}

func TestLoadRestoresAlertLevels(t *testing.T) {
	when := time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)
	ctx := context.Background()
	store := openMem(t)
	if err := store.AppendAlerts(ctx, []model.Alert{
		{Time: when, Target: "pi", Name: "latency", State: model.StateWarn, Message: "warn"},
		{Time: when.Add(time.Second), Target: "gw", Name: "latency", State: model.StateCritical, Message: "crit"},
		{Time: when.Add(2 * time.Second), Target: "cam", Name: "latency", State: model.StateRecovered, Message: "ok"},
	}); err != nil {
		t.Fatal(err)
	}
	series := model.Series{Name: "ping_rtt_avg_ms", Labels: []model.Label{{Name: "target", Value: "pi"}}}
	col := &fakeCollector{name: "pi", result: Result{
		Success: true,
		Samples: []model.Sample{{Series: series, Time: when, Value: 10}},
	}}
	sched := newSched(t, store, null.Notifier{}, clock.NewFake(when), []Collector{col}, map[string]Policy{
		"pi": {Metrics: []Metric{{
			Series:    series.Name,
			Name:      "latency",
			Threshold: alert.Threshold{Warn: 50, Critical: 100},
		}}},
	}, nil)
	if err := sched.Poll(ctx); err != nil {
		t.Fatal(err)
	}
	alerts, err := store.QueryAlerts(ctx, time.Time{}, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	var recovered bool
	for _, al := range alerts {
		if al.Target == "pi" && al.Name == "latency" && al.State == model.StateRecovered {
			recovered = true
		}
	}
	if !recovered {
		t.Fatalf("warn level was not restored: %+v", alerts)
	}
}

func TestReadStateKeepsLatestOpenOutage(t *testing.T) {
	when := time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)
	ctx := context.Background()
	store := openMem(t)
	if err := store.PutOutage(ctx, model.Outage{Target: "pi", Start: when.Add(-2 * time.Minute), End: when.Add(-time.Minute)}); err != nil {
		t.Fatal(err)
	}
	if err := store.PutOutage(ctx, model.Outage{Target: "pi", Start: when.Add(-time.Minute)}); err != nil {
		t.Fatal(err)
	}
	if err := store.PutOutage(ctx, model.Outage{Target: "pi", Start: when.Add(-30 * time.Second)}); err != nil {
		t.Fatal(err)
	}
	col := &fakeCollector{name: "pi", result: Result{Success: true}}
	sched := newSched(t, store, null.Notifier{}, clock.NewFake(when), []Collector{col}, map[string]Policy{
		"pi": {DownAfter: 1, UpAfter: 1},
	}, nil)
	if err := sched.Poll(ctx); err != nil {
		t.Fatal(err)
	}
	outages, err := store.ListOutages(ctx, "pi")
	if err != nil {
		t.Fatal(err)
	}
	var open int
	for _, outage := range outages {
		if outage.End.IsZero() {
			open++
		}
	}
	if open != 1 {
		t.Fatalf("open outages %d in %+v", open, outages)
	}
}

func TestHierarchyMissingParentAndCycle(t *testing.T) {
	when := time.Date(2026, 12, 21, 2, 0, 0, 0, time.UTC)
	ctx := context.Background()

	t.Run("missing parent", func(t *testing.T) {
		store := openMem(t)
		cam := &hierarchyCollector{name: "camera", success: true}
		var logBuf bytes.Buffer
		sched := newSched(t, store, null.Notifier{}, clock.NewFake(when), []Collector{cam}, map[string]Policy{
			"camera": {DownAfter: 1, UpAfter: 1, Parent: "gone"},
		}, log.New(&logBuf, "", 0))
		if err := sched.Poll(ctx); err != nil {
			t.Fatal(err)
		}
		if cam.calls != 0 {
			t.Fatalf("calls %d", cam.calls)
		}
		if !strings.Contains(logBuf.String(), "skipped, upstream down") {
			t.Fatalf("log %q", logBuf.String())
		}
	})
	t.Run("cycle", func(t *testing.T) {
		store := openMem(t)
		a := &hierarchyCollector{name: "a", success: true}
		b := &hierarchyCollector{name: "b", success: true}
		sched := newSched(t, store, null.Notifier{}, clock.NewFake(when), []Collector{a, b}, map[string]Policy{
			"a": {Parent: "b"},
			"b": {Parent: "a"},
		}, nil)
		if err := sched.Poll(ctx); err != nil {
			t.Fatal(err)
		}
		if a.calls != 0 || b.calls != 0 {
			t.Fatalf("cycle ran a=%d b=%d", a.calls, b.calls)
		}
	})
}

func TestCancelledWaveStopsRelease(t *testing.T) {
	when := time.Date(2026, 12, 21, 2, 0, 0, 0, time.UTC)
	store := openMem(t)
	if err := store.PutOutage(context.Background(), model.Outage{Target: "gateway", Start: when.Add(-time.Minute)}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	gw := &hierarchyCollector{name: "gateway", success: true, before: cancel}
	cam := &hierarchyCollector{name: "camera", success: true}
	sched := newSched(t, store, null.Notifier{}, clock.NewFake(when), []Collector{gw, cam}, map[string]Policy{
		"gateway": {DownAfter: 1, UpAfter: 1},
		"camera":  {DownAfter: 1, UpAfter: 1, Parent: "gateway"},
	}, nil)
	err := sched.Poll(ctx)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("poll error %v", err)
	}
	if cam.calls != 0 {
		t.Fatalf("released collector ran after cancel, calls %d", cam.calls)
	}
}

func TestRunWaveCancelledContext(t *testing.T) {
	store := openMem(t)
	col := &fakeCollector{name: "pi", result: Result{Success: true}}
	sched := newSched(t, store, nil, clock.NewFake(time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)), []Collector{col}, nil, nil)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	errs := sched.runWave(ctx, []Collector{col}, time.Minute)
	if len(errs) != 1 || !errors.Is(errs[0], context.Canceled) {
		t.Fatalf("wave errors %v", errs)
	}
	if col.calls != 0 {
		t.Fatalf("cancelled wave collected %d", col.calls)
	}
}

func TestRunCollectorCancelAndTimeoutRace(t *testing.T) {
	store := openMem(t)
	when := time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)

	t.Run("cancel after collect returns", func(t *testing.T) {
		started := make(chan struct{})
		release := make(chan struct{})
		col := &stallCollector{name: "pi", release: release, sample: true, when: when}
		sched := newSchedInterval(t, store, clock.NewFake(when), []Collector{col}, time.Minute, nil)
		ctx, cancel := context.WithCancel(context.Background())
		errCh := make(chan error, 1)
		go func() {
			close(started)
			errCh <- sched.runCollector(ctx, col, time.Minute)
		}()
		<-started
		waitCalls(t, &col.calls, 1)
		close(release)
		cancel()
		select {
		case err := <-errCh:
			if err != nil && !errors.Is(err, context.Canceled) {
				t.Fatalf("run error %v", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("runCollector did not return")
		}
	})
}

func TestStopTimerDrainsFiredTick(t *testing.T) {
	timer := time.NewTimer(time.Hour)
	if !timer.Stop() {
		t.Fatal("fresh timer already fired")
	}
	fired := time.NewTimer(time.Nanosecond)
	<-fired.C
	StopTimer(fired)
}

func TestRunLogsPollError(t *testing.T) {
	store := &failStore{Store: openMem(t), queryAlerts: errStoreDown}
	col := &fakeCollector{name: "pi", result: Result{Success: true}}
	logged := make(chan string, 1)
	sched := newSchedInterval(t, store, clock.NewFake(time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)), []Collector{col}, time.Hour, log.New(chanWriter{logged}, "", 0))
	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() { errCh <- sched.Run(ctx) }()
	select {
	case line := <-logged:
		if !strings.Contains(line, "poll:") {
			cancel()
			t.Fatalf("log %q", line)
		}
	case <-time.After(2 * time.Second):
		cancel()
		t.Fatal("poll error was not logged")
	}
	cancel()
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("run did not stop")
	}
}

type chanWriter struct {
	ch chan string
}

func (w chanWriter) Write(p []byte) (int, error) {
	select {
	case w.ch <- string(p):
	default:
	}
	return len(p), nil
}

func TestStoreKeyAndIdentityFallbacks(t *testing.T) {
	if StoreKey(nil) != "" {
		t.Fatal("nil collector key")
	}
	plain := &fakeCollector{name: "pi"}
	if StoreKey(plain) != "pi" {
		t.Fatalf("name fallback %q", StoreKey(plain))
	}
	emptyID := &identifiedCollector{fakeCollector: fakeCollector{name: "gw"}, id: ""}
	if StoreKey(emptyID) != "gw" {
		t.Fatalf("empty identity %q", StoreKey(emptyID))
	}
	keyed := &keyedCollector{fakeCollector: fakeCollector{name: "dns"}, key: "192.0.2.53/wan"}
	if StoreKey(keyed) != "192.0.2.53/wan" {
		t.Fatalf("store key %q", StoreKey(keyed))
	}
	blank := &keyedCollector{fakeCollector: fakeCollector{name: "dns"}, key: ""}
	if StoreKey(&identifiedCollector{fakeCollector: fakeCollector{name: "dns"}, id: "192.0.2.53"}) != "192.0.2.53" {
		t.Fatal("identity key")
	}
	if StoreKey(blank) != "dns" {
		t.Fatalf("empty store key %q", StoreKey(blank))
	}
}

func TestSchedulerStoresBlob(t *testing.T) {
	when := time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)
	store := openMem(t)
	col := &blobCollector{
		fakeCollector: fakeCollector{name: "pi", result: Result{Success: true}},
		blob:          model.Blob{Target: "pi", Kind: "info", Time: when, Data: []byte(`{"ok":true}`)},
	}
	sched := newSched(t, store, nil, clock.NewFake(when), []Collector{col}, nil, nil)
	if err := sched.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	got, ok, err := store.LatestBlob(context.Background(), "pi", "info")
	if err != nil || !ok || string(got.Data) != `{"ok":true}` {
		t.Fatalf("blob %+v ok=%v err=%v", got, ok, err)
	}
}
