// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package main

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/seanmcadam/barnacle/internal/auth/none"
	"github.com/seanmcadam/barnacle/internal/clock"
	"github.com/seanmcadam/barnacle/internal/collect"
	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/model"
	"github.com/seanmcadam/barnacle/internal/notify/null"
	"github.com/seanmcadam/barnacle/internal/storage/mem"
	"github.com/seanmcadam/barnacle/internal/timefmt"
	"github.com/seanmcadam/barnacle/internal/web"
)

// stubCollector is a ping stand-in. The web test reads what the scheduler
// wrote; it does not call the collector itself.
type stubCollector struct {
	name string
	id   string
	ok   bool
	now  time.Time
}

func (s stubCollector) Name() string { return s.name }

func (s stubCollector) Identity() string {
	if s.id != "" {
		return s.id
	}
	return s.name
}

func (s stubCollector) Collect(ctx context.Context) (collect.Result, error) {
	if err := ctx.Err(); err != nil {
		return collect.Result{}, err
	}
	value := 0.0
	if !s.ok {
		value = 1
	}
	return collect.Result{
		Success: s.ok,
		Samples: []model.Sample{{
			Series: model.Series{
				Name:   "ping_unreachable",
				Labels: []model.Label{{Name: "target", Value: s.Identity()}},
			},
			Time:  s.now,
			Value: value,
		}},
	}, nil
}

func TestSchedulerFeedsHome(t *testing.T) {
	now := time.Date(2026, 12, 10, 17, 16, 5, 0, time.UTC)
	clk := clock.NewFake(now)
	store, err := mem.Open()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Errorf("close: %v", err)
		}
	})
	cfg := config.Default()
	cfg.Timezone = "UTC"
	cfg.Notifier = config.NotifierNull
	cfg.Targets = []config.Target{
		{Name: "up", Address: "127.0.0.1", DownAfter: 1, UpAfter: 1},
		{Name: "blackhole", Address: "192.0.2.1", DownAfter: 1, UpAfter: 1},
	}
	sched, err := collect.New(collect.Options{
		Store:    store,
		Notifier: null.Notifier{},
		Clock:    clk,
		Interval: time.Second,
		Collectors: []collect.Collector{
			stubCollector{name: "up", id: "127.0.0.1", ok: true, now: now},
			stubCollector{name: "blackhole", id: "192.0.2.1", ok: false, now: now},
		},
		Policies: map[string]collect.Policy{
			"up":        {DownAfter: 1, UpAfter: 1},
			"blackhole": {DownAfter: 1, UpAfter: 1},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := sched.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}

	loc, err := timefmt.LoadZone("UTC")
	if err != nil {
		t.Fatal(err)
	}
	srv, err := web.New(web.Options{
		Store:    store,
		Config:   cfg,
		Clock:    clk,
		Location: loc,
		Auth:     none.Authenticator{},
	})
	if err != nil {
		t.Fatal(err)
	}
	home := getPage(t, srv.Handler(), "/")
	for _, part := range []string{
		`data-reason="up"`,
		"light-green",
		`>up<`,
		`data-reason="down"`,
		"light-red",
		"blackhole",
		"alerts 1",
	} {
		if !strings.Contains(home, part) {
			t.Fatalf("home missing %q\n%s", part, home)
		}
	}
	if strings.Contains(home, `id="uplink-`) || strings.Contains(home, `id="bandwidth-`) {
		t.Fatalf("status targets drew home graphs\n%s", home)
	}
	detail := getPage(t, srv.Handler(), "/device/blackhole")
	for _, part := range []string{"2026 12 10 (Thu) 17:16:05", ">open<", "start", "end", "duration"} {
		if !strings.Contains(detail, part) {
			t.Fatalf("detail missing %q\n%s", part, detail)
		}
	}
}

func getPage(t *testing.T, h http.Handler, path string) string {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
	res := rec.Result()
	defer func() { _ = res.Body.Close() }()
	body, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	if res.StatusCode != http.StatusOK {
		t.Fatalf("%s: %d\n%s", path, res.StatusCode, body)
	}
	return string(body)
}
