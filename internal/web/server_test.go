// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package web

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/seanmcadam/barnacle/internal/auth"
	"github.com/seanmcadam/barnacle/internal/auth/none"
	"github.com/seanmcadam/barnacle/internal/clock"
	"github.com/seanmcadam/barnacle/internal/collect"
	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/model"
	"github.com/seanmcadam/barnacle/internal/probe"
	"github.com/seanmcadam/barnacle/internal/storage"
	"github.com/seanmcadam/barnacle/internal/storage/mem"
	"github.com/seanmcadam/barnacle/internal/timefmt"
)

type fixture struct {
	now        time.Time
	cfg        config.Config
	clk        *clock.Fake
	store      storage.Store
	persistent bool
	extra      []StatusItem
	authn      auth.Authenticator
	login      auth.Login
	resolve    func(context.Context, string) (string, error)
	transport  probe.Transport
}

func newFixture(t *testing.T, now time.Time) *fixture {
	t.Helper()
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
	return &fixture{
		now:   now,
		cfg:   cfg,
		clk:   clock.NewFake(now),
		store: store,
		authn: none.Authenticator{},
	}
}

func (f *fixture) handler(t *testing.T) http.Handler {
	t.Helper()
	loc, err := timefmt.LoadZone(f.cfg.Timezone)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := New(Options{
		Store:      f.store,
		Config:     f.cfg,
		Clock:      f.clk,
		Location:   loc,
		Persistent: f.persistent,
		Auth:       f.authn,
		Login:      f.login,
		Extra:      f.extra,
		Resolve:    f.resolve,
		Transport:  f.transport,
		SampleWait: func(ctx context.Context, d time.Duration) error {
			f.clk.Advance(d)
			return ctx.Err()
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if f.resolve != nil {
		for _, target := range f.cfg.Targets {
			if collect.LiteralIdentity(target.Address) == "" {
				srv.targetKey(target.Address)
			}
		}
	}
	return srv.Handler()
}

func (f *fixture) target(name, address string) {
	f.cfg.Targets = append(f.cfg.Targets, config.Target{
		Name:      name,
		Address:   address,
		DownAfter: 1,
		UpAfter:   1,
	})
}

// identity is the canonical IP a configured monitor is stored under.
// A hostname uses the fixture resolver when one is set. Otherwise the
// config name is kept so a test that has not resolved it stays explicit.
func (f *fixture) identity(name string) string {
	for _, target := range f.cfg.Targets {
		if target.ScheduleName() != name && target.Name != name && target.Address != name {
			continue
		}
		if ip := collect.LiteralIdentity(target.Address); ip != "" {
			return ip
		}
		if f.resolve != nil {
			ip, err := f.resolve(context.Background(), target.Address)
			if err == nil {
				if canon, err := model.CanonicalIP(ip); err == nil {
					return canon
				}
			}
		}
		return name
	}
	for _, monitor := range f.cfg.Monitors() {
		if monitor.Name != name {
			continue
		}
		if monitor.Kind == config.KindHost {
			return collect.HostIdentity
		}
		if ip := collect.LiteralIdentity(monitor.Address); ip != "" {
			return ip
		}
		if f.resolve != nil {
			ip, err := f.resolve(context.Background(), monitor.Address)
			if err == nil {
				if canon, err := model.CanonicalIP(ip); err == nil {
					return canon
				}
			}
		}
		return name
	}
	if ip := collect.LiteralIdentity(name); ip != "" {
		return ip
	}
	return name
}

func (f *fixture) storeTarget(target string) string {
	device, iface, ok := model.SplitLinkTarget(target)
	if !ok {
		return f.identity(target)
	}
	return model.LinkTarget(f.identity(device), iface)
}

func (f *fixture) sample(t *testing.T, name string, at time.Time, unreachable float64) {
	t.Helper()
	f.metric(t, name, seriesUnreachable, at, unreachable)
}

func (f *fixture) metric(t *testing.T, name, series string, at time.Time, value float64) {
	t.Helper()
	err := f.store.AppendSamples(context.Background(), []model.Sample{{
		Series: model.Series{
			Name:   series,
			Labels: []model.Label{{Name: labelTarget, Value: f.identity(name)}},
		},
		Time:  at,
		Value: value,
	}})
	if err != nil {
		t.Fatal(err)
	}
}

func (f *fixture) checkMetric(t *testing.T, name, check, series string, at time.Time, value float64) {
	t.Helper()
	err := f.store.AppendSamples(context.Background(), []model.Sample{{
		Series: model.Series{
			Name: series,
			Labels: []model.Label{
				{Name: labelTarget, Value: f.identity(name)},
				{Name: model.LabelCheck, Value: check},
			},
		},
		Time:  at,
		Value: value,
	}})
	if err != nil {
		t.Fatal(err)
	}
}

func (f *fixture) outage(t *testing.T, outage model.Outage) {
	t.Helper()
	outage.Target = f.storeTarget(outage.Target)
	if err := f.store.PutOutage(context.Background(), outage); err != nil {
		t.Fatal(err)
	}
}

func (f *fixture) alert(t *testing.T, al model.Alert) {
	t.Helper()
	al.Target = f.identity(al.Target)
	if err := f.store.AppendAlerts(context.Background(), []model.Alert{al}); err != nil {
		t.Fatal(err)
	}
}

func do(t *testing.T, h http.Handler, req *http.Request) *http.Response {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Result()
}

func get(t *testing.T, h http.Handler, path string) (int, string) {
	t.Helper()
	res := do(t, h, httptest.NewRequest(http.MethodGet, path, nil))
	defer func() { _ = res.Body.Close() }()
	body, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	return res.StatusCode, string(body)
}

func mustOK(t *testing.T, h http.Handler, path string) string {
	t.Helper()
	code, body := get(t, h, path)
	if code != http.StatusOK {
		t.Fatalf("%s: %d\n%s", path, code, body)
	}
	return body
}

func between(s, start, end string) string {
	i := strings.Index(s, start)
	if i < 0 {
		return ""
	}
	rest := s[i:]
	j := strings.Index(rest, end)
	if j < 0 {
		return rest
	}
	return rest[:j+len(end)]
}

func statusList(body string) string {
	return between(body, `<ol class="status"`, `</ol>`)
}

// sampleCounter records how a page load reads target_ip.
// QuerySamples of that series is a history scan. LatestSample is one chunk.
type sampleCounter struct {
	storage.Store
	targetIPQuery  int
	targetIPPoints int
	targetIPLatest int
	lists          int
}

func (c *sampleCounter) ListSeries(ctx context.Context) ([]model.Series, error) {
	c.lists++
	return c.Store.ListSeries(ctx)
}

func (c *sampleCounter) QuerySamples(ctx context.Context, series model.Series, start, end time.Time) ([]model.Sample, error) {
	got, err := c.Store.QuerySamples(ctx, series, start, end)
	if series.Name == model.MetricTargetIP {
		c.targetIPQuery++
		c.targetIPPoints += len(got)
	}
	return got, err
}

func (c *sampleCounter) LatestSample(ctx context.Context, series model.Series, end time.Time) (model.Sample, bool, error) {
	if series.Name == model.MetricTargetIP {
		c.targetIPLatest++
	}
	return c.Store.LatestSample(ctx, series, end)
}

func lightByName(body, name string) string {
	return tileByName(body, name)
}

func tileByName(body, name string) string {
	mark := `<span class="name">` + name + `</span>`
	i := strings.Index(body, mark)
	if i < 0 {
		return ""
	}
	start := strings.LastIndex(body[:i], "<a ")
	if start < 0 {
		return ""
	}
	rest := body[start:]
	j := strings.Index(rest, "</a>")
	if j < 0 {
		return rest
	}
	return rest[:j]
}

func tileByReason(body, reason string) string {
	mark := `data-reason="` + reason + `"`
	i := strings.Index(body, mark)
	if i < 0 {
		return ""
	}
	start := strings.LastIndex(body[:i], "<a ")
	if start < 0 {
		return ""
	}
	rest := body[start:]
	j := strings.Index(rest, "</a>")
	if j < 0 {
		return rest
	}
	return rest[:j]
}

// wireNow is the clock in the requirements example.
func wireNow() time.Time {
	return time.Date(2026, 12, 10, 17, 16, 5, 0, time.UTC)
}

// wireframe is the home page from requirement 8.10: one green, one yellow,
// one red, persistent storage, and a config directory that is not a mount.
func wireframe(t *testing.T) (*fixture, http.Handler) {
	t.Helper()
	now := wireNow()
	f := newFixture(t, now)
	f.cfg.StoragePath = "/data"
	f.target("router", "192.0.2.10")
	f.target("pi", "192.0.2.11")
	f.target("nas", "192.0.2.12")
	f.sample(t, "router", now, 0)
	f.cfg.Targets[1].Latency = &config.Threshold{Warn: 50, Critical: 200}
	f.sample(t, "pi", now, 0)
	f.metric(t, "pi", model.MetricPingRTTAvg, now, 80)
	f.sample(t, "nas", now, 1)
	f.outage(t, model.Outage{
		Target: "router",
		Start:  now.Add(-2*time.Hour - time.Minute),
		End:    now.Add(-2 * time.Hour),
	})
	f.alert(t, model.Alert{
		Time:    now.Add(-14 * time.Minute),
		Target:  "pi",
		Name:    "latency",
		State:   model.StateWarn,
		Message: "latency 80.00 ms",
	})
	f.outage(t, model.Outage{Target: "nas", Start: now.Add(-3 * time.Minute)})
	f.alert(t, model.Alert{
		Time:    now.Add(-3 * time.Minute),
		Target:  "nas",
		Name:    "updown",
		State:   model.StateCritical,
		Message: "down",
	})
	return f, f.handler(t)
}
