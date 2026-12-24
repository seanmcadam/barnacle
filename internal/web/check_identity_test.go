// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package web

import (
	"context"
	"html"
	"strings"
	"testing"
	"time"

	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/model"
)

func TestCheckIdentityPages(t *testing.T) {
	now := time.Date(2026, 12, 10, 17, 16, 5, 0, time.UTC)

	t.Run("home: two HTTP checks with one failing is yellow and names the failing check", func(t *testing.T) {
		f := twoHTTPFixture(t, now, true)
		light := lightByName(mustOK(t, f.handler(t), "/"), "gw")
		if !strings.Contains(light, "light-yellow") || !strings.Contains(light, "docs http failing") {
			t.Fatalf("light %s", light)
		}
		if strings.Contains(light, "admin http failing") {
			t.Fatalf("passing check named as failing %s", light)
		}
	})

	t.Run("home: two HTTP checks in the other order still names the failing check", func(t *testing.T) {
		f := twoHTTPFixture(t, now, false)
		light := lightByName(mustOK(t, f.handler(t), "/"), "gw")
		if !strings.Contains(light, "light-yellow") || !strings.Contains(light, "admin http failing") {
			t.Fatalf("light %s", light)
		}
	})

	t.Run("home: two DNS checks with one failing is yellow", func(t *testing.T) {
		f := newFixture(t, now)
		f.target("gw", "192.0.2.1")
		f.cfg.Targets[0].Checks = []config.Check{
			{Name: "ok", Kind: config.KindDNS, Server: "192.0.2.1", Query: "ok.example"},
			{Name: "bad", Kind: config.KindDNS, Server: "192.0.2.1", Query: "bad.example"},
		}
		f.sample(t, "gw", now, 0)
		f.checkMetric(t, "gw", "ok", model.MetricDNSOK, now, 1)
		f.checkMetric(t, "gw", "bad", model.MetricDNSOK, now, 0)
		light := lightByName(mustOK(t, f.handler(t), "/"), "gw")
		if !strings.Contains(light, "light-yellow") || !strings.Contains(light, "bad dns failing") {
			t.Fatalf("light %s", light)
		}
	})

	t.Run("home: two DNS checks in the other order still names the failing check", func(t *testing.T) {
		f := newFixture(t, now)
		f.target("gw", "192.0.2.1")
		f.cfg.Targets[0].Checks = []config.Check{
			{Name: "bad", Kind: config.KindDNS, Server: "192.0.2.1", Query: "bad.example"},
			{Name: "ok", Kind: config.KindDNS, Server: "192.0.2.1", Query: "ok.example"},
		}
		f.sample(t, "gw", now, 0)
		f.checkMetric(t, "gw", "bad", model.MetricDNSOK, now, 0)
		f.checkMetric(t, "gw", "ok", model.MetricDNSOK, now, 1)
		light := lightByName(mustOK(t, f.handler(t), "/"), "gw")
		if !strings.Contains(light, "light-yellow") || !strings.Contains(light, "bad dns failing") {
			t.Fatalf("light %s", light)
		}
	})

	t.Run("home: a renamed check reads the new identity", func(t *testing.T) {
		f := twoHTTPFixture(t, now, true)
		f.cfg.Targets[0].Checks[1].Name = "manual"
		f.checkMetric(t, "gw", "manual", model.MetricHTTPOK, now, 0)
		light := lightByName(mustOK(t, f.handler(t), "/"), "gw")
		if !strings.Contains(light, "manual http failing") {
			t.Fatalf("light %s", light)
		}
	})

	t.Run("home: a single-check target still uses that check", func(t *testing.T) {
		f := newFixture(t, now)
		f.target("gw", "192.0.2.1")
		f.cfg.Targets[0].Checks = []config.Check{{Name: "admin", Kind: config.KindHTTP, URL: "https://192.0.2.1/admin"}}
		f.sample(t, "gw", now, 0)
		f.checkMetric(t, "gw", "admin", model.MetricHTTPOK, now, 0)
		light := lightByName(mustOK(t, f.handler(t), "/"), "gw")
		if !strings.Contains(light, "light-yellow") || !strings.Contains(light, "admin http failing") {
			t.Fatalf("light %s", light)
		}
	})

	t.Run("home: a check-only entry with one fail is yellow and all fail is red", func(t *testing.T) {
		off := false
		f := newFixture(t, now)
		f.cfg.Targets = []config.Target{{
			Name: "wiki", Address: "192.0.2.80", Ping: &off, DownAfter: 1, UpAfter: 1,
			Checks: []config.Check{
				{Name: "admin", Kind: config.KindHTTP, URL: "https://192.0.2.80/admin"},
				{Name: "docs", Kind: config.KindHTTP, URL: "https://192.0.2.80/docs"},
			},
		}}
		f.checkMetric(t, "wiki", "admin", model.MetricHTTPOK, now, 1)
		f.checkMetric(t, "wiki", "docs", model.MetricHTTPOK, now, 0)
		light := lightByName(mustOK(t, f.handler(t), "/"), "wiki")
		if !strings.Contains(light, "light-yellow") || !strings.Contains(light, "docs http failing") {
			t.Fatalf("some fail %s", light)
		}
		f.checkMetric(t, "wiki", "admin", model.MetricHTTPOK, now, 0)
		light = lightByName(mustOK(t, f.handler(t), "/"), "wiki")
		if !strings.Contains(light, "light-red") {
			t.Fatalf("all fail %s", light)
		}
	})

	t.Run("detail: each named check shows its own values", func(t *testing.T) {
		f := twoHTTPFixture(t, now, true)
		body := mustOK(t, f.handler(t), "/device/192.0.2.1")
		admin := between(body, `id="section-check-admin"`, `id="section-check-docs"`)
		docs := between(body, `id="section-check-docs"`, "</section>")
		if !strings.Contains(admin, ">pass<") || strings.Contains(admin, ">fail<") {
			t.Fatalf("admin section\n%s", admin)
		}
		if !strings.Contains(docs, ">fail<") {
			t.Fatalf("docs section\n%s", docs)
		}
	})

	t.Run("homeGraphs: omitted check uses the only matching check and names it", func(t *testing.T) {
		f := newFixture(t, now)
		f.target("gw", "192.0.2.1")
		f.cfg.Targets[0].Checks = []config.Check{{Name: "admin", Kind: config.KindHTTP, URL: "https://192.0.2.1/admin"}}
		f.cfg.HomeGraphs = &config.HomeGraphs{Groups: []config.HomeGraphGroup{{
			ID: "checks", Title: "Checks", Order: 1,
			Graphs: []config.HomeGraph{{Title: "Admin", Series: []config.HomeSeries{{Target: "gw", Metric: model.MetricHTTPTotal}}}},
		}}}
		f.checkMetric(t, "gw", "admin", model.MetricHTTPTotal, now, 12)
		body := mustOK(t, f.handler(t), "/")
		if !strings.Contains(body, "gw admin http_total_ms") {
			t.Fatalf("legend\n%s", body)
		}
		plain := html.UnescapeString(body)
		if !strings.Contains(plain, `check=\"admin\"`) && !strings.Contains(plain, `check="admin"`) {
			t.Fatalf("query\n%s", body)
		}
	})

	t.Run("homeGraphs: an explicit check selects that series", func(t *testing.T) {
		f := twoHTTPFixture(t, now, true)
		f.cfg.HomeGraphs = &config.HomeGraphs{Groups: []config.HomeGraphGroup{{
			ID: "checks", Title: "Checks", Order: 1,
			Graphs: []config.HomeGraph{{Title: "Docs", Series: []config.HomeSeries{{
				Target: "gw", Metric: model.MetricHTTPOK, Check: "docs",
			}}}},
		}}}
		body := mustOK(t, f.handler(t), "/")
		if !strings.Contains(body, "gw docs http_ok") {
			t.Fatalf("legend\n%s", body)
		}
	})

	t.Run("homeGraphs: a saved check metric with no matching check is visible", func(t *testing.T) {
		f := newFixture(t, now)
		f.target("gw", "192.0.2.1")
		f.sample(t, "gw", now, 0)
		f.cfg.HomeGraphs = &config.HomeGraphs{Groups: []config.HomeGraphGroup{{
			ID: "checks", Title: "Checks", Order: 1,
			Graphs: []config.HomeGraph{{Title: "HTTP", Series: []config.HomeSeries{{Target: "gw", Metric: model.MetricHTTPOK}}}},
		}}}
		body := mustOK(t, f.handler(t), "/")
		if !strings.Contains(body, "no matching check") && !strings.Contains(body, "needs check") {
			t.Fatalf("missing check note\n%s", body)
		}
	})

	t.Run("homeGraphs: a ping series still draws when the legend contains needs check", func(t *testing.T) {
		f := newFixture(t, now)
		f.target("needs-check", "192.0.2.1")
		f.sample(t, "needs-check", now, 0)
		if err := f.store.AppendSamples(context.Background(), []model.Sample{{
			Series: model.Series{Name: model.MetricPingRTTAvg, Labels: []model.Label{{Name: model.LabelTarget, Value: "192.0.2.1"}}},
			Time:   now, Value: 1.5,
		}}); err != nil {
			t.Fatal(err)
		}
		f.cfg.HomeGraphs = &config.HomeGraphs{Groups: []config.HomeGraphGroup{{
			ID: "uplink", Title: "Uplink", Order: 1,
			Graphs: []config.HomeGraph{{Title: "Latency", Series: []config.HomeSeries{{Target: "needs-check", Metric: model.MetricPingRTTAvg}}}},
		}}}
		body := mustOK(t, f.handler(t), "/")
		if strings.Contains(body, "No samples in this range.") {
			t.Fatalf("legend text hid a ping series\n%s", body)
		}
	})

	t.Run("homeGraphs: an ambiguous saved series is visible and does not hide the page", func(t *testing.T) {
		f := twoHTTPFixture(t, now, true)
		f.cfg.HomeGraphs = &config.HomeGraphs{Groups: []config.HomeGraphGroup{{
			ID: "checks", Title: "Checks", Order: 1,
			Graphs: []config.HomeGraph{{Title: "HTTP", Series: []config.HomeSeries{{Target: "gw", Metric: model.MetricHTTPOK}}}},
		}}}
		body := mustOK(t, f.handler(t), "/")
		if !strings.Contains(body, "needs check") || !strings.Contains(body, "admin") || !strings.Contains(body, "docs") {
			t.Fatalf("ambiguous note\n%s", body)
		}
		if !strings.Contains(body, `id="lights"`) {
			t.Fatalf("page missing lights\n%s", body)
		}
	})

	t.Run("detail: outages and alerts stay per check", func(t *testing.T) {
		f := twoHTTPFixture(t, now, true)
		if err := f.store.PutOutage(context.Background(), model.Outage{
			Target: model.CheckTarget("192.0.2.1", "docs"), Start: now.Add(-time.Minute),
		}); err != nil {
			t.Fatal(err)
		}
		if err := f.store.AppendAlerts(context.Background(), []model.Alert{{
			Time: now, Target: model.CheckTarget("192.0.2.1", "docs"), Name: "check", State: model.StateCritical, Message: "check failed",
		}}); err != nil {
			t.Fatal(err)
		}
		body := mustOK(t, f.handler(t), "/device/192.0.2.1")
		if !strings.Contains(body, "check failed") {
			t.Fatalf("alert missing\n%s", body)
		}
		outages, err := f.store.ListOutages(context.Background(), "192.0.2.1")
		if err != nil {
			t.Fatal(err)
		}
		if len(outages) != 0 {
			t.Fatalf("device outage mixed with check %+v", outages)
		}
	})
}

func twoHTTPFixture(t *testing.T, now time.Time, docsFail bool) *fixture {
	t.Helper()
	f := newFixture(t, now)
	f.target("gw", "192.0.2.1")
	f.cfg.Targets[0].Checks = []config.Check{
		{Name: "admin", Kind: config.KindHTTP, URL: "https://192.0.2.1/admin"},
		{Name: "docs", Kind: config.KindHTTP, URL: "https://192.0.2.1/docs"},
	}
	f.sample(t, "gw", now, 0)
	admin, docs := 1.0, 1.0
	if docsFail {
		docs = 0
	} else {
		admin = 0
	}
	f.checkMetric(t, "gw", "admin", model.MetricHTTPOK, now, admin)
	f.checkMetric(t, "gw", "docs", model.MetricHTTPOK, now, docs)
	return f
}
