// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package web

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/model"
)

func TestReviewOutageReaders(t *testing.T) {
	now := time.Date(2026, 12, 10, 17, 16, 5, 0, time.UTC)

	t.Run("uptime: a down check is not 100 percent and does not inherit ping outages", func(t *testing.T) {
		f := newFixture(t, now)
		f.cfg.Targets = []config.Target{{
			Name: "gw", Address: "192.0.2.1", DownAfter: 1, UpAfter: 1,
			Checks: []config.Check{{
				Name: "admin", Kind: config.KindHTTP, URL: "https://192.0.2.1/admin",
				Liveness: true, DownAfter: 1, UpAfter: 1, Timeout: "5s",
			}},
		}}
		f.sample(t, "gw", now, 0)
		f.checkMetric(t, "gw", "admin", model.MetricHTTPOK, now, 0)
		f.checkMetric(t, "gw", "admin", model.MetricProbeFail, now, 1)
		if err := f.store.PutOutage(context.Background(), model.Outage{
			Target: model.CheckTarget("192.0.2.1", "admin"), Start: now.Add(-time.Hour),
		}); err != nil {
			t.Fatal(err)
		}
		if err := f.store.PutOutage(context.Background(), model.Outage{
			Target: "192.0.2.1", Start: now.Add(-2 * time.Hour), End: now.Add(-90 * time.Minute),
		}); err != nil {
			t.Fatal(err)
		}
		body := mustOK(t, f.handler(t), "/report")
		if strings.Contains(body, "admin") && strings.Contains(body, "24/24") {
			t.Fatalf("down check reported full uptime\n%s", body)
		}
		row := between(body, `href="/device/admin"`, "</tr>")
		if row == "" || strings.Contains(row, "24/24") || !strings.Contains(row, "23/24") {
			t.Fatalf("check uptime row\n%s", body)
		}
		if strings.Contains(row, "30m0s") {
			t.Fatalf("check row inherited the ping outage\n%s", body)
		}
	})

	t.Run("device page: a check monitor reads its own outage and sample", func(t *testing.T) {
		f := newFixture(t, now)
		f.cfg.Targets = []config.Target{{
			Name: "gw", Address: "192.0.2.1", DownAfter: 1, UpAfter: 1,
			Checks: []config.Check{{
				Name: "admin", Kind: config.KindHTTP, URL: "https://192.0.2.1/admin",
				Liveness: true, DownAfter: 1, UpAfter: 1, Timeout: "5s",
			}},
		}}
		f.sample(t, "gw", now, 0)
		f.checkMetric(t, "gw", "admin", model.MetricProbeFail, now, 1)
		if err := f.store.PutOutage(context.Background(), model.Outage{
			Target: model.CheckTarget("192.0.2.1", "admin"), Start: now.Add(-time.Hour),
		}); err != nil {
			t.Fatal(err)
		}
		body := mustOK(t, f.handler(t), "/device/admin")
		if !strings.Contains(body, ">admin<") || !strings.Contains(body, "open") {
			t.Fatalf("check device page missed its outage\n%s", body)
		}
		if strings.Contains(body, "admin 2026") {
			t.Fatalf("check name was prefixed onto the start time\n%s", body)
		}
	})
}

func TestReviewTargetLightAgreesWithHome(t *testing.T) {
	now := time.Date(2026, 12, 10, 17, 16, 5, 0, time.UTC)
	t.Run("target: a missed ping below downAfter stays yellow when a check outage is open", func(t *testing.T) {
		f := newFixture(t, now)
		f.cfg.Targets = []config.Target{{
			Name: "gw", Address: "192.0.2.1", DownAfter: 3, UpAfter: 1,
			Checks: []config.Check{{
				Name: "admin", Kind: config.KindHTTP, URL: "https://192.0.2.1/admin",
				Liveness: true, DownAfter: 1, UpAfter: 1, Timeout: "5s",
			}},
		}}
		f.sample(t, "gw", now, 1)
		f.checkMetric(t, "gw", "admin", model.MetricHTTPOK, now, 0)
		if err := f.store.PutOutage(context.Background(), model.Outage{
			Target: model.CheckTarget("192.0.2.1", "admin"), Start: now.Add(-time.Minute),
		}); err != nil {
			t.Fatal(err)
		}
		if err := f.store.AppendAlerts(context.Background(), []model.Alert{{
			Time: now, Target: model.CheckTarget("192.0.2.1", "admin"),
			Name: "updown", State: model.StateCritical, Message: "down",
		}}); err != nil {
			t.Fatal(err)
		}
		home := lightByName(mustOK(t, f.handler(t), "/"), "gw")
		page := mustOK(t, f.handler(t), "/device/192.0.2.1")
		if !strings.Contains(home, "light-yellow") || strings.Contains(home, "light-red") {
			t.Fatalf("home %s", home)
		}
		if !strings.Contains(page, "light-yellow") || strings.Contains(page, "light-red") {
			t.Fatalf("target page disagreed with home\n%s", page)
		}
		if !strings.Contains(page, "admin") || strings.Contains(page, "\x1e") {
			t.Fatalf("outage or alert row missing check name\n%s", page)
		}
		if !strings.Contains(page, "192.0.2.1 admin") {
			t.Fatalf("alert row missing check identity\n%s", page)
		}
	})
}

func TestReviewVisibleCheckTarget(t *testing.T) {
	now := time.Date(2026, 12, 10, 17, 16, 5, 0, time.UTC)
	t.Run("status: alert list shows the IP and check name", func(t *testing.T) {
		f := newFixture(t, now)
		f.target("gw", "192.0.2.1")
		if err := f.store.AppendAlerts(context.Background(), []model.Alert{{
			Time: now, Target: model.CheckTarget("192.0.2.1", "admin"),
			Name: "check", State: model.StateCritical, Message: "check failed",
		}}); err != nil {
			t.Fatal(err)
		}
		body := mustOK(t, f.handler(t), "/status")
		if strings.Contains(body, "\x1e") {
			t.Fatalf("separator leaked\n%s", body)
		}
		if !strings.Contains(body, "192.0.2.1") || !strings.Contains(body, "admin") {
			t.Fatalf("status alert\n%s", body)
		}
	})
}

func TestReviewLightAndRows(t *testing.T) {
	now := time.Date(2026, 12, 10, 17, 16, 5, 0, time.UTC)
	t.Run("home: a reachable pinged target stays green when a check has no sample yet", func(t *testing.T) {
		f := newFixture(t, now)
		f.target("gw", "192.0.2.1")
		f.cfg.Targets[0].Checks = []config.Check{{Name: "admin", Kind: config.KindHTTP, URL: "https://192.0.2.1/admin"}}
		f.sample(t, "gw", now, 0)
		light := lightByName(mustOK(t, f.handler(t), "/"), "gw")
		if !strings.Contains(light, "light-green") {
			t.Fatalf("light %s", light)
		}
	})

	t.Run("detail: check metric rows do not repeat the check name", func(t *testing.T) {
		f := twoHTTPFixture(t, now, true)
		f.checkMetric(t, "gw", "admin", model.MetricHTTPStatus, now, 200)
		body := mustOK(t, f.handler(t), "/device/192.0.2.1")
		admin := between(body, `id="section-check-admin"`, `id="section-check-docs"`)
		if strings.Contains(admin, "status admin") || strings.Contains(admin, "admin</td>") {
			t.Fatalf("check name repeated on metric rows\n%s", admin)
		}
		if !strings.Contains(admin, ">status<") && !strings.Contains(admin, ">200<") {
			t.Fatalf("admin section\n%s", admin)
		}
	})
}

func TestReviewDependsOnPingOnly(t *testing.T) {
	now := time.Date(2026, 12, 10, 17, 16, 5, 0, time.UTC)

	t.Run("home: a dependent keeps its own light when the pinged gateway answers and a liveness check is down", func(t *testing.T) {
		f := newFixture(t, now)
		f.cfg.Targets = []config.Target{
			{
				Name: "gw", Address: "192.0.2.1", DownAfter: 1, UpAfter: 1,
				Checks: []config.Check{{
					Name: "admin", Kind: config.KindHTTP, URL: "https://192.0.2.1/admin",
					Liveness: true, DownAfter: 1, UpAfter: 1, Timeout: "5s",
				}},
			},
			{Name: "camera", Address: "192.0.2.10", DependsOn: "192.0.2.1", DownAfter: 1, UpAfter: 1},
		}
		f.sample(t, "gw", now, 0)
		f.sample(t, "camera", now, 0)
		f.checkMetric(t, "gw", "admin", model.MetricHTTPOK, now, 0)
		if err := f.store.PutOutage(context.Background(), model.Outage{
			Target: model.CheckTarget("192.0.2.1", "admin"), Start: now.Add(-time.Minute),
		}); err != nil {
			t.Fatal(err)
		}
		home := mustOK(t, f.handler(t), "/")
		camera := lightByName(home, "camera")
		if strings.Contains(camera, "light-gated") || !strings.Contains(camera, "light-green") {
			t.Fatalf("dependent gated by a check outage\n%s", camera)
		}
		page := mustOK(t, f.handler(t), "/device/192.0.2.10")
		if strings.Contains(page, "upstream down") || !strings.Contains(page, "light-green") {
			t.Fatalf("target page gated by a check outage\n%s", page)
		}
	})

	t.Run("home: a ping-down gateway still gates the dependent on the homepage and target page", func(t *testing.T) {
		f := newFixture(t, now)
		f.cfg.Targets = []config.Target{
			{Name: "gw", Address: "192.0.2.1", DownAfter: 1, UpAfter: 1},
			{Name: "camera", Address: "192.0.2.10", DependsOn: "192.0.2.1", DownAfter: 1, UpAfter: 1},
		}
		f.sample(t, "gw", now, 1)
		f.sample(t, "camera", now, 0)
		if err := f.store.PutOutage(context.Background(), model.Outage{
			Target: "192.0.2.1", Start: now.Add(-time.Minute),
		}); err != nil {
			t.Fatal(err)
		}
		home := mustOK(t, f.handler(t), "/")
		camera := lightByName(home, "camera")
		if !strings.Contains(camera, "light-gated") {
			t.Fatalf("dependent not gated by ping-down gateway\n%s", camera)
		}
		page := mustOK(t, f.handler(t), "/device/192.0.2.10")
		if !strings.Contains(page, "upstream down") {
			t.Fatalf("target page not gated by ping-down gateway\n%s", page)
		}
	})
}

func TestReviewOutageCheckColumn(t *testing.T) {
	now := time.Date(2026, 12, 10, 17, 16, 5, 0, time.UTC)
	t.Run("target: outage table has a check column and ping rows say ping", func(t *testing.T) {
		f := newFixture(t, now)
		f.cfg.Targets = []config.Target{{
			Name: "gw", Address: "192.0.2.1", DownAfter: 1, UpAfter: 1,
			Checks: []config.Check{{
				Name: "admin", Kind: config.KindHTTP, URL: "https://192.0.2.1/admin",
				Liveness: true, DownAfter: 1, UpAfter: 1, Timeout: "5s",
			}},
		}}
		f.sample(t, "gw", now, 0)
		if err := f.store.PutOutage(context.Background(), model.Outage{
			Target: "192.0.2.1", Start: now.Add(-2 * time.Hour), End: now.Add(-time.Hour),
		}); err != nil {
			t.Fatal(err)
		}
		if err := f.store.PutOutage(context.Background(), model.Outage{
			Target: model.CheckTarget("192.0.2.1", "admin"), Start: now.Add(-time.Minute),
		}); err != nil {
			t.Fatal(err)
		}
		page := mustOK(t, f.handler(t), "/device/192.0.2.1")
		if !strings.Contains(page, "<th>check</th>") {
			t.Fatalf("missing check column\n%s", page)
		}
		if !strings.Contains(page, ">ping<") || !strings.Contains(page, ">admin<") {
			t.Fatalf("outage rows missing ping or check name\n%s", page)
		}
		if strings.Contains(page, "admin 2026") {
			t.Fatalf("check name prefixed onto start\n%s", page)
		}
	})
}
