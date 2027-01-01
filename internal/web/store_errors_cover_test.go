// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package web

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/model"
)

func TestTargetHomeAndStatusStoreErrors(t *testing.T) {
	now := time.Date(2026, 12, 10, 18, 0, 0, 0, time.UTC)
	on := true

	targetFix := func() *fixture {
		f := newFixture(t, now)
		f.cfg.Traps.Enabled = &on
		f.cfg.Targets = []config.Target{{
			Name: "gw", Address: "192.0.2.1", DownAfter: 1, UpAfter: 1,
			Checks: []config.Check{{
				Name: "admin", Kind: config.KindHTTP, URL: "https://192.0.2.1/admin",
				DownAfter: 1, UpAfter: 1, Timeout: "5s",
			}},
			SNMP: &config.SNMP{Interfaces: []config.Interface{{Name: "eth0", Index: 1}}},
		}}
		f.sample(t, "gw", now, 0)
		return f
	}

	t.Run("target: remaining store errors are 500", func(t *testing.T) {
		cases := []failStore{
			{queryAlerts: errStore},
			{listOutages: errStore},
			{latestSample: errStore},
			{queryTrapsBySource: errStore},
			{listSeries: errStore},
		}
		for _, fail := range cases {
			f := targetFix()
			fail.Store = f.store
			f.store = fail
			code, body := get(t, f.handler(t), "/device/gw")
			if code != http.StatusInternalServerError || !strings.Contains(body, "storage") {
				t.Fatalf("target store %+v: %d %s", fail, code, body)
			}
		}
	})

	t.Run("target: a stored trap enables the traps section", func(t *testing.T) {
		f := targetFix()
		if err := f.store.AppendTraps(context.Background(), []model.TrapEvent{{
			Time: now, Source: "192.0.2.1", OID: "1.2.3", Name: "linkDown",
		}}); err != nil {
			t.Fatal(err)
		}
		body := mustOK(t, f.handler(t), "/device/gw")
		if !strings.Contains(body, "linkDown") {
			t.Fatalf("traps section\n%s", body)
		}
		unnamed := targetFix()
		if err := unnamed.store.AppendTraps(context.Background(), []model.TrapEvent{{
			Time: now, Source: "192.0.2.1", OID: "1.2.3",
		}}); err != nil {
			t.Fatal(err)
		}
		body = mustOK(t, unnamed.handler(t), "/device/gw")
		if !strings.Contains(body, ">-<") {
			t.Fatalf("unnamed trap\n%s", body)
		}
	})

	t.Run("target: outage and alert lists keep the newest rows", func(t *testing.T) {
		f := targetFix()
		for i := 0; i < 51; i++ {
			start := now.Add(-time.Duration(51-i) * time.Minute)
			f.outage(t, model.Outage{Target: "gw", Start: start, End: start.Add(time.Second)})
		}
		for i := 0; i < 21; i++ {
			f.alert(t, model.Alert{
				Target: "gw", Name: "latency", State: model.StateWarn,
				Time: now.Add(-time.Duration(21-i) * time.Minute), Message: "n",
			})
		}
		body := mustOK(t, f.handler(t), "/device/gw")
		if strings.Count(body, "1s") < 50 {
			t.Fatalf("outage rows\n%s", body)
		}
		if strings.Count(body, "latency") < 20 {
			t.Fatalf("alert rows\n%s", body)
		}
	})

	t.Run("target: an unnamed check uses the kind in the section id", func(t *testing.T) {
		f := newFixture(t, now)
		f.cfg.Targets = []config.Target{{
			Name: "gw", Address: "192.0.2.1", DownAfter: 1, UpAfter: 1,
			Checks: []config.Check{{
				Kind: config.KindHTTP, URL: "https://192.0.2.1/admin",
				DownAfter: 1, UpAfter: 1, Timeout: "5s",
			}},
		}}
		body := mustOK(t, f.handler(t), "/device/gw")
		if !strings.Contains(body, `id="section-check-http"`) && !strings.Contains(body, "HTTP") {
			t.Fatalf("unnamed check\n%s", body)
		}
	})

	t.Run("target: an unresolved hostname still renders", func(t *testing.T) {
		f := newFixture(t, now)
		f.cfg.Targets = []config.Target{{
			Name: "edge", Address: "edge.example", DownAfter: 1, UpAfter: 1,
		}}
		body := mustOK(t, f.handler(t), "/device/edge")
		if !strings.Contains(body, "edge") {
			t.Fatalf("unresolved\n%s", body)
		}
	})

	t.Run("home: packet loss at the warn threshold is listed on the light", func(t *testing.T) {
		f := newFixture(t, now)
		f.cfg.Targets = []config.Target{{
			Name: "gw", Address: "192.0.2.1", DownAfter: 1, UpAfter: 1,
			Loss: &config.Threshold{Warn: 5, Critical: 10},
		}}
		f.sample(t, "gw", now, 0)
		f.metric(t, "gw", model.MetricPingRTTAvg, now, 8)
		f.metric(t, "gw", model.MetricPingLoss, now, 6)
		body := mustOK(t, f.handler(t), "/")
		if !strings.Contains(body, "packet loss") {
			t.Fatalf("loss\n%s", body)
		}
	})

	t.Run("home: light and tile store errors are 500", func(t *testing.T) {
		homeFix := func() *fixture {
			f := newFixture(t, now)
			f.target("gw", "192.0.2.1")
			f.cfg.Host.Enabled = true
			f.sample(t, "gw", now, 0)
			f.metric(t, "host", model.MetricProbeFail, now, 0)
			return f
		}
		cases := []failStore{
			{queryAlerts: errStore},
			{listOutages: errStore},
			{latestSample: errStore},
		}
		for _, fail := range cases {
			f := homeFix()
			fail.Store = f.store
			f.store = fail
			code, body := get(t, f.handler(t), "/")
			if code != http.StatusInternalServerError || !strings.Contains(body, "storage") {
				t.Fatalf("home store %+v: %d %s", fail, code, body)
			}
		}
	})

	t.Run("status: more than 20 alerts keeps the newest rows", func(t *testing.T) {
		f := newFixture(t, now)
		f.target("gw", "192.0.2.1")
		f.sample(t, "gw", now, 0)
		for i := 0; i < 21; i++ {
			f.alert(t, model.Alert{
				Target: "gw", Name: "latency", State: model.StateWarn,
				Time: now.Add(-time.Duration(21-i) * time.Minute), Message: "n",
			})
		}
		body := mustOK(t, f.handler(t), "/status")
		if strings.Count(body, "latency warn") != 20 {
			t.Fatalf("status alerts %d\n%s", strings.Count(body, "latency warn"), body)
		}
	})

	t.Run("status: store errors are 500", func(t *testing.T) {
		f := newFixture(t, now)
		f.target("gw", "192.0.2.1")
		f.store = failStore{Store: f.store, queryAlerts: errStore}
		code, body := get(t, f.handler(t), "/status")
		if code != http.StatusInternalServerError || !strings.Contains(body, "storage") {
			t.Fatalf("status alerts %d %s", code, body)
		}

		home := newFixture(t, now)
		home.target("gw", "192.0.2.1")
		home.store = failStore{Store: home.store, listOutages: errStore}
		code, body = get(t, home.handler(t), "/status")
		if code != http.StatusInternalServerError || !strings.Contains(body, "storage") {
			t.Fatalf("status home %d %s", code, body)
		}

		later := newFixture(t, now)
		later.target("gw", "192.0.2.1")
		later.sample(t, "gw", now, 0)
		later.store = failStore{Store: later.store, queryAlerts: errStore, pass: &failPass{queryAlerts: 1}}
		code, body = get(t, later.handler(t), "/status")
		if code != http.StatusInternalServerError || !strings.Contains(body, "storage") {
			t.Fatalf("status alerts after home %d %s", code, body)
		}
	})
}
