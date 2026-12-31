// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package web

import (
	"strings"
	"testing"
	"time"

	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/model"
)

func TestClassifyDevicePage(t *testing.T) {
	now := time.Date(2026, 12, 23, 18, 0, 0, 0, time.UTC)
	dish := func() *fixture {
		f := newFixture(t, now)
		f.cfg.Starlink = []config.StarlinkDish{{
			Name: "starlink", Address: "192.168.100.1:9200", Display: config.DisplayStatus,
			DownAfter: 3, UpAfter: 2, Timeout: "5s",
			StatusInterval: "15s", HistoryInterval: "5m", MapInterval: "1h",
		}}
		f.metric(t, "starlink", model.MetricProbeFail, now.Add(-3*time.Hour), 0)
		f.metric(t, "starlink", model.MetricProbeFail, now, 0)
		return f
	}

	t.Run("classify: an open outage is down and the later start wins", func(t *testing.T) {
		f := dish()
		f.outage(t, model.Outage{Target: "starlink", Start: now.Add(-2 * time.Hour)})
		f.outage(t, model.Outage{Target: "starlink", Start: now.Add(-30 * time.Minute)})
		body := mustOK(t, f.handler(t), "/device/starlink")
		if !strings.Contains(body, `<p class="since">down for 30m</p>`) {
			t.Fatalf("down since\n%s", body)
		}
	})

	t.Run("classify: critical and warn alerts color the device page", func(t *testing.T) {
		f := dish()
		f.alert(t, model.Alert{Target: "starlink", Name: "latency", State: model.StateWarn, Time: now.Add(-20 * time.Minute)})
		f.alert(t, model.Alert{Target: "starlink", Name: "loss", State: model.StateWarn, Time: now.Add(-10 * time.Minute)})
		body := mustOK(t, f.handler(t), "/device/starlink")
		if !strings.Contains(body, `<p class="since">warn for 10m</p>`) {
			t.Fatalf("warn since\n%s", body)
		}

		crit := dish()
		crit.alert(t, model.Alert{Target: "starlink", Name: "latency", State: model.StateCritical, Time: now.Add(-5 * time.Minute)})
		body = mustOK(t, crit.handler(t), "/device/starlink")
		if !strings.Contains(body, `<p class="since">critical for 5m</p>`) {
			t.Fatalf("critical since\n%s", body)
		}
	})

	t.Run("classify: two recent closed outages are flapping and the earlier start wins", func(t *testing.T) {
		f := dish()
		f.outage(t, model.Outage{Target: "starlink", Start: now.Add(-12 * time.Minute), End: now.Add(-10 * time.Minute)})
		f.outage(t, model.Outage{Target: "starlink", Start: now.Add(-8 * time.Minute), End: now.Add(-6 * time.Minute)})
		body := mustOK(t, f.handler(t), "/device/starlink")
		if !strings.Contains(body, `<p class="since">flapping for 12m</p>`) {
			t.Fatalf("flapping since\n%s", body)
		}
	})

	t.Run("classify: a fresh failing probe is degraded", func(t *testing.T) {
		f := dish()
		f.metric(t, "starlink", model.MetricProbeFail, now, 1)
		body := mustOK(t, f.handler(t), "/device/starlink")
		if !strings.Contains(body, `<p class="since">degraded for 0s</p>`) {
			t.Fatalf("degraded since\n%s", body)
		}
	})

	t.Run("classify: a closed outage older than the flap window is not flapping", func(t *testing.T) {
		f := dish()
		f.outage(t, model.Outage{Target: "starlink", Start: now.Add(-40 * time.Minute), End: now.Add(-30 * time.Minute)})
		f.outage(t, model.Outage{Target: "starlink", Start: now.Add(-20 * time.Minute), End: now.Add(-16 * time.Minute)})
		body := mustOK(t, f.handler(t), "/device/starlink")
		if strings.Contains(body, "flapping") {
			t.Fatalf("old outages flapped\n%s", body)
		}
		if !strings.Contains(body, `<p class="since">up for 16m</p>`) {
			t.Fatalf("recovered since\n%s", body)
		}
	})

	t.Run("classify: storage errors on the device page are 500", func(t *testing.T) {
		f := dish()
		f.store = failStore{Store: f.store, listOutages: errStore}
		code, body := get(t, f.handler(t), "/device/starlink")
		if code != 500 || !strings.Contains(body, "storage") {
			t.Fatalf("outage store %d %s", code, body)
		}
		alerts := dish()
		alerts.store = failStore{Store: alerts.store, queryAlerts: errStore}
		code, body = get(t, alerts.handler(t), "/device/starlink")
		if code != 500 || !strings.Contains(body, "storage") {
			t.Fatalf("alert store %d %s", code, body)
		}
	})

	t.Run("tileText: unnamed, resolved, and empty addresses", func(t *testing.T) {
		label, addr, title := tileText("", "192.0.2.1", "")
		if label != "192.0.2.1" || addr != "" || title != "192.0.2.1" {
			t.Fatalf("unnamed %q %q %q", label, addr, title)
		}
		label, addr, title = tileText("gw", "192.0.2.1", "edge.example")
		if label != "gw" || addr != "edge.example" || title != "gw edge.example" {
			t.Fatalf("resolved %q %q %q", label, addr, title)
		}
		label, addr, title = tileText("gw", "", "")
		if label != "gw" || addr != "" {
			t.Fatalf("no address %q %q %q", label, addr, title)
		}
		label, _, _ = tileText("192.0.2.1", "", "")
		if label != "192.0.2.1" {
			t.Fatalf("ip name %q", label)
		}
		label, _, _ = tileText("", "", "")
		if label != "" {
			t.Fatalf("empty %q", label)
		}
	})
}
