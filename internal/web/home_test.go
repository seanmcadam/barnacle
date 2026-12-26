// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package web

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/model"
	"github.com/seanmcadam/barnacle/internal/storage"
	"github.com/seanmcadam/barnacle/internal/testutil"
	"github.com/seanmcadam/barnacle/internal/timefmt"
	"github.com/seanmcadam/barnacle/internal/version"
)

func TestHome(t *testing.T) {
	t.Run("home: the top header holds status, menu, and the tug banner", func(t *testing.T) {
		_, h := wireframe(t)
		body := mustOK(t, h, "/")
		bodyAt := strings.Index(body, "<body>")
		main := strings.Index(body, "<main>")
		if bodyAt < 0 || main < 0 {
			t.Fatal("no body or main")
		}
		rest := strings.TrimSpace(body[bodyAt+len("<body>"):])
		if !strings.HasPrefix(rest, `<header class="home-head" id="home-head"`) {
			t.Fatalf("first region %q", rest[:min(120, len(rest))])
		}
		if strings.Index(body, `id="home-head"`) > main {
			t.Fatal("header is not above main")
		}
		statusAt := strings.Index(body, `<ol class="status" id="status"`)
		menuAt := strings.Index(body, `id="menu"`)
		bannerAt := strings.Index(body, `src="/static/tug-banner.jpg"`)
		lightsAt := strings.Index(body, `id="lights"`)
		if statusAt < 0 || menuAt < 0 || bannerAt < 0 || lightsAt < 0 || statusAt >= menuAt || menuAt >= bannerAt || bannerAt >= lightsAt {
			t.Fatal("status, menu, and tug banner are not above the lights")
		}
		if !strings.Contains(body, `href="/logs"`) || !strings.Contains(body, `href="/config"`) || !strings.Contains(body, `href="/probe"`) {
			t.Fatal("home menu links missing")
		}
		alertsAt := strings.Index(body, `class="status-alerts"`)
		if alertsAt < 0 || alertsAt >= menuAt {
			t.Fatal("menu is not below the alerts")
		}
		if !strings.Contains(body, `href="https://github.com/seanmcadam/barnacle"`) {
			t.Fatal("logo does not link to https://github.com/seanmcadam/barnacle")
		}
		if !strings.Contains(body, `class="tug-banner-link" href="https://github.com/seanmcadam/barnacle" target="_blank" rel="noopener noreferrer"`) {
			t.Fatal("logo link markup")
		}
		code, banner := get(t, h, "/static/tug-banner.jpg")
		if code != 200 || len(banner) < 100 || banner[0] != 0xff || banner[1] != 0xd8 {
			t.Fatalf("tug banner %d len %d", code, len(banner))
		}
		if strings.Count(body, `<ol class="status"`) != 1 {
			t.Fatalf("status lists %d", strings.Count(body, `<ol class="status"`))
		}
		ol := statusList(body)
		clock, err := timefmt.Format(wireNow(), time.UTC, timefmt.Hour24)
		if err != nil {
			t.Fatal(err)
		}
		for _, part := range []string{clock, "alerts 2", "storage persistent", "collectors ok"} {
			if !strings.Contains(ol, part) {
				t.Fatalf("status %q missing %q", ol, part)
			}
		}
		clockItem := between(ol, `<li class="status-clock">`, `</li>`)
		if clockItem == "" || strings.Contains(clockItem, "<a ") || strings.Contains(clockItem, `href="/alerts"`) {
			t.Fatalf("date and version still linked\n%s", ol)
		}
		if !strings.Contains(clockItem, clock) {
			t.Fatalf("clock text missing from unlinked status item\n%s", ol)
		}

		now := wireNow()
		twelve := newFixture(t, now)
		twelve.cfg.Clock = timefmt.Hour12
		twelve.cfg.StoragePath = "/data"
		twelve.target("router", "192.0.2.10")
		twelve.sample(t, "router", now, 0)
		body = mustOK(t, twelve.handler(t), "/")
		want, err := timefmt.Format(now, time.UTC, timefmt.Hour12)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(statusList(body), want) {
			t.Fatalf("12-hour clock missing %q\n%s", want, statusList(body))
		}

		stale := newFixture(t, now)
		stale.target("router", "192.0.2.10")
		body = mustOK(t, stale.handler(t), "/")
		if !strings.Contains(statusList(body), "collectors stale") || !strings.Contains(statusList(body), "storage ephemeral") {
			t.Fatalf("status %s", statusList(body))
		}
	})

	t.Run("home: the status line is a list, and an extra item stays on that line", func(t *testing.T) {
		f, _ := wireframe(t)
		f.extra = []StatusItem{{Class: "status-extra", Text: "later note"}}
		body := mustOK(t, f.handler(t), "/")
		if strings.Count(body, `<ol class="status"`) != 1 {
			t.Fatal("status line split")
		}
		ol := statusList(body)
		if !strings.Contains(ol, "later note") || !strings.Contains(ol, "alerts 2") || !strings.Contains(ol, ">..</a>") {
			t.Fatalf("status list %s", ol)
		}
		if strings.Index(ol, "later note") > strings.Index(ol, ">..</a>") {
			t.Fatal("extra item left the status line")
		}
		_, css := get(t, f.handler(t), "/static/barnacle.css")
		if !strings.Contains(css, "flex-wrap: nowrap") || !strings.Contains(css, "white-space: nowrap") {
			t.Fatalf("css does not keep the status line on one line:\n%s", css)
		}
	})

	t.Run("home: regions follow header, lights, uplink graph, bandwidth graph", func(t *testing.T) {
		now := wireNow()
		f := newFixture(t, now)
		f.cfg.StoragePath = "/data"
		f.target("router", "192.0.2.10")
		f.cfg.Targets[0].Display = config.DisplayGraph
		f.cfg.Targets[0].UplinkMetrics = []string{config.UplinkAvg, config.UplinkLoss}
		f.cfg.Targets[0].SNMP = &config.SNMP{
			Port: 161, Version: "2c", Community: "public", Timeout: "2s", Retries: 1,
			Interfaces: []config.Interface{{Name: "eth0", Metrics: []string{"in", "out"}}},
		}
		f.sample(t, "router", now, 0)
		body := mustOK(t, f.handler(t), "/")
		prev := -1
		for _, id := range []string{"status", "menu", "lights", "uplink-router", "bandwidth-router"} {
			i := strings.Index(body, `id="`+id+`"`)
			if i < 0 || i <= prev {
				t.Fatalf("region %s at %d after %d", id, i, prev)
			}
			prev = i
		}
		uplink := between(body, `id="uplink-router"`, `</section>`)
		bandwidth := between(body, `id="bandwidth-router"`, `</section>`)
		for _, section := range []string{uplink, bandwidth} {
			if strings.Contains(section, `class="series"`) {
				t.Fatalf("graph region %s", section)
			}
			if !strings.Contains(section, `class="region graph-card"`) || !strings.Contains(section, `class="graph-info"`) || !strings.Contains(section, `class="graph-plot"`) {
				t.Fatalf("compact graph card missing\n%s", section)
			}
			if strings.Contains(section, `<p class="range">`) {
				t.Fatalf("right-side range stayed\n%s", section)
			}
			if !strings.Contains(section, `class="disable-check home-graph-disable"`) {
				t.Fatalf("disable control missing\n%s", section)
			}
		}
		if !strings.Contains(uplink, "router uplink latency") || !strings.Contains(bandwidth, "router interface bandwidth") {
			t.Fatal("graph titles")
		}
		if !strings.Contains(uplink, `<p class="addr">192.0.2.10</p>`) || !strings.Contains(bandwidth, `<p class="addr">192.0.2.10</p>`) {
			t.Fatal("graph target address")
		}
		if !strings.Contains(uplink, `href="/?range=1d" class="on" aria-current="true"`) {
			t.Fatalf("default range is not highlighted\n%s", uplink)
		}
	})

	t.Run("home: a reachable target inside the latency bound is green", func(t *testing.T) {
		now := wireNow()
		f := newFixture(t, now)
		f.target("router", "192.0.2.10")
		f.cfg.Targets[0].Latency = &config.Threshold{Warn: 50, Critical: 200}
		f.sample(t, "router", now, 0)
		f.metric(t, "router", model.MetricPingRTTAvg, now, 12)
		body := mustOK(t, f.handler(t), "/")
		light := lightByName(body, "router")
		for _, part := range []string{`class="light light-green"`, `data-reason="up"`, ">green<", ">up<", `href="/device/192.0.2.10"`} {
			if !strings.Contains(light, part) {
				t.Fatalf("missing %q in %s", part, light)
			}
		}
	})

	t.Run("home: latency above warn is yellow; down is red; a missed ping below downAfter is yellow", func(t *testing.T) {
		now := wireNow()
		f := newFixture(t, now)
		for _, item := range []struct{ name, address string }{
			{"router", "192.0.2.10"},
			{"pi", "192.0.2.11"},
			{"disk", "192.0.2.13"},
			{"ap", "192.0.2.14"},
			{"cam", "192.0.2.12"},
			{"dns", "192.0.2.53"},
		} {
			f.target(item.name, item.address)
		}
		f.cfg.Targets[1].Latency = &config.Threshold{Warn: 50, Critical: 200}
		f.cfg.Targets[5].Latency = &config.Threshold{Warn: 50, Critical: 200}
		for _, name := range []string{"router", "pi", "ap", "cam", "dns"} {
			f.sample(t, name, now, 0)
		}
		f.metric(t, "pi", model.MetricPingRTTAvg, now, 80)
		f.metric(t, "dns", model.MetricPingRTTAvg, now, 250)
		f.sample(t, "disk", now, 1)
		f.outage(t, model.Outage{Target: "router", Start: now.Add(-3 * time.Hour), End: now.Add(-2 * time.Hour)})
		f.alert(t, model.Alert{Time: now.Add(-14 * time.Minute), Target: "pi", Name: "latency", State: model.StateWarn, Message: "latency 80.00 ms"})
		f.outage(t, model.Outage{Target: "ap", Start: now.Add(-15 * time.Minute), End: now.Add(-14 * time.Minute)})
		f.outage(t, model.Outage{Target: "ap", Start: now.Add(-10 * time.Minute), End: now.Add(-9 * time.Minute)})
		f.outage(t, model.Outage{Target: "cam", Start: now.Add(-3 * time.Minute)})
		f.alert(t, model.Alert{Time: now.Add(-5 * time.Minute), Target: "dns", Name: "latency", State: model.StateCritical, Message: "latency 250.00 ms"})

		body := mustOK(t, f.handler(t), "/")
		want := map[string][2]string{
			"router": {"green", "up"},
			"pi":     {"yellow", "latency 80 ms, warn 50 ms"},
			"disk":   {"yellow", "missed ping"},
			"ap":     {"yellow", "flapping"},
			"cam":    {"red", "down"},
			"dns":    {"yellow", "latency 250 ms, critical 200 ms"},
		}
		for name, pair := range want {
			light := lightByName(body, name)
			if !strings.Contains(light, "light-"+pair[0]) || !strings.Contains(light, pair[1]) {
				t.Fatalf("%s light %q", name, light)
			}
		}
		if strings.Contains(lightByName(body, "dns"), "light-red") {
			t.Fatal("latency critical painted red")
		}
		if !strings.Contains(statusList(body), "alerts 2") {
			t.Fatalf("open alerts %s", statusList(body))
		}

		only := newFixture(t, now)
		only.target("cam", "192.0.2.12")
		only.sample(t, "cam", now, 1)
		only.outage(t, model.Outage{Target: "cam", Start: now.Add(-3 * time.Minute)})
		body = mustOK(t, only.handler(t), "/")
		if !strings.Contains(body, `data-reason="down"`) || !strings.Contains(body, "light-red") {
			t.Fatalf("down light\n%s", body)
		}
		if !strings.Contains(statusList(body), "alerts 0") {
			t.Fatalf("down light without an alert changed the alert count\n%s", statusList(body))
		}
	})

	t.Run("home: the status bar, each graph region, and each tile link to a detail URL", func(t *testing.T) {
		_, h := wireframe(t)
		body := mustOK(t, h, "/")
		ol := statusList(body)
		if !strings.Contains(ol, `href="/status"`) {
			t.Fatalf("status %s", ol)
		}
		for _, href := range []string{"/device/192.0.2.10", "/device/192.0.2.11", "/device/192.0.2.12"} {
			if !strings.Contains(body, `href="`+href+`"`) {
				t.Fatalf("missing %s", href)
			}
		}
		for _, path := range []string{"/status", "/graph/uplink", "/graph/bandwidth", "/device/nas", "/device/192.0.2.12"} {
			code, page := get(t, h, path)
			if code != 200 {
				t.Fatalf("%s: %d\n%s", path, code, page)
			}
		}
		if code, page := get(t, h, "/graph/nope"); code != 404 {
			t.Fatalf("unknown graph %d %s", code, page)
		}
	})

	t.Run("home: a non-persistent /config shows on the status line", func(t *testing.T) {
		_, h := wireframe(t)
		ol := statusList(mustOK(t, h, "/"))
		if !strings.Contains(ol, "config not persistent") {
			t.Fatalf("status %s", ol)
		}
		f, _ := wireframe(t)
		f.persistent = true
		ol = statusList(mustOK(t, f.handler(t), "/"))
		if strings.Contains(ol, "config not persistent") {
			t.Fatalf("persistent config warned: %s", ol)
		}
	})

	t.Run("home: a target with no display mode is a light only", func(t *testing.T) {
		_, h := wireframe(t)
		body := mustOK(t, h, "/")
		light := lightByName(body, "router")
		if !strings.Contains(light, "router") || strings.Contains(body, `id="devices"`) {
			t.Fatalf("light %s", light)
		}
		if strings.Contains(body, `id="uplink-`) || strings.Contains(body, `id="bandwidth-`) {
			t.Fatalf("status targets drew home graphs\n%s", body)
		}
		for _, name := range []string{"router", "pi", "nas"} {
			if strings.Contains(body, name+" uplink latency") || strings.Contains(body, name+" interface bandwidth") {
				t.Fatalf("%s leaked into a graph\n%s", name, body)
			}
		}
	})
}

func TestTileAddress(t *testing.T) {
	now := wireNow()
	f := newFixture(t, now)
	f.resolve = func(context.Context, string) (string, error) {
		return "192.0.2.50", nil
	}
	f.target("router", "192.0.2.10")
	f.cfg.Targets = append(f.cfg.Targets, config.Target{Name: "", Address: "192.0.2.20", DownAfter: 1, UpAfter: 1})
	f.cfg.Targets = append(f.cfg.Targets, config.Target{Name: "gw", Address: "gateway.example", DownAfter: 1, UpAfter: 1})
	f.sample(t, "router", now, 0)
	f.sample(t, "gw", now, 0)
	body := mustOK(t, f.handler(t), "/")
	named := lightByName(body, "router")
	if !strings.Contains(named, ">router<") || !strings.Contains(named, ">192.0.2.10<") || !strings.Contains(named, `title="router 192.0.2.10"`) {
		t.Fatalf("named light\n%s", named)
	}
	if strings.Count(body, ">192.0.2.20<") != 1 || strings.Contains(body, `title="192.0.2.20 192.0.2.20"`) {
		t.Fatalf("unnamed tile repeated the address\n%s", body)
	}
	if !strings.Contains(body, `title="192.0.2.20"`) {
		t.Fatalf("unnamed title\n%s", body)
	}
	if !strings.Contains(body, ">gw<") || !strings.Contains(body, ">192.0.2.50<") || strings.Contains(body, "gateway.example") {
		t.Fatalf("resolved address\n%s", body)
	}
	long := "2001:db8:1:2:3:4:5:6"
	f.cfg.Targets[0].Address = long
	again := mustOK(t, f.handler(t), "/")
	if !strings.Contains(again, `class="addr"`) || !strings.Contains(again, `title="router `+long+`"`) {
		t.Fatalf("ipv6 title\n%s", again)
	}
}

func TestHomeReadsCanonicalIP(t *testing.T) {
	t.Run(`home: LatestSample uses {target="192.0.2.1"}`, func(t *testing.T) {
		now := wireNow()
		f := newFixture(t, now)
		f.target("gateway", "::ffff:192.0.2.1")
		f.sample(t, "gateway", now, 0)
		spy := &latestSpy{Store: f.store}
		f.store = spy
		body := mustOK(t, f.handler(t), "/")
		if !strings.Contains(body, ">gateway<") || !strings.Contains(body, ">192.0.2.1<") {
			t.Fatalf("tile\n%s", body)
		}
		if strings.Contains(body, "::ffff:192.0.2.1") || strings.Contains(body, `target="gateway"`) {
			t.Fatalf("page kept a non-canonical target\n%s", body)
		}
		var got []string
		for _, series := range spy.series {
			if series.Name != seriesUnreachable {
				continue
			}
			got = append(got, labelValue(series, model.LabelTarget))
		}
		if len(got) == 0 {
			t.Fatal("no ping LatestSample")
		}
		for _, target := range got {
			if target != "192.0.2.1" {
				t.Fatalf("LatestSample targets %q, want 192.0.2.1", got)
			}
		}
	})

	t.Run("home: a resolved hostname is read by its canonical IP", func(t *testing.T) {
		now := wireNow()
		f := newFixture(t, now)
		f.resolve = func(context.Context, string) (string, error) {
			return "::ffff:198.51.100.8", nil
		}
		f.target("gw", "gateway.example")
		f.sample(t, "gw", now, 0)
		spy := &latestSpy{Store: f.store}
		f.store = spy
		body := mustOK(t, f.handler(t), "/")
		if !strings.Contains(body, ">198.51.100.8<") || strings.Contains(body, "gateway.example") {
			t.Fatalf("address\n%s", body)
		}
		var got []string
		for _, series := range spy.series {
			if series.Name == seriesUnreachable {
				got = append(got, labelValue(series, model.LabelTarget))
			}
			if series.Name == model.MetricTargetIP {
				t.Fatal("home read target_ip")
			}
		}
		if len(got) == 0 {
			t.Fatal("no ping LatestSample")
		}
		for _, target := range got {
			if target != "198.51.100.8" {
				t.Fatalf("LatestSample targets %q", got)
			}
		}
	})
}

type latestSpy struct {
	storage.Store
	series []model.Series
}

func (s *latestSpy) LatestSample(ctx context.Context, series model.Series, end time.Time) (model.Sample, bool, error) {
	s.series = append(s.series, series)
	return s.Store.LatestSample(ctx, series, end)
}

func TestVersionInHeader(t *testing.T) {
	oldV, oldC := version.Version, version.Commit
	t.Cleanup(func() {
		version.Version = oldV
		version.Commit = oldC
	})
	version.Version = "v0.1.0"
	version.Commit = "995e0d0dcd3229cfa904baae391687325ed3f4b5"
	_, h := wireframe(t)
	for _, path := range []string{"/", "/status", "/logs"} {
		body := mustOK(t, h, path)
		ol := statusList(body)
		if !strings.Contains(ol, "2026 12 10 (Thu) 17:16:05  v0.1.0") {
			t.Fatalf("%s header\n%s", path, ol)
		}
		clockItem := between(ol, `<li class="status-clock">`, `</li>`)
		if strings.Contains(clockItem, "<a ") || strings.Contains(clockItem, `href="/alerts"`) {
			t.Fatalf("%s date and version still linked\n%s", path, ol)
		}
	}
	version.Version = "dev"
	body := mustOK(t, h, "/")
	if !strings.Contains(statusList(body), "dev (995e0d0)") {
		t.Fatalf("dev header\n%s", statusList(body))
	}
}

func TestHomeGolden(t *testing.T) {
	_, h := wireframe(t)
	body := mustOK(t, h, "/")
	testutil.Golden(t, filepath.Join("testdata", "home.html"), []byte(stableCSRF(body)))
}

func TestRecoveredAlertIsGreen(t *testing.T) {
	now := wireNow()
	f := newFixture(t, now)
	f.target("pi", "192.0.2.11")
	f.sample(t, "pi", now, 0)
	f.alert(t, model.Alert{Time: now.Add(-time.Hour), Target: "pi", Name: "latency", State: model.StateWarn, Message: "latency 80.00 ms"})
	f.alert(t, model.Alert{Time: now.Add(-time.Minute), Target: "pi", Name: "latency", State: model.StateRecovered, Message: "latency recovered"})
	body := mustOK(t, f.handler(t), "/")
	if !strings.Contains(body, `data-reason="up"`) || strings.Contains(body, `data-reason="warn"`) {
		t.Fatalf("recovery did not clear the light\n%s", body)
	}
	status := mustOK(t, f.handler(t), "/status")
	if !strings.Contains(status, "latency recovered") {
		t.Fatal("recovery missing from status history")
	}
	if !strings.Contains(statusList(body), "alerts 0") {
		t.Fatalf("recovered alert still counted\n%s", statusList(body))
	}
}

func TestOpenAlertCount(t *testing.T) {
	now := wireNow()

	t.Run("home: two open warn alerts on one target and no other off-green tile count as alerts 2", func(t *testing.T) {
		f := newFixture(t, now)
		f.target("pi", "192.0.2.11")
		f.target("router", "192.0.2.10")
		f.sample(t, "pi", now, 0)
		f.sample(t, "router", now, 0)
		f.alert(t, model.Alert{Time: now.Add(-10 * time.Minute), Target: "pi", Name: "latency", State: model.StateWarn, Message: "latency"})
		f.alert(t, model.Alert{Time: now.Add(-8 * time.Minute), Target: "pi", Name: "loss", State: model.StateWarn, Message: "loss"})
		f.alert(t, model.Alert{Time: now.Add(-6 * time.Minute), Target: "pi", Name: "disk", State: model.StateWarn, Message: "disk"})
		f.alert(t, model.Alert{Time: now.Add(-time.Minute), Target: "pi", Name: "disk", State: model.StateRecovered, Message: "disk recovered"})
		body := mustOK(t, f.handler(t), "/")
		if strings.Contains(body, "light-red") {
			t.Fatalf("lights\n%s", body)
		}
		if !strings.Contains(statusList(body), "alerts 2") {
			t.Fatalf("status %s", statusList(body))
		}
	})

	t.Run("home: a degraded tile with zero open alerts counts as alerts 0", func(t *testing.T) {
		f := newFixture(t, now)
		f.target("disk", "192.0.2.15")
		f.sample(t, "disk", now, 1)
		body := mustOK(t, f.handler(t), "/")
		if !strings.Contains(body, `data-reason="degraded"`) || !strings.Contains(body, "light-yellow") {
			t.Fatalf("degraded light\n%s", body)
		}
		if !strings.Contains(statusList(body), "alerts 0") {
			t.Fatalf("status %s", statusList(body))
		}
	})
}

func TestHomeUpstream(t *testing.T) {
	now := wireNow()

	t.Run("home: a gated downstream device follows the accepted traffic-light rule", func(t *testing.T) {
		f := newFixture(t, now)
		f.target("gateway", "192.0.2.1")
		f.target("switch", "192.0.2.2")
		f.target("camera", "192.0.2.3")
		f.cfg.Targets[1].DependsOn = "192.0.2.1"
		f.cfg.Targets[2].DependsOn = "192.0.2.2"
		f.sample(t, "gateway", now, 0)
		f.outage(t, model.Outage{Target: "gateway", Start: now.Add(-3 * time.Minute)})
		f.outage(t, model.Outage{Target: "camera", Start: now.Add(-time.Hour)})

		body := mustOK(t, f.handler(t), "/")
		if strings.Count(body, "light-red") != 1 || strings.Count(body, `data-reason="upstream"`) != 2 {
			t.Fatalf("lights\n%s", body)
		}
		for _, name := range []string{"switch", "camera"} {
			light := lightByName(body, name)
			if !strings.Contains(light, "light-gated") || !strings.Contains(light, `data-reason="upstream"`) || !strings.Contains(light, "upstream down for 3m") {
				t.Fatalf("%s light %s", name, light)
			}
		}
		gw := lightByName(body, "gateway")
		if !strings.Contains(gw, "light-red") || !strings.Contains(gw, `data-reason="down"`) {
			t.Fatalf("gateway %s", gw)
		}
		if !strings.Contains(statusList(body), "collectors ok") {
			t.Fatalf("status %s", statusList(body))
		}
		_, css := get(t, f.handler(t), "/static/barnacle.css")
		if !strings.Contains(css, "a.light-gated") {
			t.Fatal("gated light has no color")
		}
		page := mustOK(t, f.handler(t), "/device/camera")
		if !strings.Contains(page, "upstream down for 3m") {
			t.Fatalf("device page\n%s", page)
		}

		own := newFixture(t, now)
		own.target("gateway", "192.0.2.1")
		own.target("camera", "192.0.2.3")
		own.cfg.Targets[1].DependsOn = "192.0.2.1"
		own.sample(t, "gateway", now, 0)
		own.sample(t, "camera", now, 0)
		own.outage(t, model.Outage{Target: "camera", Start: now.Add(-2 * time.Minute)})
		body = mustOK(t, own.handler(t), "/")
		cam := lightByName(body, "camera")
		if !strings.Contains(cam, "light-red") || !strings.Contains(cam, `data-reason="down"`) || strings.Contains(body, `data-reason="upstream"`) {
			t.Fatalf("own outage\n%s", body)
		}

		back := newFixture(t, now)
		back.target("gateway", "192.0.2.1")
		back.target("camera", "192.0.2.3")
		back.cfg.Targets[1].DependsOn = "192.0.2.1"
		back.sample(t, "gateway", now, 0)
		back.sample(t, "camera", now, 0)
		back.outage(t, model.Outage{Target: "gateway", Start: now.Add(-5 * time.Minute), End: now.Add(-time.Minute)})
		body = mustOK(t, back.handler(t), "/")
		cam = lightByName(body, "camera")
		if !strings.Contains(cam, "light-green") || !strings.Contains(cam, `data-reason="up"`) || strings.Contains(body, "light-gated") {
			t.Fatalf("recovered parent\n%s", body)
		}
	})
}

func TestHomeLights(t *testing.T) {
	now := wireNow()

	t.Run("home: latency above the warn threshold is yellow", func(t *testing.T) {
		f := newFixture(t, now)
		f.target("pi", "192.0.2.11")
		f.cfg.Targets[0].Latency = &config.Threshold{Warn: 50, Critical: 200}
		f.sample(t, "pi", now, 0)
		f.metric(t, "pi", model.MetricPingRTTAvg, now, 84)
		light := lightByName(mustOK(t, f.handler(t), "/"), "pi")
		if !strings.Contains(light, "light-yellow") || !strings.Contains(light, "latency 84 ms, warn 50 ms") {
			t.Fatalf("light %s", light)
		}
	})

	t.Run("home: no threshold set, latency never turns the light yellow", func(t *testing.T) {
		f := newFixture(t, now)
		f.target("pi", "192.0.2.11")
		f.sample(t, "pi", now, 0)
		f.metric(t, "pi", model.MetricPingRTTAvg, now, 250)
		light := lightByName(mustOK(t, f.handler(t), "/"), "pi")
		if !strings.Contains(light, "light-green") || strings.Contains(light, "latency") {
			t.Fatalf("light %s", light)
		}
	})

	t.Run("home: an unreachable target is red", func(t *testing.T) {
		f := newFixture(t, now)
		f.target("nas", "192.0.2.12")
		f.sample(t, "nas", now, 1)
		f.outage(t, model.Outage{Target: "nas", Start: now.Add(-3 * time.Minute)})
		light := lightByName(mustOK(t, f.handler(t), "/"), "nas")
		if !strings.Contains(light, "light-red") || !strings.Contains(light, ">down<") {
			t.Fatalf("light %s", light)
		}
	})

	t.Run("home: the tile label is the display name, and the link uses the IP", func(t *testing.T) {
		f := newFixture(t, now)
		f.target("gateway", "192.0.2.1")
		f.sample(t, "gateway", now, 0)
		body := mustOK(t, f.handler(t), "/")
		light := lightByName(body, "gateway")
		if !strings.Contains(light, `href="/device/192.0.2.1"`) || !strings.Contains(light, ">gateway<") {
			t.Fatalf("light %s", light)
		}
		if code, page := get(t, f.handler(t), "/device/gateway"); code != 200 {
			t.Fatalf("named url %d %s", code, page)
		}
		if code, page := get(t, f.handler(t), "/device/192.0.2.1"); code != 200 {
			t.Fatalf("ip url %d %s", code, page)
		}
	})

	t.Run("home: a failing web check on a reachable target is yellow", func(t *testing.T) {
		f := newFixture(t, now)
		f.target("gw", "192.0.2.1")
		f.cfg.Targets[0].Checks = []config.Check{{Name: "admin", Kind: config.KindHTTP, URL: "http://192.0.2.1/admin"}}
		f.sample(t, "gw", now, 0)
		f.checkMetric(t, "gw", "admin", model.MetricHTTPOK, now, 0)
		light := lightByName(mustOK(t, f.handler(t), "/"), "gw")
		if !strings.Contains(light, "light-yellow") || !strings.Contains(light, "admin http failing") {
			t.Fatalf("light %s", light)
		}
		if strings.Count(mustOK(t, f.handler(t), "/"), `class="light `) != 1 {
			t.Fatal("nested check rendered a second light")
		}
	})

	t.Run("home: a failing DNS check on a reachable target is yellow", func(t *testing.T) {
		f := newFixture(t, now)
		f.target("gw", "192.0.2.1")
		f.cfg.Targets[0].Checks = []config.Check{{Name: "resolver", Kind: config.KindDNS, Server: "192.0.2.1", Query: "example.com"}}
		f.sample(t, "gw", now, 0)
		f.checkMetric(t, "gw", "resolver", model.MetricDNSOK, now, 0)
		light := lightByName(mustOK(t, f.handler(t), "/"), "gw")
		if !strings.Contains(light, "light-yellow") || !strings.Contains(light, "resolver dns failing") {
			t.Fatalf("light %s", light)
		}
	})

	t.Run("home: a failing SNMP check on a reachable target is yellow", func(t *testing.T) {
		f := newFixture(t, now)
		f.target("switch", "192.0.2.2")
		f.cfg.Targets[0].SNMP = &config.SNMP{Interfaces: []config.Interface{{Name: "eth0"}}}
		f.sample(t, "switch", now, 0)
		err := f.store.AppendSamples(t.Context(), []model.Sample{{
			Series: model.Series{Name: model.MetricSNMPOK, Labels: []model.Label{
				{Name: model.LabelTarget, Value: "192.0.2.2"},
				{Name: model.LabelInterface, Value: "eth0"},
			}},
			Time:  now,
			Value: 0,
		}})
		if err != nil {
			t.Fatal(err)
		}
		light := lightByName(mustOK(t, f.handler(t), "/"), "switch")
		if !strings.Contains(light, "light-yellow") || !strings.Contains(light, "SNMP is not answering") {
			t.Fatalf("light %s", light)
		}
	})

	t.Run("home: gated stays neutral with the upstream reason", func(t *testing.T) {
		f := newFixture(t, now)
		f.target("gateway", "192.0.2.1")
		f.target("camera", "192.0.2.3")
		f.cfg.Targets[1].DependsOn = "192.0.2.1"
		f.sample(t, "gateway", now, 1)
		f.outage(t, model.Outage{Target: "gateway", Start: now.Add(-3 * time.Minute)})
		light := lightByName(mustOK(t, f.handler(t), "/"), "camera")
		if !strings.Contains(light, "light-gated") || !strings.Contains(light, "upstream down for 3m") || strings.Contains(light, "light-red") {
			t.Fatalf("light %s", light)
		}
	})

	t.Run("home: no data or stale is never green", func(t *testing.T) {
		f := newFixture(t, now)
		f.target("nas", "192.0.2.12")
		body := mustOK(t, f.handler(t), "/")
		light := lightByName(body, "nas")
		if !strings.Contains(light, "light-unknown") || !strings.Contains(light, "no data") || strings.Contains(light, "light-green") {
			t.Fatalf("no data %s", light)
		}
		f.sample(t, "nas", now.Add(-10*time.Minute), 0)
		light = lightByName(mustOK(t, f.handler(t), "/"), "nas")
		if !strings.Contains(light, "light-unknown") || !strings.Contains(light, "stale") || strings.Contains(light, "light-green") {
			t.Fatalf("stale %s", light)
		}
	})

	t.Run("home: a check-only entry uses its checks", func(t *testing.T) {
		off := false
		f := newFixture(t, now)
		f.cfg.Targets = append(f.cfg.Targets, config.Target{
			Name: "wiki", Address: "192.0.2.80", Ping: &off, DownAfter: 1, UpAfter: 1,
			Checks: []config.Check{
				{Name: "admin", Kind: config.KindHTTP, URL: "http://192.0.2.80/admin"},
				{Name: "docs", Kind: config.KindHTTP, URL: "http://192.0.2.80/docs"},
			},
		})
		f.checkMetric(t, "wiki", "admin", model.MetricHTTPOK, now, 1)
		f.checkMetric(t, "wiki", "docs", model.MetricHTTPOK, now, 1)
		light := lightByName(mustOK(t, f.handler(t), "/"), "wiki")
		if !strings.Contains(light, "light-green") {
			t.Fatalf("all pass %s", light)
		}
		f.cfg.Targets[0].Checks = append(f.cfg.Targets[0].Checks, config.Check{Name: "lookup", Kind: config.KindDNS, Server: "192.0.2.80", Query: "example.com"})
		f.checkMetric(t, "wiki", "lookup", model.MetricDNSOK, now, 0)
		light = lightByName(mustOK(t, f.handler(t), "/"), "wiki")
		if !strings.Contains(light, "light-yellow") || !strings.Contains(light, "lookup dns failing") {
			t.Fatalf("some fail %s", light)
		}
		f.checkMetric(t, "wiki", "admin", model.MetricHTTPOK, now, 0)
		f.checkMetric(t, "wiki", "docs", model.MetricHTTPOK, now, 0)
		light = lightByName(mustOK(t, f.handler(t), "/"), "wiki")
		if !strings.Contains(light, "light-red") {
			t.Fatalf("all fail %s", light)
		}
	})

	t.Run("home: unnamed entries use the address", func(t *testing.T) {
		f := newFixture(t, now)
		f.cfg.Targets = append(f.cfg.Targets, config.Target{Address: "192.0.2.20", DownAfter: 1, UpAfter: 1})
		f.sample(t, "192.0.2.20", now, 0)
		body := mustOK(t, f.handler(t), "/")
		if strings.Count(body, ">192.0.2.20<") != 1 || !strings.Contains(body, `title="192.0.2.20"`) {
			t.Fatalf("unnamed\n%s", body)
		}
	})

	t.Run("home: an unnamed check-only entry uses its single check name", func(t *testing.T) {
		off := false
		f := newFixture(t, now)
		f.cfg.Targets = append(f.cfg.Targets, config.Target{
			Address: "192.0.2.53", Ping: &off, DownAfter: 1, UpAfter: 1,
			Checks: []config.Check{{Name: "resolver", Kind: config.KindDNS, Server: "192.0.2.53", Query: "example.com"}},
		})
		f.checkMetric(t, "192.0.2.53", "resolver", model.MetricDNSOK, now, 1)
		light := lightByName(mustOK(t, f.handler(t), "/"), "resolver")
		if !strings.Contains(light, ">resolver<") || !strings.Contains(light, ">192.0.2.53<") {
			t.Fatalf("check-only label %s", light)
		}
	})

	t.Run("home: a target below its downAfter count is not red", func(t *testing.T) {
		f := newFixture(t, now)
		f.target("cam", "192.0.2.12")
		f.cfg.Targets[0].DownAfter = 3
		f.sample(t, "cam", now, 1)
		light := lightByName(mustOK(t, f.handler(t), "/"), "cam")
		if strings.Contains(light, "light-red") || !strings.Contains(light, "light-yellow") || !strings.Contains(light, "missed ping") {
			t.Fatalf("light %s", light)
		}
	})

	t.Run("home: host stats stay tiles below the lights", func(t *testing.T) {
		f := newFixture(t, now)
		f.cfg.Host.Enabled = true
		f.target("router", "192.0.2.10")
		f.sample(t, "router", now, 0)
		f.metric(t, "host", model.MetricProbeFail, now, 0)
		body := mustOK(t, f.handler(t), "/")
		if strings.Index(body, `id="devices"`) < strings.Index(body, `id="lights"`) {
			t.Fatal("host tiles are not below the lights")
		}
		if !strings.Contains(body, `href="/device/host"`) || strings.Count(body, `class="light `) != 1 {
			t.Fatalf("host tile\n%s", body)
		}
		if !strings.Contains(body, `<h2>Barnacle Host and Starlink(s)</h2>`) {
			t.Fatalf("host heading\n%s", body)
		}
	})

	t.Run("home: about 40 lights stay in config order", func(t *testing.T) {
		f := newFixture(t, now)
		for i := 1; i <= 40; i++ {
			name := "n" + itoa(i)
			addr := "192.0.2." + itoa(i)
			if i > 254 {
				break
			}
			f.target(name, addr)
			f.sample(t, name, now, 0)
		}
		body := mustOK(t, f.handler(t), "/")
		if strings.Count(body, `class="light `) != 40 {
			t.Fatalf("lights %d", strings.Count(body, `class="light `))
		}
		if strings.Index(body, ">n1<") > strings.Index(body, ">n2<") || strings.Index(body, ">n39<") > strings.Index(body, ">n40<") {
			t.Fatal("lights left config order")
		}
	})

	t.Run("home: rendering a hostname target does not block on DNS", func(t *testing.T) {
		f := newFixture(t, now)
		started := make(chan struct{})
		f.resolve = func(ctx context.Context, address string) (string, error) {
			close(started)
			select {
			case <-ctx.Done():
				return "", ctx.Err()
			case <-time.After(3 * time.Second):
				return "192.0.2.50", nil
			}
		}
		f.cfg.Targets = append(f.cfg.Targets, config.Target{Name: "gw", Address: "gateway.example", DownAfter: 1, UpAfter: 1})
		loc, err := timefmt.LoadZone(f.cfg.Timezone)
		if err != nil {
			t.Fatal(err)
		}
		srv, err := New(Options{Store: f.store, Config: f.cfg, Clock: f.clk, Location: loc, Auth: f.authn, Resolve: f.resolve})
		if err != nil {
			t.Fatal(err)
		}
		begin := time.Now()
		body := mustOK(t, srv.Handler(), "/")
		if time.Since(begin) > time.Second {
			t.Fatalf("homepage waited on DNS for %s", time.Since(begin))
		}
		if !strings.Contains(body, ">gw<") || !strings.Contains(body, "gateway.example") {
			t.Fatalf("hostname light\n%s", body)
		}
	})
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [12]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
