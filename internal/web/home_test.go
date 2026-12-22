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
	t.Run("home: the first region is one status line with the 8.5 clock, alert count, storage mode, and collector health", func(t *testing.T) {
		_, h := wireframe(t)
		body := mustOK(t, h, "/")
		main := strings.Index(body, "<main>")
		if main < 0 {
			t.Fatal("no main")
		}
		rest := strings.TrimSpace(body[main+len("<main>"):])
		if !strings.HasPrefix(rest, `<ol class="status" id="status"`) {
			t.Fatalf("first region %q", rest[:min(120, len(rest))])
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

	t.Run("home: regions follow status bar, uplink graph, bandwidth graph, bingo board", func(t *testing.T) {
		_, h := wireframe(t)
		body := mustOK(t, h, "/")
		prev := -1
		for _, id := range []string{"status", "uplink", "bandwidth", "devices"} {
			i := strings.Index(body, `id="`+id+`"`)
			if i < 0 || i <= prev {
				t.Fatalf("region %s at %d after %d", id, i, prev)
			}
			prev = i
		}
		uplink := between(body, `id="uplink"`, `</section>`)
		bandwidth := between(body, `id="bandwidth"`, `</section>`)
		for _, section := range []string{uplink, bandwidth} {
			if !strings.Contains(section, "No series yet.") || strings.Contains(section, "<svg") || strings.Contains(section, `class="series"`) {
				t.Fatalf("graph region %s", section)
			}
		}
		if !strings.Contains(uplink, "Uplink latency") || !strings.Contains(bandwidth, "Interface bandwidth") {
			t.Fatal("graph titles")
		}
	})

	t.Run("home: an up device inside both thresholds is a green tile with name and time in state", func(t *testing.T) {
		now := wireNow()
		f := newFixture(t, now)
		f.target("router", "192.0.2.10")
		f.sample(t, "router", now, 0)
		f.outage(t, model.Outage{
			Target: "router",
			Start:  now.Add(-2*time.Hour - time.Minute),
			End:    now.Add(-2 * time.Hour),
		})
		body := mustOK(t, f.handler(t), "/")
		tile := between(body, `data-reason="up"`, `</a>`)
		for _, part := range []string{`class="tile tile-green"`, "router", "up for 2h", `data-mode="status"`} {
			if !strings.Contains(body, part) {
				t.Fatalf("missing %q\n%s", part, body)
			}
		}
		if !strings.Contains(tile, "router") || !strings.Contains(tile, "up for 2h") {
			t.Fatalf("tile %s", tile)
		}
	})

	t.Run("home: warn, degraded, or flapping is a yellow tile; down or critical is a red tile", func(t *testing.T) {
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
		for _, name := range []string{"router", "pi", "ap", "cam", "dns"} {
			f.sample(t, name, now, 0)
		}
		f.sample(t, "disk", now.Add(-time.Minute), 1)
		f.outage(t, model.Outage{Target: "router", Start: now.Add(-3 * time.Hour), End: now.Add(-2 * time.Hour)})
		f.alert(t, model.Alert{Time: now.Add(-14 * time.Minute), Target: "pi", Name: "latency", State: model.StateWarn, Message: "latency 80.00 ms"})
		f.outage(t, model.Outage{Target: "ap", Start: now.Add(-15 * time.Minute), End: now.Add(-14 * time.Minute)})
		f.outage(t, model.Outage{Target: "ap", Start: now.Add(-10 * time.Minute), End: now.Add(-9 * time.Minute)})
		f.outage(t, model.Outage{Target: "cam", Start: now.Add(-3 * time.Minute)})
		f.alert(t, model.Alert{Time: now.Add(-5 * time.Minute), Target: "dns", Name: "latency", State: model.StateCritical, Message: "latency 250.00 ms"})

		body := mustOK(t, f.handler(t), "/")
		checks := []struct {
			reason string
			tone   string
			since  string
		}{
			{reason: "up", tone: "green", since: "up for 2h"},
			{reason: "warn", tone: "yellow", since: "warn for 14m"},
			{reason: "degraded", tone: "yellow", since: "degraded for 1m"},
			{reason: "flapping", tone: "yellow", since: "flapping for 15m"},
			{reason: "down", tone: "red", since: "down for 3m"},
			{reason: "critical", tone: "red", since: "critical for 5m"},
		}
		for _, check := range checks {
			tile := tileByReason(body, check.reason)
			if tile == "" || !strings.Contains(tile, "tile-"+check.tone) || !strings.Contains(tile, check.since) {
				t.Fatalf("%s tile %q", check.reason, tile)
			}
		}
		if !strings.Contains(statusList(body), "alerts 2") {
			t.Fatalf("open alerts %s", statusList(body))
		}

		only := newFixture(t, now)
		only.target("cam", "192.0.2.12")
		only.sample(t, "cam", now, 1)
		only.outage(t, model.Outage{Target: "cam", Start: now.Add(-3 * time.Minute)})
		body = mustOK(t, only.handler(t), "/")
		if !strings.Contains(body, `data-reason="down"`) || !strings.Contains(body, "tile-red") {
			t.Fatalf("down tile\n%s", body)
		}
		if !strings.Contains(statusList(body), "alerts 0") {
			t.Fatalf("down tile without an alert changed the alert count\n%s", statusList(body))
		}
	})

	t.Run("home: the status bar, each graph region, and each tile link to a detail URL", func(t *testing.T) {
		_, h := wireframe(t)
		body := mustOK(t, h, "/")
		ol := statusList(body)
		if !strings.Contains(ol, `href="/status"`) {
			t.Fatalf("status %s", ol)
		}
		for _, href := range []string{"/graph/uplink", "/graph/bandwidth", "/device/router", "/device/pi", "/device/nas"} {
			if !strings.Contains(body, `href="`+href+`"`) {
				t.Fatalf("missing %s", href)
			}
		}
		for _, path := range []string{"/status", "/graph/uplink", "/graph/bandwidth", "/device/nas"} {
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

	t.Run("home: a device with no display mode is a tile only (Status)", func(t *testing.T) {
		_, h := wireframe(t)
		body := mustOK(t, h, "/")
		tile := between(body, `href="/device/router"`, `</a>`)
		if !strings.Contains(tile, `data-mode="status"`) || !strings.Contains(tile, ">Status<") || !strings.Contains(tile, "router") {
			t.Fatalf("tile %s", tile)
		}
		uplink := between(body, `id="uplink"`, `</section>`)
		bandwidth := between(body, `id="bandwidth"`, `</section>`)
		for _, name := range []string{"router", "pi", "nas"} {
			if strings.Contains(uplink, name) || strings.Contains(bandwidth, name) {
				t.Fatalf("%s leaked into a graph\n%s\n%s", name, uplink, bandwidth)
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
	named := tileByReason(body, "up")
	if !strings.Contains(named, ">router<") || !strings.Contains(named, ">192.0.2.10<") || !strings.Contains(named, `title="router 192.0.2.10"`) {
		t.Fatalf("named tile\n%s", named)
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
		if len(got) != 1 || got[0] != "192.0.2.1" {
			t.Fatalf("LatestSample targets %q, want [192.0.2.1]", got)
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
		if len(got) != 1 || got[0] != "198.51.100.8" {
			t.Fatalf("LatestSample targets %q", got)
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
		t.Fatalf("recovery did not clear the tile\n%s", body)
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
		if strings.Count(body, "tile-yellow") != 1 || strings.Contains(body, "tile-red") {
			t.Fatalf("tiles\n%s", body)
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
		if !strings.Contains(body, `data-reason="degraded"`) || !strings.Contains(body, "tile-yellow") {
			t.Fatalf("degraded tile\n%s", body)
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
		if strings.Count(body, "tile-red") != 1 || strings.Count(body, `data-reason="upstream"`) != 2 {
			t.Fatalf("tiles\n%s", body)
		}
		for _, name := range []string{"switch", "camera"} {
			tile := tileByName(body, name)
			if !strings.Contains(tile, "tile-gated") || !strings.Contains(tile, `data-reason="upstream"`) || !strings.Contains(tile, "upstream down for 3m") {
				t.Fatalf("%s tile %s", name, tile)
			}
		}
		gw := tileByName(body, "gateway")
		if !strings.Contains(gw, "tile-red") || !strings.Contains(gw, `data-reason="down"`) {
			t.Fatalf("gateway %s", gw)
		}
		if !strings.Contains(statusList(body), "collectors ok") {
			t.Fatalf("status %s", statusList(body))
		}
		_, css := get(t, f.handler(t), "/static/barnacle.css")
		if !strings.Contains(css, "a.tile-gated") {
			t.Fatal("gated tile has no color")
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
		cam := tileByName(body, "camera")
		if !strings.Contains(cam, "tile-red") || !strings.Contains(cam, `data-reason="down"`) || strings.Contains(body, `data-reason="upstream"`) {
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
		cam = tileByName(body, "camera")
		if !strings.Contains(cam, "tile-green") || !strings.Contains(cam, `data-reason="up"`) || strings.Contains(body, "tile-gated") {
			t.Fatalf("recovered parent\n%s", body)
		}
	})
}
