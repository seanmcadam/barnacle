// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package web

import (
	"html"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestRangeHref(t *testing.T) {
	t.Run("range: a global href drops per-graph overrides", func(t *testing.T) {
		got := rangeHref("/", "", "7d", nil)
		if got != "/?range=7d" {
			t.Fatalf("global %s", got)
		}
		got = rangeHref("/", "interfaces", "6h", nil)
		if got != "/?group=interfaces&range=6h" {
			t.Fatalf("group %s", got)
		}
	})

	t.Run("range: a per-graph href keeps the other boxes", func(t *testing.T) {
		overrides := map[string]string{"uplink-gw": "7d", "bandwidth-router": "30d"}
		got := rangeHref("/", "", "1d", withGraphRange(overrides, "uplink-gw", "6h", "1d"))
		if !strings.Contains(got, "range=1d") || !strings.Contains(got, "r.uplink-gw=6h") || !strings.Contains(got, "r.bandwidth-router=30d") {
			t.Fatalf("kept others %s", got)
		}
		cleared := rangeHref("/", "", "1d", withGraphRange(overrides, "uplink-gw", "1d", "1d"))
		if strings.Contains(cleared, "r.uplink-gw=") || !strings.Contains(cleared, "r.bandwidth-router=30d") {
			t.Fatalf("matching global still stored %s", cleared)
		}
	})
}

func TestHomeIndependentRanges(t *testing.T) {
	now := time.Date(2026, 12, 10, 17, 16, 5, 0, time.UTC)

	t.Run("home: the global selector sets every graph and a card selector changes only that graph", func(t *testing.T) {
		f := graphFixture(t, now)
		h := f.handler(t)
		home := mustOK(t, h, "/")
		if !strings.Contains(home, `id="home-ranges"`) || !strings.Contains(home, `aria-label="All graphs time range"`) {
			t.Fatalf("missing global selector\n%s", home)
		}
		global := between(home, `id="home-ranges"`, `</nav>`)
		if !strings.Contains(global, `href="/?range=7d"`) || !strings.Contains(global, `href="/?range=1d"`) {
			t.Fatalf("global choices\n%s", global)
		}

		over := mustOK(t, h, "/?range=1d&r.uplink-gw=7d")
		uplink := between(over, `id="uplink-gw"`, `</section>`)
		bandwidth := between(over, `id="bandwidth-router"`, `</section>`)
		if !strings.Contains(over, `id="uplink-gw"`) || attrAfter(over, `id="uplink-gw"`, "data-range") != "7d" {
			t.Fatalf("uplink override\n%s", uplink)
		}
		if attrAfter(over, `id="bandwidth-router"`, "data-range") != "1d" {
			t.Fatalf("bandwidth reset\n%s", bandwidth)
		}
		if !strings.Contains(uplink, `class="on"`) || !strings.Contains(uplink, ">7d<") {
			t.Fatalf("uplink picker\n%s", uplink)
		}
		if !strings.Contains(html.UnescapeString(uplink), `"range":"7d"`) {
			t.Fatalf("uplink chart range\n%s", uplink)
		}
		if !strings.Contains(html.UnescapeString(bandwidth), `"range":"1d"`) {
			t.Fatalf("bandwidth chart range\n%s", bandwidth)
		}
		plainUp := html.UnescapeString(uplink)
		if !strings.Contains(plainUp, "r.uplink-gw=6h") || strings.Contains(plainUp, "r.bandwidth-router=") {
			t.Fatalf("uplink 6h link should not rewrite the other graph\n%s", uplink)
		}
		plainBw := html.UnescapeString(bandwidth)
		if !strings.Contains(plainBw, "r.bandwidth-router=6h") || !strings.Contains(plainBw, "r.uplink-gw=7d") {
			t.Fatalf("bandwidth link dropped the uplink override\n%s", bandwidth)
		}

		all := mustOK(t, h, "/?range=30d")
		if attrAfter(all, `id="uplink-gw"`, "data-range") != "30d" || attrAfter(all, `id="bandwidth-router"`, "data-range") != "30d" {
			t.Fatalf("global 30d\n%s", all)
		}
		if strings.Contains(between(all, `id="home-ranges"`, `</nav>`), "r.uplink-gw=") {
			t.Fatalf("global href kept an override\n%s", between(all, `id="home-ranges"`, `</nav>`))
		}

		again := mustOK(t, h, "/?range=30d&r.bandwidth-router=6h")
		if attrAfter(again, `id="uplink-gw"`, "data-range") != "30d" || attrAfter(again, `id="bandwidth-router"`, "data-range") != "6h" {
			t.Fatalf("independent after global\n%s", again)
		}
		if !strings.Contains(html.UnescapeString(between(again, `id="bandwidth-router"`, `</section>`)), `"range":"6h"`) {
			t.Fatalf("bandwidth 6h chart\n%s", between(again, `id="bandwidth-router"`, `</section>`))
		}
	})

	t.Run("home: a bad per-graph range falls back to the page range", func(t *testing.T) {
		f := graphFixture(t, now)
		body := mustOK(t, f.handler(t), "/?range=7d&r.uplink-gw=2h")
		if attrAfter(body, `id="uplink-gw"`, "data-range") != "7d" {
			t.Fatalf("bad override kept\n%s", body)
		}
	})

	t.Run("home: grafana iframes follow each graph's own range", func(t *testing.T) {
		f := graphFixture(t, now)
		h := f.handlerAt(t, saveConfig(t, f.cfg), readyProbe{})
		req := httptest.NewRequest(http.MethodGet, "/?range=1d&r.uplink-gw=6h", nil)
		req.AddCookie(&http.Cookie{Name: rendererCookie, Value: "grafana"})
		body := mustOKReq(t, h, req)
		uplink := between(body, `id="uplink-gw"`, `</section>`)
		bandwidth := between(body, `id="bandwidth-router"`, `</section>`)
		if !strings.Contains(uplink, "from=now-6h") || !strings.Contains(uplink, `data-range="6h"`) {
			t.Fatalf("grafana uplink\n%s", uplink)
		}
		if !strings.Contains(bandwidth, "from=now-1d") || !strings.Contains(bandwidth, `data-range="1d"`) {
			t.Fatalf("grafana bandwidth\n%s", bandwidth)
		}
	})
}

func TestHomeGroupIndependentRanges(t *testing.T) {
	now := time.Date(2026, 12, 10, 17, 16, 5, 0, time.UTC)

	t.Run("home: grouped graphs keep a page selector and change one panel on its own", func(t *testing.T) {
		f := homeGraphFixture(t, now)
		h := f.handler(t)
		body := mustOK(t, h, "/?group=uplinks&range=1d")
		if !strings.Contains(body, `id="home-ranges"`) {
			t.Fatalf("missing global selector\n%s", body)
		}
		panel := between(body, `id="home-graph-0"`, `</section>`)
		if !strings.Contains(panel, `aria-label="Time range"`) || !strings.Contains(panel, ">6h<") {
			t.Fatalf("panel picker missing\n%s", panel)
		}

		over := mustOK(t, h, "/?group=uplinks&range=1d&r.home-graph-0=7d")
		if attrAfter(over, `id="home-graph-0"`, "data-range") != "7d" {
			t.Fatalf("panel override\n%s", between(over, `id="home-graph-0"`, `</section>`))
		}
		if attrAfter(over, `id="home-graph-1"`, "data-range") != "1d" {
			t.Fatalf("other panel reset\n%s", between(over, `id="home-graph-1"`, `</section>`))
		}
		plain := html.UnescapeString(over)
		if !strings.Contains(plain, "group=uplinks") || !strings.Contains(plain, "r.home-graph-0=7d") {
			t.Fatalf("group dropped\n%s", over)
		}
		other := html.UnescapeString(between(over, `id="home-graph-1"`, `</section>`))
		if !strings.Contains(other, "r.home-graph-1=6h") || !strings.Contains(other, "r.home-graph-0=7d") {
			t.Fatalf("second panel link dropped the first override\n%s", other)
		}
		global := html.UnescapeString(between(over, `id="home-ranges"`, `</nav>`))
		if strings.Contains(global, "r.home-graph-0=") || !strings.Contains(global, "range=7d") {
			t.Fatalf("global grouped href\n%s", global)
		}

		week := mustOK(t, h, "/?group=uplinks&range=7d")
		if attrAfter(week, `id="home-graph-0"`, "data-range") != "7d" || attrAfter(week, `id="home-graph-1"`, "data-range") != "7d" {
			t.Fatalf("global grouped range\n%s", week)
		}
		after := mustOK(t, h, "/?group=uplinks&range=7d&r.home-graph-0=6h")
		if attrAfter(after, `id="home-graph-0"`, "data-range") != "6h" || attrAfter(after, `id="home-graph-1"`, "data-range") != "7d" {
			t.Fatalf("panel after global\n%s", after)
		}
	})
}

func TestIfaceIndependentRanges(t *testing.T) {
	now := time.Date(2026, 12, 10, 17, 16, 5, 0, time.UTC)

	t.Run("interface: the page selector sets both charts and one chart can keep its own range", func(t *testing.T) {
		_, h := ifaceFixture(t, now, "eth0")
		body := mustOK(t, h, "/device/192.0.2.20/interface/eth0")
		if !strings.Contains(body, `id="iface-ranges"`) {
			t.Fatalf("missing global selector\n%s", body)
		}
		bw := between(body, `id="bandwidth"`, `</section>`)
		errs := between(body, `id="errors"`, `</section>`)
		if !strings.Contains(bw, `aria-label="Time range"`) || !strings.Contains(errs, `aria-label="Time range"`) {
			t.Fatalf("per-graph pickers missing\n%s\n%s", bw, errs)
		}

		over := mustOK(t, h, "/device/192.0.2.20/interface/eth0?range=1d&r.bandwidth=7d")
		if attrAfter(over, `id="bandwidth"`, "data-range") != "7d" || attrAfter(over, `id="errors"`, "data-range") != "1d" {
			t.Fatalf("independent iface ranges\n%s", over)
		}
		if !strings.Contains(over, `id="iface-range">1d<`) {
			t.Fatalf("page range label\n%s", over)
		}
		spec := ifaceChart(t, over, "bandwidth")
		if spec.Range != "7d" {
			t.Fatalf("bandwidth spec %+v", spec)
		}
		errSpec := ifaceChart(t, over, "errors")
		if errSpec.Range != "1d" {
			t.Fatalf("errors spec %+v", errSpec)
		}
		plain := html.UnescapeString(between(over, `id="errors"`, `</section>`))
		if !strings.Contains(plain, "r.errors=6h") || !strings.Contains(plain, "r.bandwidth=7d") {
			t.Fatalf("errors link dropped bandwidth override\n%s", plain)
		}

		week := mustOK(t, h, "/device/192.0.2.20/interface/eth0?range=7d")
		if attrAfter(week, `id="bandwidth"`, "data-range") != "7d" || attrAfter(week, `id="errors"`, "data-range") != "7d" {
			t.Fatalf("global iface range\n%s", week)
		}
		again := mustOK(t, h, "/device/192.0.2.20/interface/eth0?range=7d&r.errors=6h")
		if attrAfter(again, `id="bandwidth"`, "data-range") != "7d" || attrAfter(again, `id="errors"`, "data-range") != "6h" {
			t.Fatalf("errors after global\n%s", again)
		}
	})
}

func attrAfter(body, marker, name string) string {
	i := strings.Index(body, marker)
	if i < 0 {
		return ""
	}
	return attr(body[i:], name)
}
