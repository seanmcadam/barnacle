// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package web

import (
	"context"
	"encoding/json"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/model"
)

func TestHomeGraphGroups(t *testing.T) {
	now := time.Date(2026, 12, 10, 17, 16, 5, 0, time.UTC)

	t.Run("home: graphs render below the traffic lights", func(t *testing.T) {
		f := homeGraphFixture(t, now)
		body := mustOK(t, f.handler(t), "/")
		prev := -1
		for _, id := range []string{"status", "menu", "lights", "home-graphs"} {
			i := strings.Index(body, `id="`+id+`"`)
			if i < 0 || i <= prev {
				t.Fatalf("region %s at %d after %d\n%s", id, i, prev, body)
			}
			prev = i
		}
		if strings.Contains(body, `id="uplink-`) || strings.Contains(body, `id="bandwidth-`) || strings.Contains(body, `id="uplink"`) || strings.Contains(body, `id="bandwidth"`) {
			t.Fatalf("legacy graphs still shown\n%s", body)
		}
		if strings.Index(body, `id="home-graphs"`) < strings.Index(body, `id="lights"`) {
			t.Fatal("graphs are not below the lights")
		}
	})

	t.Run("home: the selected group plots the series named in config", func(t *testing.T) {
		f := homeGraphFixture(t, now)
		body := mustOK(t, f.handler(t), "/")
		plain := html.UnescapeString(body)
		for _, part := range []string{
			`ping_rtt_avg_ms{target="192.0.2.1"}`,
			`ping_rtt_avg_ms{target="192.0.2.2"}`,
			"gateway ping_rtt_avg_ms",
			"pi ping_rtt_avg_ms",
		} {
			if !strings.Contains(plain, part) && !strings.Contains(body, part) {
				t.Fatalf("missing %q\n%s", part, body)
			}
		}
		if strings.Contains(plain, `if_in_octets_per_second`) {
			t.Fatalf("other group leaked\n%s", body)
		}
		if strings.Contains(plain, `target="gateway"`) {
			t.Fatalf("query used the config name\n%s", body)
		}
	})

	t.Run("home: a slash interface name stays in the homepage query", func(t *testing.T) {
		f := homeGraphFixture(t, now)
		f.cfg.Targets[0].SNMP.Interfaces = []config.Interface{{Name: "GigabitEthernet1/0/1"}}
		f.cfg.HomeGraphs.Groups[0].Graphs[0].Series = []config.HomeSeries{
			{Target: "gateway", Metric: model.MetricIfInOctets, Interface: "GigabitEthernet1/0/1"},
		}
		appendIfaceSamples(t, f, "192.0.2.1", "GigabitEthernet1/0/1", now)
		body := mustOK(t, f.handler(t), "/?group=interfaces")
		plain := html.UnescapeString(body)
		if !strings.Contains(plain, `if_in_octets_per_second{interface="GigabitEthernet1/0/1",target="192.0.2.1"}`) {
			t.Fatalf("homepage query\n%s", body)
		}
	})

	t.Run("home: graph titles and order match the config", func(t *testing.T) {
		f := homeGraphFixture(t, now)
		body := mustOK(t, f.handler(t), "/")
		first := strings.Index(body, "Gateway and pi latency")
		second := strings.Index(body, "Later latency")
		if first < 0 || second < 0 || first > second {
			t.Fatalf("graph order\n%s", body)
		}
		groups := between(body, `id="home-groups"`, `</nav>`)
		if strings.Index(groups, "Uplink latency") > strings.Index(groups, "Interface bandwidth") {
			t.Fatalf("group order\n%s", groups)
		}
	})

	t.Run("home: changing the group follows the accepted selection rule", func(t *testing.T) {
		f := homeGraphFixture(t, now)
		path := saveConfig(t, f.cfg)
		h := f.handlerAt(t, path, readyProbe{})
		before, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		body := mustOK(t, h, "/?group=interfaces&range=7d")
		if !strings.Contains(body, "Interface bandwidth") || !strings.Contains(html.UnescapeString(body), `if_in_octets_per_second{interface="eth0",target="192.0.2.1"}`) {
			t.Fatalf("visit group\n%s", body)
		}
		if !strings.Contains(body, `data-range="7d"`) || !strings.Contains(between(body, `id="home-ranges"`, `</nav>`), `class="on"`) {
			t.Fatalf("range lost when changing group\n%s", body)
		}
		if !strings.Contains(body, `href="/?group=uplinks&amp;range=7d"`) && !strings.Contains(body, `href="/?group=uplinks&range=7d"`) {
			t.Fatalf("group link dropped range\n%s", body)
		}
		kept, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if string(kept) != string(before) {
			t.Fatalf("visit wrote config\n%s", kept)
		}
		loaded, err := config.Unmarshal(kept)
		if err != nil {
			t.Fatal(err)
		}
		if loaded.HomeGraphs == nil || loaded.HomeGraphs.SelectedGroup != "uplinks" {
			t.Fatalf("selectedGroup changed %+v", loaded.HomeGraphs)
		}
		home := mustOK(t, h, "/")
		if !strings.Contains(home, "Gateway and pi latency") || strings.Contains(html.UnescapeString(home), "if_in_octets_per_second") {
			t.Fatalf("default group\n%s", home)
		}
	})

	t.Run("native renderer draws those series from /api/v1/query_range", func(t *testing.T) {
		f := homeGraphFixture(t, now)
		h := f.handler(t)
		body := mustOK(t, h, "/")
		if !strings.Contains(body, `data-renderer="native"`) || !strings.Contains(body, "/static/graph.js") || !strings.Contains(body, "data-chart") {
			t.Fatalf("native renderer missing\n%s", body)
		}
		if strings.Contains(body, "/d-solo/") || strings.Contains(body, `action="/graph/renderer"`) {
			t.Fatalf("grafana or renderer toggle on group graphs\n%s", body)
		}
		spec := homeChart(t, body, "home-graph-0")
		if spec.YLabel != "ms" || spec.Dashes != true {
			t.Fatalf("spec %+v", spec)
		}
		q := url.Values{}
		q.Set("query", spec.Series[0].Query)
		q.Set("start", now.Add(-time.Hour).UTC().Format(time.RFC3339Nano))
		q.Set("end", now.Add(time.Second).UTC().Format(time.RFC3339Nano))
		q.Set("step", "60")
		raw := mustOK(t, h, "/api/v1/query_range?"+q.Encode())
		if !strings.Contains(raw, "12.5") {
			t.Fatalf("query_range missed the stored sample\n%s", raw)
		}
	})

	t.Run("home: no groups keeps the current graphs", func(t *testing.T) {
		f := newFixture(t, now)
		f.target("gw", "192.0.2.1")
		f.cfg.Targets[0].Display = config.DisplayGraph
		f.cfg.Targets[0].UplinkMetrics = []string{"avg"}
		body := mustOK(t, f.handler(t), "/")
		if !strings.Contains(body, `id="uplink-gw"`) {
			t.Fatalf("per-target graphs missing\n%s", body)
		}
		if strings.Contains(body, `id="home-graphs"`) {
			t.Fatalf("group graphs shown with no groups\n%s", body)
		}
		f.cfg.HomeGraphs = &config.HomeGraphs{Groups: []config.HomeGraphGroup{}}
		body = mustOK(t, f.handler(t), "/")
		if !strings.Contains(body, `id="uplink-gw"`) || strings.Contains(body, `id="home-graphs"`) {
			t.Fatalf("empty groups replaced graphs\n%s", body)
		}
	})

	t.Run("home: an unknown group in the URL is not a 500", func(t *testing.T) {
		f := homeGraphFixture(t, now)
		code, body := get(t, f.handler(t), "/?group=missing")
		if code != http.StatusOK {
			t.Fatalf("status %d\n%s", code, body)
		}
		if !strings.Contains(body, "Unknown graph group missing") || !strings.Contains(body, "Gateway and pi latency") {
			t.Fatalf("fallback\n%s", body)
		}
	})

	t.Run("home: an unset selectedGroup uses the first ordered group", func(t *testing.T) {
		f := homeGraphFixture(t, now)
		f.cfg.HomeGraphs.SelectedGroup = ""
		body := mustOK(t, f.handler(t), "/")
		if !strings.Contains(body, "Gateway and pi latency") || strings.Contains(html.UnescapeString(body), "if_in_octets_per_second") {
			t.Fatalf("unset default\n%s", body)
		}
		again := mustOK(t, f.handler(t), "/")
		if between(body, `id="home-graphs"`, `id="home-graph-0"`) != between(again, `id="home-graphs"`, `id="home-graph-0"`) {
			t.Fatal("unset selectedGroup was not deterministic")
		}
	})

	t.Run("home: a graph with no samples in the range says so", func(t *testing.T) {
		f := homeGraphFixture(t, now)
		body := mustOK(t, f.handler(t), "/")
		later := between(body, `id="home-graph-1"`, `</section>`)
		if !strings.Contains(later, noRangeSamples) || strings.Contains(later, "data-chart") {
			t.Fatalf("empty graph\n%s", later)
		}
	})

	t.Run("home: a series missing data does not hide the others", func(t *testing.T) {
		f := homeGraphFixture(t, now)
		body := mustOK(t, f.handler(t), "/")
		panel := between(body, `id="home-graph-0"`, `</section>`)
		plain := html.UnescapeString(panel)
		if !strings.Contains(plain, `ping_rtt_avg_ms{target="192.0.2.1"}`) || !strings.Contains(plain, `ping_rtt_avg_ms{target="192.0.2.2"}`) {
			t.Fatalf("missing series hid the overlay\n%s", panel)
		}
		if !strings.Contains(panel, "data-chart") {
			t.Fatalf("panel with one live series was empty\n%s", panel)
		}
		spec := homeChart(t, body, "home-graph-0")
		if len(spec.Series) != 2 {
			t.Fatalf("series %d", len(spec.Series))
		}
	})

	t.Run("home: mixed units are not drawn on one axis", func(t *testing.T) {
		f := homeGraphFixture(t, now)
		f.cfg.HomeGraphs.Groups[1].Graphs[0].Series = append(f.cfg.HomeGraphs.Groups[1].Graphs[0].Series, config.HomeSeries{
			Target: "gateway", Metric: model.MetricPingLoss,
		})
		f.metric(t, "gateway", model.MetricPingLoss, now, 4)
		body := mustOK(t, f.handler(t), "/")
		panel := between(body, `id="home-graph-0"`, `</section>`)
		if !strings.Contains(panel, mixedUnitNote) {
			t.Fatalf("mixed unit note missing\n%s", panel)
		}
		if strings.Count(panel, "data-chart") != 2 {
			t.Fatalf("mixed units stayed on one chart\n%s", panel)
		}
		if !strings.Contains(panel, ">ms<") || !strings.Contains(panel, ">%<") {
			t.Fatalf("unit labels\n%s", panel)
		}
	})

	t.Run("home: mixed-unit legend strokes match the drawn lines", func(t *testing.T) {
		f := homeGraphFixture(t, now)
		f.metric(t, "pi", model.MetricPingRTTAvg, now, 8)
		f.metric(t, "gateway", model.MetricPingLoss, now, 4)
		f.metric(t, "gateway", model.MetricPingRTTMax, now, 15)
		f.cfg.HomeGraphs.Groups[1].Graphs[0].Series = []config.HomeSeries{
			{Target: "gateway", Metric: model.MetricPingRTTAvg},
			{Target: "gateway", Metric: model.MetricPingLoss},
			{Target: "gateway", Metric: model.MetricPingRTTMax},
		}
		body := mustOK(t, f.handler(t), "/")
		panel := between(body, `id="home-graph-0"`, `</section>`)
		assertLegendMatchesCharts(t, panel)
	})

	t.Run("home: more than four series keep distinct matching strokes", func(t *testing.T) {
		f := homeGraphFixture(t, now)
		metrics := []string{
			model.MetricPingRTTMin, model.MetricPingRTTAvg, model.MetricPingRTTMax,
			model.MetricPingLoss, model.MetricPingUnreachable,
		}
		var series []config.HomeSeries
		for _, metric := range metrics {
			f.metric(t, "gateway", metric, now, 1)
			series = append(series, config.HomeSeries{Target: "gateway", Metric: metric})
		}
		f.cfg.HomeGraphs.Groups[1].Graphs[0].Series = series
		body := mustOK(t, f.handler(t), "/")
		panel := between(body, `id="home-graph-0"`, `</section>`)
		assertLegendMatchesCharts(t, panel)
		seen := map[string]int{}
		for _, spec := range chartSpecs(panel) {
			for _, series := range spec.Series {
				seen[series.Style]++
			}
		}
		if len(seen) < 5 {
			t.Fatalf("strokes were not distinct: %v", seen)
		}
	})

	t.Run("home: titles and names are escaped", func(t *testing.T) {
		f := homeGraphFixture(t, now)
		f.cfg.Targets[0].Name = `gate<script>`
		f.cfg.HomeGraphs.Groups[1].Title = `Up<link>`
		f.cfg.HomeGraphs.Groups[1].Graphs[0].Title = `Lat "ency"`
		f.cfg.HomeGraphs.Groups[1].Graphs[0].Series[0].Target = `gate<script>`
		body := mustOK(t, f.handler(t), "/")
		if strings.Contains(body, "<script>") || strings.Contains(body, "<link>") {
			t.Fatalf("unescaped markup\n%s", body)
		}
		if !strings.Contains(body, "gate&lt;script&gt;") || !strings.Contains(body, "Up&lt;link&gt;") || !strings.Contains(body, "Lat &#34;ency&#34;") {
			t.Fatalf("escaped titles\n%s", body)
		}
	})

	t.Run("home: unnamed targets use the address in the legend", func(t *testing.T) {
		f := homeGraphFixture(t, now)
		f.cfg.Targets = append(f.cfg.Targets, config.Target{Address: "192.0.2.9", DownAfter: 1, UpAfter: 1})
		f.cfg.HomeGraphs.Groups[1].Graphs[0].Series = []config.HomeSeries{{Target: "192.0.2.9", Metric: model.MetricPingRTTAvg}}
		err := f.store.AppendSamples(context.Background(), []model.Sample{{
			Series: model.Series{Name: model.MetricPingRTTAvg, Labels: []model.Label{{Name: labelTarget, Value: "192.0.2.9"}}},
			Time:   now, Value: 3,
		}})
		if err != nil {
			t.Fatal(err)
		}
		body := mustOK(t, f.handler(t), "/")
		if !strings.Contains(body, "192.0.2.9 ping_rtt_avg_ms") {
			t.Fatalf("unnamed legend\n%s", body)
		}
	})

	t.Run("home: changing the range keeps the group", func(t *testing.T) {
		f := homeGraphFixture(t, now)
		body := mustOK(t, f.handler(t), "/?group=interfaces")
		if !strings.Contains(body, `href="/?group=interfaces&amp;range=30d"`) && !strings.Contains(body, `href="/?group=interfaces&range=30d"`) {
			t.Fatalf("range link dropped group\n%s", body)
		}
		week := mustOK(t, f.handler(t), "/?group=interfaces&range=7d")
		weekRanges := between(week, `id="home-ranges"`, `</nav>`)
		if !strings.Contains(week, `data-range="7d"`) || !strings.Contains(weekRanges, `class="on"`) || !strings.Contains(week, "Gateway eth0") {
			t.Fatalf("7d group page\n%s", week)
		}
		if strings.Contains(week, `id="home-range"`) || strings.Contains(week, `class="series"`) {
			t.Fatalf("grouped graphs kept the old range label or series list\n%s", week)
		}
		six := mustOK(t, f.handler(t), "/?group=interfaces&range=6h")
		sixRanges := between(six, `id="home-ranges"`, `</nav>`)
		if !strings.Contains(six, `data-range="6h"`) || !strings.Contains(sixRanges, `class="on"`) || !strings.Contains(six, "Gateway eth0") {
			t.Fatalf("6h group page\n%s", six)
		}
		if !strings.Contains(six, `href="/?group=interfaces&amp;range=6h"`) && !strings.Contains(six, `href="/?group=interfaces&range=6h"`) {
			t.Fatalf("6h range link dropped group\n%s", six)
		}
		ranges := between(six, `id="home-ranges"`, `</nav>`)
		sixAt := strings.Index(ranges, ">6h<")
		dayAt := strings.Index(ranges, ">1d<")
		if sixAt < 0 || dayAt < 0 || sixAt > dayAt {
			t.Fatalf("6h is not first\n%s", ranges)
		}
		bad := mustOK(t, f.handler(t), "/?group=interfaces&range=2h")
		if !strings.Contains(bad, `data-range="1d"`) || strings.Contains(bad, `data-range="2h"`) {
			t.Fatalf("bad range kept\n%s", bad)
		}
	})

	t.Run("home: a saved grafana renderer still draws native group charts", func(t *testing.T) {
		f := homeGraphFixture(t, now)
		f.cfg.GraphRenderer = config.RendererGrafana
		f.cfg.Grafana = config.Grafana{URL: "http://grafana.example:3000", OrgID: 1, DashboardUID: "barnacle", AllowEmbedding: true}
		h := f.handlerAt(t, saveConfig(t, f.cfg), readyProbe{})
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.AddCookie(&http.Cookie{Name: rendererCookie, Value: "grafana"})
		body := mustOKReq(t, h, req)
		if !strings.Contains(body, `data-renderer="native"`) || strings.Contains(body, "/d-solo/") {
			t.Fatalf("group graphs followed grafana\n%s", body)
		}
	})

	t.Run("home: series legends name the stroke, not color alone", func(t *testing.T) {
		f := homeGraphFixture(t, now)
		body := mustOK(t, f.handler(t), "/")
		panel := between(body, `id="home-graph-0"`, `</section>`)
		if strings.Contains(panel, `class="series"`) {
			t.Fatalf("redundant series list stayed\n%s", panel)
		}
		spec := homeChart(t, body, "home-graph-0")
		styles := map[string]bool{}
		for _, series := range spec.Series {
			if series.Style == "" || series.Stroke == "" {
				t.Fatalf("chart series missing stroke %+v", series)
			}
			styles[series.Style] = true
		}
		if !styles["solid"] || !styles["dashed"] {
			t.Fatalf("stroke names missing %+v", spec.Series)
		}
	})

	t.Run("home: host tiles stay between the lights and the graphs", func(t *testing.T) {
		f := homeGraphFixture(t, now)
		f.cfg.Host.Enabled = true
		f.metric(t, "host", model.MetricProbeFail, now, 0)
		body := mustOK(t, f.handler(t), "/")
		lightsAt := strings.Index(body, `id="lights"`)
		tilesAt := strings.Index(body, `id="devices"`)
		graphsAt := strings.Index(body, `id="home-graphs"`)
		if lightsAt < 0 || tilesAt <= lightsAt || graphsAt <= tilesAt {
			t.Fatalf("order lights=%d tiles=%d graphs=%d\n%s", lightsAt, tilesAt, graphsAt, body)
		}
		if !strings.Contains(body, `<h2>Barnacle Host and Starlink(s)</h2>`) {
			t.Fatalf("host heading\n%s", body)
		}
	})
}

func TestHomeGraphJS(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed")
	}
	spec := chartSpec{
		Kind: "home", Range: "1d", Span: 86400, Step: 300, Dashes: true, YLabel: "ms",
		Series: []chartSeries{
			{Label: "gateway ping_rtt_avg_ms", Query: `ping_rtt_avg_ms{target="192.0.2.1"}`, Role: "avg"},
			{Label: "pi ping_rtt_avg_ms", Query: `ping_rtt_avg_ms{target="192.0.2.2"}`, Role: "avg"},
		},
	}

	t.Run("graph: a failed series still draws the others and names the failure", func(t *testing.T) {
		got := runGraphJS(t, node, spec, "partial")
		if !got.Drawn {
			t.Fatalf("chart not drawn %+v", got)
		}
		if !strings.Contains(got.Note, "pi ping_rtt_avg_ms") && !strings.Contains(got.Text, "pi ping_rtt_avg_ms") {
			t.Fatalf("failed series not named %+v", got)
		}
		if strings.Contains(got.Text, "No samples in this range.") || strings.Contains(got.Note, "No samples in this range.") {
			t.Fatalf("partial failure used the empty text %+v", got)
		}
	})

	t.Run("graph: every query failing shows a load error", func(t *testing.T) {
		got := runGraphJS(t, node, spec, "allfail")
		text := got.Text + " " + got.Note
		if got.Drawn || strings.Contains(text, "No samples in this range.") {
			t.Fatalf("all failures looked like missing data %+v", got)
		}
		if !strings.Contains(strings.ToLower(text), "could not load") && !strings.Contains(strings.ToLower(text), "failed to load") {
			t.Fatalf("missing load error %+v", got)
		}
	})

	t.Run("graph: successful empty queries still say no samples", func(t *testing.T) {
		got := runGraphJS(t, node, spec, "empty")
		text := got.Text + " " + got.Note
		if got.Drawn || !strings.Contains(text, "No samples in this range.") {
			t.Fatalf("empty success %+v", got)
		}
	})

	t.Run("graph: HTTP errors and Prometheus error bodies are load failures", func(t *testing.T) {
		for _, mode := range []string{"http", "prom"} {
			got := runGraphJS(t, node, spec, mode)
			text := got.Text + " " + got.Note
			if got.Drawn || strings.Contains(text, "No samples in this range.") {
				t.Fatalf("%s looked like missing data %+v", mode, got)
			}
			if !strings.Contains(strings.ToLower(text), "could not load") && !strings.Contains(strings.ToLower(text), "failed to load") {
				t.Fatalf("%s missing load error %+v", mode, got)
			}
		}
	})

	t.Run("graph: a failed series name is written as text", func(t *testing.T) {
		named := spec
		named.Series = []chartSeries{
			{Label: `gate<script> ping_rtt_avg_ms`, Query: `ping_rtt_avg_ms{target="192.0.2.1"}`, Role: "avg"},
			{Label: "pi ping_rtt_avg_ms", Query: `ping_rtt_avg_ms{target="192.0.2.2"}`, Role: "avg"},
		}
		got := runGraphJS(t, node, named, "firstfail")
		if strings.Contains(got.HTML, "<script>") {
			t.Fatalf("series name was written as HTML %+v", got)
		}
		if !strings.Contains(got.Note+got.Text, `gate<script> ping_rtt_avg_ms`) {
			t.Fatalf("failed name missing %+v", got)
		}
	})

	t.Run("graph: assigned series styles are drawn as given", func(t *testing.T) {
		styled := spec
		styled.Series = []chartSeries{
			{Label: "gateway ping_rtt_avg_ms", Query: `ping_rtt_avg_ms{target="192.0.2.1"}`, Role: "avg", Stroke: "#9a3412", Style: "dotted", Dash: []int{2, 3}},
			{Label: "pi ping_rtt_avg_ms", Query: `ping_rtt_avg_ms{target="192.0.2.2"}`, Role: "avg", Stroke: "#7c3aed", Style: "dash-dot", Dash: []int{8, 3, 2, 3}},
		}
		got := runGraphJS(t, node, styled, "ok")
		if !got.Drawn || len(got.Dashes) < 3 {
			t.Fatalf("styled chart %+v", got)
		}
		if fmtDash(got.Dashes[1]) != "2,3" || fmtDash(got.Dashes[2]) != "8,3,2,3" {
			t.Fatalf("drawn dashes %+v", got.Dashes)
		}
	})

	t.Run("graph: a query_range response with two series draws both lines", func(t *testing.T) {
		one := spec
		one.Series = []chartSeries{
			{Label: "nas smart_temperature_celsius", Query: `smart_temperature_celsius{target="192.0.2.8"}`, Role: "avg"},
		}
		got := runGraphJS(t, node, one, "multi")
		if !got.Drawn {
			t.Fatalf("chart not drawn %+v", got)
		}
		if len(got.Labels) != 3 {
			t.Fatalf("plotted series %+v", got.Labels)
		}
		if got.Labels[1] != "nas smart_temperature_celsius sda" || got.Labels[2] != "nas smart_temperature_celsius sdb" {
			t.Fatalf("series labels %+v", got.Labels)
		}
		if len(got.Points) != 3 || len(got.Points[1]) != 2 || len(got.Points[2]) != 2 {
			t.Fatalf("plotted values %+v", got.Points)
		}
		if got.Points[1][0] != 30 || got.Points[2][0] != 40 {
			t.Fatalf("series values %+v", got.Points)
		}
	})

	t.Run("graph: 6h queries a six-hour window and labels hour:minute ticks", func(t *testing.T) {
		six := spec
		six.Range = "6h"
		six.Span = 6 * 3600
		six.Step = 60
		got := runGraphJS(t, node, six, "ok")
		if !got.Drawn {
			t.Fatalf("chart not drawn %+v", got)
		}
		if len(got.Queries) != 2 {
			t.Fatalf("queries %+v", got.Queries)
		}
		for _, q := range got.Queries {
			if !strings.Contains(q, "step=60") {
				t.Fatalf("6h query step %s", q)
			}
			start, end, ok := queryWindow(q)
			if !ok || end-start < 6*3600-2 || end-start > 6*3600+2 {
				t.Fatalf("6h window start=%v end=%v query %s", start, end, q)
			}
		}
		if len(got.Axis) != 2 || !strings.Contains(got.Axis[0], ":") || !strings.Contains(got.Axis[1], ":") {
			t.Fatalf("6h ticks %+v", got.Axis)
		}
		if got.XMax-got.XMin < 6*3600-2 || got.XMax-got.XMin > 6*3600+2 {
			t.Fatalf("6h axis min=%v max=%v", got.XMin, got.XMax)
		}
	})
}

type graphJSResult struct {
	Drawn              bool        `json:"drawn"`
	Labels             []string    `json:"labels"`
	Dashes             [][]float64 `json:"dashes"`
	Strokes            []string    `json:"strokes"`
	Fills              []string    `json:"fills"`
	MarkerFills        []string    `json:"markerFills"`
	MarkerFillsWrapped []string    `json:"markerFillsWrapped"`
	Axis               []string    `json:"axis"`
	Queries            []string    `json:"queries"`
	XMin               float64     `json:"xMin"`
	XMax               float64     `json:"xMax"`
	Points             [][]float64 `json:"points"`
	Text               string      `json:"text"`
	Note               string      `json:"note"`
	HTML               string      `json:"html"`
}

func runGraphJS(t *testing.T, node string, spec chartSpec, mode string) graphJSResult {
	t.Helper()
	payload, err := json.Marshal(spec)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(node, filepath.Join("testdata", "graph_home.js"), filepath.Join("static", "graph.js"), mode)
	cmd.Stdin = strings.NewReader(string(payload))
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("graph.js: %v\n%s", err, out)
	}
	var got graphJSResult
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatalf("capture %s: %v", out, err)
	}
	return got
}

func queryWindow(raw string) (start, end float64, ok bool) {
	u, err := url.Parse(raw)
	if err != nil {
		return 0, 0, false
	}
	start, err1 := strconv.ParseFloat(u.Query().Get("start"), 64)
	end, err2 := strconv.ParseFloat(u.Query().Get("end"), 64)
	if err1 != nil || err2 != nil {
		return 0, 0, false
	}
	return start, end, true
}

func fmtDash(dash []float64) string {
	parts := make([]string, len(dash))
	for i, n := range dash {
		parts[i] = strings.TrimSuffix(strings.TrimSuffix(jsonNumber(n), ".0"), ".")
	}
	return strings.Join(parts, ",")
}

func jsonNumber(n float64) string {
	raw, _ := json.Marshal(n)
	return string(raw)
}

func chartSpecs(panel string) []chartSpec {
	var out []chartSpec
	rest := panel
	for {
		i := strings.Index(rest, `data-chart="`)
		if i < 0 {
			return out
		}
		rest = rest[i+len(`data-chart="`):]
		j := strings.Index(rest, `"`)
		if j < 0 {
			return out
		}
		var spec chartSpec
		if err := json.Unmarshal([]byte(html.UnescapeString(rest[:j])), &spec); err == nil {
			out = append(out, spec)
		}
		rest = rest[j:]
	}
}

func assertLegendMatchesCharts(t *testing.T, panel string) {
	t.Helper()
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed")
	}
	legend := map[string]string{}
	for _, spec := range chartSpecs(panel) {
		for _, series := range spec.Series {
			if series.Label == "" || series.Style == "" {
				t.Fatalf("chart series missing legend %+v", series)
			}
			legend[series.Label] = series.Style
		}
		got := runGraphJS(t, node, spec, "ok")
		if !got.Drawn {
			t.Fatalf("chart not drawn %+v\n%s", got, panel)
		}
		for i, label := range got.Labels {
			if i == 0 || label == "" {
				continue
			}
			want := legend[label]
			drawn := strokeFromDash(got.Dashes[i])
			if want == "" || drawn != want {
				t.Fatalf("legend %q stroke %q drawn %q dashes %v", label, want, drawn, got.Dashes[i])
			}
		}
	}
}

func strokeFromDash(dash []float64) string {
	switch fmtDash(dash) {
	case "":
		return "solid"
	case "7,4":
		return "dashed"
	case "2,3":
		return "dotted"
	case "8,3,2,3":
		return "dash-dot"
	case "12,4":
		return "long-dash"
	case "8,3,2,3,2,3":
		return "dash-dot-dot"
	case "2,8":
		return "sparse-dot"
	case "4,2":
		return "dense-dash"
	default:
		return "dash:" + fmtDash(dash)
	}
}

func homeGraphFixture(t *testing.T, now time.Time) *fixture {
	t.Helper()
	f := newFixture(t, now)
	f.target("gateway", "192.0.2.1")
	f.target("pi", "192.0.2.2")
	f.cfg.Targets[0].SNMP = &config.SNMP{
		Port: 161, Version: "2c", Community: "public", Timeout: "2s", Retries: 1,
		Interfaces: []config.Interface{{Name: "eth0"}},
	}
	f.sample(t, "gateway", now, 0)
	f.sample(t, "pi", now, 0)
	f.metric(t, "gateway", model.MetricPingRTTAvg, now, 12.5)
	appendIfaceSamples(t, f, "192.0.2.1", "eth0", now)
	f.cfg.HomeGraphs = &config.HomeGraphs{
		SelectedGroup: "uplinks",
		Groups: []config.HomeGraphGroup{{
			ID: "interfaces", Title: "Interface bandwidth", Order: 2,
			Graphs: []config.HomeGraph{{
				Title: "Gateway eth0",
				Series: []config.HomeSeries{
					{Target: "gateway", Metric: model.MetricIfInOctets, Interface: "eth0"},
					{Target: "192.0.2.1", Metric: model.MetricIfOutOctets, Interface: "eth0"},
				},
			}},
		}, {
			ID: "uplinks", Title: "Uplink latency", Order: 1,
			Graphs: []config.HomeGraph{{
				Title: "Gateway and pi latency",
				Series: []config.HomeSeries{
					{Target: "gateway", Metric: model.MetricPingRTTAvg},
					{Target: "pi", Metric: model.MetricPingRTTAvg},
				},
			}, {
				Title: "Later latency",
				Series: []config.HomeSeries{
					{Target: "pi", Metric: model.MetricPingRTTMax},
				},
			}},
		}},
	}
	return f
}

func homeChart(t *testing.T, body, id string) chartSpec {
	t.Helper()
	return ifaceChartFrom(t, between(body, `id="`+id+`"`, `</section>`))
}
