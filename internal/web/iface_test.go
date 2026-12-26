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
	"strings"
	"testing"
	"time"

	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/model"
)

func TestInterfacePage(t *testing.T) {
	now := time.Date(2026, 12, 10, 18, 0, 0, 0, time.UTC)

	t.Run("graph: the interface subpage queries if_in_octets_per_second for that IP and interface", func(t *testing.T) {
		_, h := ifaceFixture(t, now, "eth0")
		body := mustOK(t, h, "/device/192.0.2.20/interface/eth0")
		want := `if_in_octets_per_second{interface="eth0",target="192.0.2.20"}`
		if !strings.Contains(html.UnescapeString(body), want) {
			t.Fatalf("missing query %s\n%s", want, body)
		}
		if strings.Contains(body, `target=&#34;switch&#34;`) || strings.Contains(body, `target="switch"`) {
			t.Fatalf("query used the config name\n%s", body)
		}
	})

	t.Run("graph: inbound errors and outbound errors are on the same page", func(t *testing.T) {
		_, h := ifaceFixture(t, now, "eth0")
		body := mustOK(t, h, "/device/192.0.2.20/interface/eth0")
		plain := html.UnescapeString(body)
		for _, part := range []string{
			`if_in_errors_per_second{interface="eth0",target="192.0.2.20"}`,
			`if_out_errors_per_second{interface="eth0",target="192.0.2.20"}`,
			`if_out_octets_per_second{interface="eth0",target="192.0.2.20"}`,
			`id="bandwidth"`, `id="errors"`, "octets/s", "errors/s",
		} {
			if !strings.Contains(plain, part) && !strings.Contains(body, part) {
				t.Fatalf("missing %q\n%s", part, body)
			}
		}
	})

	t.Run("native renderer draws the series from /api/v1/query_range", func(t *testing.T) {
		_, h := ifaceFixture(t, now, "eth0")
		body := mustOK(t, h, "/device/192.0.2.20/interface/eth0")
		if !strings.Contains(body, `data-renderer="native"`) || !strings.Contains(body, "/static/graph.js") || !strings.Contains(body, "data-chart") {
			t.Fatalf("native renderer missing\n%s", body)
		}
		if strings.Contains(body, "/d-solo/") || strings.Contains(body, `action="/graph/renderer"`) {
			t.Fatalf("grafana or renderer toggle on interface page\n%s", body)
		}
		spec := ifaceChart(t, body, "bandwidth")
		if spec.YLabel != "octets/s" || spec.SpanGaps == nil || *spec.SpanGaps {
			t.Fatalf("bandwidth spec %+v", spec)
		}
		query := spec.Series[0].Query
		q := url.Values{}
		q.Set("query", query)
		q.Set("start", now.Add(-time.Hour).UTC().Format(time.RFC3339Nano))
		q.Set("end", now.Add(time.Second).UTC().Format(time.RFC3339Nano))
		q.Set("step", "60")
		raw := mustOK(t, h, "/api/v1/query_range?"+q.Encode())
		if !strings.Contains(raw, `"resultType":"matrix"`) && !strings.Contains(raw, `"resultType": "matrix"`) {
			t.Fatalf("query_range\n%s", raw)
		}
		if !strings.Contains(raw, "2048") {
			t.Fatalf("query_range missed the stored sample\n%s", raw)
		}
	})

	t.Run("graph: a saved grafana renderer still draws native charts", func(t *testing.T) {
		f, _ := ifaceFixture(t, now, "eth0")
		f.cfg.GraphRenderer = config.RendererGrafana
		f.cfg.Grafana = config.Grafana{URL: "http://grafana.example:3000", OrgID: 1, DashboardUID: "barnacle", AllowEmbedding: true}
		f.cfg.Targets[0].SNMP.Community = "public"
		h := f.handlerAt(t, saveConfig(t, f.cfg), readyProbe{})
		req := httptest.NewRequest(http.MethodGet, "/device/192.0.2.20/interface/eth0", nil)
		req.AddCookie(&http.Cookie{Name: rendererCookie, Value: "grafana"})
		body := mustOKReq(t, h, req)
		if !strings.Contains(body, `data-renderer="native"`) || strings.Contains(body, "/d-solo/") {
			t.Fatalf("interface page followed grafana\n%s", body)
		}
	})

	t.Run("graph: range choices default to 1d", func(t *testing.T) {
		_, h := ifaceFixture(t, now, "eth0")
		body := mustOK(t, h, "/device/192.0.2.20/interface/eth0")
		if !strings.Contains(body, `id="iface-range">1d<`) {
			t.Fatalf("default range\n%s", body)
		}
		for _, span := range []string{"6h", "1d", "7d", "30d", "1y"} {
			if !strings.Contains(body, `href="/device/192.0.2.20/interface/eth0?range=`+span+`"`) {
				t.Fatalf("missing range %s\n%s", span, body)
			}
		}
		sixAt := strings.Index(body, `href="/device/192.0.2.20/interface/eth0?range=6h"`)
		dayAt := strings.Index(body, `href="/device/192.0.2.20/interface/eth0?range=1d"`)
		if sixAt < 0 || dayAt < 0 || sixAt > dayAt {
			t.Fatalf("6h is not first\n%s", body)
		}
		week := mustOK(t, h, "/device/192.0.2.20/interface/eth0?range=7d")
		if !strings.Contains(week, `id="iface-range">7d<`) || !strings.Contains(week, `data-range="7d"`) {
			t.Fatalf("7d range\n%s", week)
		}
		spec := ifaceChart(t, week, "bandwidth")
		if spec.Range != "7d" || spec.Span != int64((7*24*time.Hour)/time.Second) {
			t.Fatalf("7d spec %+v", spec)
		}
		six := mustOK(t, h, "/device/192.0.2.20/interface/eth0?range=6h")
		if !strings.Contains(six, `id="iface-range">6h<`) || !strings.Contains(six, `data-range="6h"`) {
			t.Fatalf("6h range\n%s", six)
		}
		sixSpec := ifaceChart(t, six, "bandwidth")
		if sixSpec.Range != "6h" || sixSpec.Span != int64((6*time.Hour)/time.Second) || sixSpec.Step != int64(time.Minute/time.Second) {
			t.Fatalf("6h spec %+v", sixSpec)
		}
		bad := mustOK(t, h, "/device/192.0.2.20/interface/eth0?range=2h")
		if !strings.Contains(bad, `id="iface-range">1d<`) {
			t.Fatalf("bad range kept\n%s", bad)
		}
	})

	t.Run("graph: the target name opens the same interface page", func(t *testing.T) {
		_, h := ifaceFixture(t, now, "eth0")
		body := mustOK(t, h, "/device/switch/interface/eth0")
		if !strings.Contains(body, `href="/device/192.0.2.20"`) || !strings.Contains(body, "192.0.2.20") {
			t.Fatalf("name url\n%s", body)
		}
		if !strings.Contains(body, `class="state">green<`) || !strings.Contains(body, ">up<") {
			t.Fatalf("status light\n%s", body)
		}
	})

	t.Run("graph: interface names with slash, colon, and dot stay reachable", func(t *testing.T) {
		names := []string{"GigabitEthernet1/0/1", "ge-0/0/0.0", "vlan:10"}
		for _, name := range names {
			_, h := ifaceFixture(t, now, name)
			href := interfaceHref("192.0.2.20", name)
			page := mustOK(t, h, href)
			if !strings.Contains(page, ">"+name+"<") {
				t.Fatalf("%s page\n%s", name, page)
			}
			plain := html.UnescapeString(page)
			want := `interface="` + promEscape(name) + `"`
			if !strings.Contains(plain, want) {
				t.Fatalf("%s query missing %s\n%s", name, want, page)
			}
			target := mustOK(t, h, "/device/192.0.2.20")
			if !strings.Contains(target, `href="`+href+`"`) {
				t.Fatalf("target link for %s\n%s", name, target)
			}
			encoded := "/device/192.0.2.20/interface/" + strings.ReplaceAll(url.PathEscape(name), "%2F", "/")
			if encoded != href {
				page = mustOK(t, h, encoded)
				if !strings.Contains(page, ">"+name+"<") {
					t.Fatalf("%s encoded page\n%s", name, page)
				}
			}
		}
		if interfaceHref("192.0.2.20", "GigabitEthernet1/0/1") != "/device/192.0.2.20/interface/GigabitEthernet1/0/1" {
			t.Fatalf("slash href %s", interfaceHref("192.0.2.20", "GigabitEthernet1/0/1"))
		}
		if interfaceHref("192.0.2.20", "vlan:10") != "/device/192.0.2.20/interface/vlan:10" {
			t.Fatalf("colon href %s", interfaceHref("192.0.2.20", "vlan:10"))
		}
	})

	t.Run("graph: traversal and disallowed interface paths are 404", func(t *testing.T) {
		_, h := ifaceFixture(t, now, "GigabitEthernet1/0/1")
		for _, path := range []string{
			"/device/192.0.2.20/interface/../GigabitEthernet1/0/1",
			"/device/192.0.2.20/interface/%2e%2e/GigabitEthernet1/0/1",
			"/device/192.0.2.20/interface/%2FGigabitEthernet1/0/1",
			"/device/192.0.2.20/interface/GigabitEthernet1/0/1/",
			"/device/192.0.2.20/interface/eth0//1",
			"/device/192.0.2.20/interface/eth%200",
		} {
			code, body := get(t, h, path)
			if code != http.StatusNotFound && code != http.StatusMovedPermanently && code != http.StatusTemporaryRedirect && code != http.StatusPermanentRedirect {
				t.Fatalf("%s: %d %s", path, code, body)
			}
			if code == http.StatusOK {
				t.Fatalf("%s opened\n%s", path, body)
			}
		}
	})

	t.Run("graph: interface label escaping uses the existing helper", func(t *testing.T) {
		got := promEscape(`eth"0\1`)
		if got != `eth\"0\\1` {
			t.Fatalf("promEscape = %q", got)
		}
		series := ifaceSeries("in", "in", model.MetricIfInOctets, "192.0.2.20", "GigabitEthernet1/0/1")
		if series.Query != `if_in_octets_per_second{interface="GigabitEthernet1/0/1",target="192.0.2.20"}` {
			t.Fatalf("query %s", series.Query)
		}
	})

	t.Run("graph: unknown target or unconfigured interface is 404", func(t *testing.T) {
		f, _ := ifaceFixture(t, now, "eth0")
		f.target("router", "192.0.2.10")
		h := f.handler(t)
		for _, path := range []string{
			"/device/missing/interface/eth0",
			"/device/192.0.2.20/interface/eth1",
			"/device/192.0.2.10/interface/eth0",
			"/device/192.0.2.20/interface/",
		} {
			if code, body := get(t, h, path); code != http.StatusNotFound {
				t.Fatalf("%s: %d %s", path, code, body)
			}
		}
	})

	t.Run("graph: the interface subpage includes samples written by the scan", func(t *testing.T) {
		_, h := ifaceFixture(t, now, "eth0")
		body := mustOK(t, h, "/device/192.0.2.20/interface/eth0")
		plain := html.UnescapeString(body)
		if !strings.Contains(plain, `if_in_octets_per_second{interface="eth0",target="192.0.2.20"}`) {
			t.Fatalf("scan-shared series missing\n%s", body)
		}
		if !strings.Contains(body, `href="/device/192.0.2.20"`) || !strings.Contains(body, `href="/device/192.0.2.20/scan"`) {
			t.Fatalf("missing parent or scan link\n%s", body)
		}
	})

	t.Run("graph: a status target with no homepage metrics still opens", func(t *testing.T) {
		f, h := ifaceFixture(t, now, "eth0")
		if f.cfg.Targets[0].Display == config.DisplayGraph {
			t.Fatal("fixture should stay status")
		}
		if len(f.cfg.Targets[0].SNMP.Interfaces[0].Metrics) != 0 {
			t.Fatal("fixture picked homepage metrics")
		}
		body := mustOK(t, h, "/device/192.0.2.20/interface/eth0")
		if !strings.Contains(html.UnescapeString(body), `if_in_octets_per_second{interface="eth0",target="192.0.2.20"}`) {
			t.Fatalf("status target page\n%s", body)
		}
	})

	t.Run("graph: no samples in the range says so", func(t *testing.T) {
		f := newFixture(t, now)
		f.cfg.Targets = []config.Target{{
			Name: "switch", Address: "192.0.2.20", DownAfter: 1, UpAfter: 1,
			SNMP: &config.SNMP{Interfaces: []config.Interface{{Name: "eth0"}}},
		}}
		f.sample(t, "switch", now, 0)
		body := mustOK(t, f.handler(t), "/device/192.0.2.20/interface/eth0")
		if !strings.Contains(body, noRangeSamples) || strings.Contains(body, "data-chart") {
			t.Fatalf("empty range\n%s", body)
		}
		err := f.store.AppendSamples(context.Background(), []model.Sample{{
			Series: ifaceSeriesID(model.MetricIfInOctets, "192.0.2.20", "eth0"),
			Time:   now.Add(-48 * time.Hour), Value: 9,
		}})
		if err != nil {
			t.Fatal(err)
		}
		body = mustOK(t, f.handler(t), "/device/192.0.2.20/interface/eth0?range=1d")
		if !strings.Contains(body, noRangeSamples) {
			t.Fatalf("old sample still counted\n%s", body)
		}
		body = mustOK(t, f.handler(t), "/device/192.0.2.20/interface/eth0?range=7d")
		if strings.Contains(body, noRangeSamples) || !strings.Contains(body, "data-chart") {
			t.Fatalf("7d should include the older sample\n%s", body)
		}
	})

	t.Run("graph: skipped SNMP shows the skip message and keeps history", func(t *testing.T) {
		f, _ := ifaceFixture(t, now, "eth0")
		f.sample(t, "switch", now, 1)
		h := f.handler(t)
		body := mustOK(t, h, "/device/192.0.2.20/interface/eth0")
		if !strings.Contains(body, skipPing) {
			t.Fatalf("missing skip\n%s", body)
		}
		if !strings.Contains(body, "data-chart") {
			t.Fatalf("skipped page hid history\n%s", body)
		}
		spec := ifaceChart(t, body, "bandwidth")
		if spec.SpanGaps == nil || *spec.SpanGaps {
			t.Fatalf("skipped chart still spans gaps %+v", spec)
		}
		page := mustOK(t, h, "/device/192.0.2.20")
		ifaces := between(page, "<h2>Interfaces</h2>", "<section")
		if !strings.Contains(ifaces, skipPing) || !strings.Contains(ifaces, `href="/device/192.0.2.20/interface/eth0"`) {
			t.Fatalf("target skip links\n%s", ifaces)
		}
		if strings.Contains(ifaces, ">up<") || strings.Contains(ifaces, ">down<") || strings.Contains(ifaces, "no data") {
			t.Fatalf("skipped interfaces showed stored state\n%s", ifaces)
		}
		if strings.Contains(body, `id="iface-state"`) {
			t.Fatalf("skipped interface page showed state\n%s", body)
		}
	})

	t.Run("graph: a gated target uses the upstream skip message", func(t *testing.T) {
		f := newFixture(t, now)
		f.cfg.Targets = []config.Target{
			{Name: "gateway", Address: "192.0.2.1", DownAfter: 1, UpAfter: 1},
			{
				Name: "camera", Address: "192.0.2.40", DependsOn: "192.0.2.1", DownAfter: 1, UpAfter: 1,
				SNMP: &config.SNMP{Interfaces: []config.Interface{{Name: "eth0"}}},
			},
		}
		f.sample(t, "gateway", now, 1)
		f.outage(t, model.Outage{Target: "gateway", Start: now.Add(-time.Hour)})
		f.sample(t, "camera", now.Add(-2*time.Minute), 0)
		appendIfaceSamples(t, f, "192.0.2.40", "eth0", now.Add(-2*time.Minute))
		body := mustOK(t, f.handler(t), "/device/192.0.2.40/interface/eth0")
		if !strings.Contains(body, skipUpstream) || !strings.Contains(body, "data-chart") {
			t.Fatalf("gated interface page\n%s", body)
		}
		if !strings.Contains(body, "upstream down") {
			t.Fatalf("gated light\n%s", body)
		}
	})

	t.Run("home: the bandwidth graph is unchanged", func(t *testing.T) {
		f := newFixture(t, now)
		f.target("router", "192.0.2.10")
		f.cfg.Targets[0].Display = config.DisplayGraph
		f.cfg.Targets[0].UplinkMetrics = []string{}
		f.cfg.Targets[0].SNMP = &config.SNMP{
			Interfaces: []config.Interface{{Name: "eth0", Metrics: []string{"in", "out"}}},
		}
		body := mustOK(t, f.handler(t), "/")
		band := between(body, `id="bandwidth-router"`, `</section>`)
		plain := html.UnescapeString(band)
		for _, part := range []string{"router eth0 in", "router eth0 out", `interface="eth0"`, `"role":"in"`, `"role":"out"`} {
			if !strings.Contains(plain, part) && !strings.Contains(band, part) {
				t.Fatalf("bandwidth missing %q\n%s", part, band)
			}
		}
		if strings.Contains(band, `class="series"`) {
			t.Fatalf("redundant series list stayed\n%s", band)
		}
		if strings.Contains(band, "errors") || strings.Contains(html.UnescapeString(band), "if_in_errors_per_second") {
			t.Fatalf("homepage bandwidth picked up error series\n%s", band)
		}
		spec := ifaceChartFrom(t, band)
		if spec.YLabel != "" || spec.SpanGaps != nil {
			t.Fatalf("homepage chart spec changed %+v", spec)
		}
	})
}

func ifaceFixture(t *testing.T, now time.Time, iface string) (*fixture, http.Handler) {
	t.Helper()
	f := newFixture(t, now)
	f.cfg.Targets = []config.Target{{
		Name: "switch", Address: "192.0.2.20", DownAfter: 1, UpAfter: 1,
		SNMP: &config.SNMP{Interfaces: []config.Interface{{Name: iface}}},
	}}
	f.sample(t, "switch", now, 0)
	appendIfaceSamples(t, f, "192.0.2.20", iface, now)
	return f, f.handler(t)
}

func appendIfaceSamples(t *testing.T, f *fixture, key, iface string, at time.Time) {
	t.Helper()
	err := f.store.AppendSamples(context.Background(), []model.Sample{
		{Series: ifaceSeriesID(model.MetricIfInOctets, key, iface), Time: at, Value: 2048},
		{Series: ifaceSeriesID(model.MetricIfOutOctets, key, iface), Time: at, Value: 1024},
		{Series: ifaceSeriesID(model.MetricIfInErrors, key, iface), Time: at, Value: 0.2},
		{Series: ifaceSeriesID(model.MetricIfOutErrors, key, iface), Time: at, Value: 0.1},
		{Series: ifaceSeriesID(model.MetricSNMPOK, key, iface), Time: at, Value: 1},
	})
	if err != nil {
		t.Fatal(err)
	}
}

func ifaceSeriesID(name, key, iface string) model.Series {
	return model.Series{Name: name, Labels: []model.Label{
		{Name: model.LabelTarget, Value: key},
		{Name: model.LabelInterface, Value: iface},
	}}
}

func ifaceChart(t *testing.T, body, id string) chartSpec {
	t.Helper()
	return ifaceChartFrom(t, between(body, `id="`+id+`"`, `</section>`))
}

func TestInterfaceLinkState(t *testing.T) {
	now := time.Date(2026, 12, 10, 18, 0, 0, 0, time.UTC)

	t.Run("link: never any data shows no data", func(t *testing.T) {
		f := newFixture(t, now)
		f.cfg.Targets = []config.Target{{
			Name: "switch", Address: "192.0.2.20", DownAfter: 1, UpAfter: 1,
			SNMP: &config.SNMP{Interfaces: []config.Interface{{Name: "eth0"}}},
		}}
		f.sample(t, "switch", now, 0)
		h := f.handler(t)
		page := mustOK(t, h, "/device/192.0.2.20")
		ifaces := between(page, "<h2>Interfaces</h2>", "<section")
		if !strings.Contains(ifaces, `class="nodata">no data<`) || strings.Contains(ifaces, ">up<") {
			t.Fatalf("target no data\n%s", ifaces)
		}
		iface := mustOK(t, h, "/device/192.0.2.20/interface/eth0")
		if !strings.Contains(iface, `id="iface-state"`) || !strings.Contains(iface, `class="iface-state nodata"`) || !strings.Contains(iface, ">no data<") {
			t.Fatalf("interface no data\n%s", iface)
		}
		if strings.Contains(iface, `id="iface-state">up<`) {
			t.Fatalf("interface claimed up\n%s", iface)
		}
	})

	t.Run("link: data with no outage shows up", func(t *testing.T) {
		_, h := ifaceFixture(t, now, "eth0")
		page := mustOK(t, h, "/device/192.0.2.20")
		ifaces := between(page, "<h2>Interfaces</h2>", "<section")
		if !strings.Contains(ifaces, ">up<") || strings.Contains(ifaces, "no data") {
			t.Fatalf("target up\n%s", ifaces)
		}
		iface := mustOK(t, h, "/device/192.0.2.20/interface/eth0")
		if !strings.Contains(iface, `id="iface-state">up<`) {
			t.Fatalf("interface up\n%s", iface)
		}
	})

	t.Run("link: an open outage shows down", func(t *testing.T) {
		f, _ := ifaceFixture(t, now, "eth0")
		f.outage(t, model.Outage{Target: "switch/eth0", Start: now.Add(-time.Minute)})
		h := f.handler(t)
		page := mustOK(t, h, "/device/192.0.2.20")
		ifaces := between(page, "<h2>Interfaces</h2>", "<section")
		if !strings.Contains(ifaces, ">down<") || strings.Contains(ifaces, ">up<") {
			t.Fatalf("target down\n%s", ifaces)
		}
		iface := mustOK(t, h, "/device/192.0.2.20/interface/eth0")
		if !strings.Contains(iface, `id="iface-state">down<`) {
			t.Fatalf("interface down\n%s", iface)
		}
	})

	t.Run("link: skipped SNMP hides state even with no samples", func(t *testing.T) {
		f := newFixture(t, now)
		f.cfg.Targets = []config.Target{{
			Name: "switch", Address: "192.0.2.20", DownAfter: 1, UpAfter: 1,
			SNMP: &config.SNMP{Interfaces: []config.Interface{{Name: "eth0"}}},
		}}
		f.sample(t, "switch", now, 1)
		h := f.handler(t)
		page := mustOK(t, h, "/device/192.0.2.20")
		ifaces := between(page, "<h2>Interfaces</h2>", "<section")
		if !strings.Contains(ifaces, skipPing) || strings.Contains(ifaces, "no data") || strings.Contains(ifaces, ">up<") || strings.Contains(ifaces, ">down<") {
			t.Fatalf("skipped target\n%s", ifaces)
		}
		iface := mustOK(t, h, "/device/192.0.2.20/interface/eth0")
		if !strings.Contains(iface, skipPing) || strings.Contains(iface, `id="iface-state"`) {
			t.Fatalf("skipped interface\n%s", iface)
		}
	})
}

func ifaceChartFrom(t *testing.T, section string) chartSpec {
	t.Helper()
	raw := attr(section, "data-chart")
	if raw == "" {
		t.Fatalf("no data-chart\n%s", section)
	}
	var spec chartSpec
	if err := json.Unmarshal([]byte(html.UnescapeString(raw)), &spec); err != nil {
		t.Fatal(err)
	}
	return spec
}
