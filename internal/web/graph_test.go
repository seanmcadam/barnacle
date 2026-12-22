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
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/seanmcadam/barnacle/internal/config"
)

type readyProbe struct{ err error }

func (p readyProbe) Reachable(context.Context, string) error { return p.err }

func TestHomeGraphs(t *testing.T) {
	now := time.Date(2026, 12, 10, 17, 16, 5, 0, time.UTC)

	t.Run("home: the uplink graph lists the uplinks selected in config", func(t *testing.T) {
		f := newFixture(t, now)
		f.target("gw", "192.0.2.1")
		f.cfg.Targets[0].Display = config.DisplayGraph
		f.cfg.Targets[0].UplinkMetrics = []string{"min", "avg", "max", "loss"}
		f.target("pi", "192.0.2.2")
		body := mustOK(t, f.handler(t), "/")
		uplink := between(body, `id="uplink"`, `</section>`)
		for _, part := range []string{"gw min", "gw avg", "gw max", "gw loss", `data-target="gw"`, "192.0.2.1"} {
			if !strings.Contains(uplink, part) {
				t.Fatalf("uplink missing %q\n%s", part, uplink)
			}
		}
		if strings.Contains(uplink, `target=&#34;gw&#34;`) {
			t.Fatalf("uplink query still uses the config name\n%s", uplink)
		}
		if strings.Contains(uplink, "pi ") {
			t.Fatalf("status device leaked\n%s", uplink)
		}
	})

	t.Run("home: the bandwidth graph lists the selected interfaces, in and out", func(t *testing.T) {
		f := newFixture(t, now)
		f.target("router", "192.0.2.10")
		f.cfg.Targets[0].Display = config.DisplayGraph
		f.cfg.Targets[0].UplinkMetrics = []string{}
		f.cfg.Targets[0].SNMP = &config.SNMP{
			Port: 161, Version: "2c", Community: "public", Timeout: "2s", Retries: 1,
			Interfaces: []config.Interface{{Name: "eth0", Metrics: []string{"in", "out"}}},
		}
		body := mustOK(t, f.handler(t), "/")
		band := between(body, `id="bandwidth"`, `</section>`)
		for _, part := range []string{"router eth0 in", "router eth0 out", `data-interface="eth0"`, `data-metric="in"`, `data-metric="out"`, "192.0.2.10"} {
			if !strings.Contains(band, part) {
				t.Fatalf("bandwidth missing %q\n%s", part, band)
			}
		}
		if strings.Contains(band, `target=&#34;router&#34;`) {
			t.Fatalf("bandwidth query still uses the config name\n%s", band)
		}
		uplink := between(body, `id="uplink"`, `</section>`)
		if strings.Contains(uplink, "eth0") {
			t.Fatalf("interface leaked into uplink\n%s", uplink)
		}
	})

	t.Run("home: each graph's time range is the range the page was given", func(t *testing.T) {
		f := newFixture(t, now)
		f.target("gw", "192.0.2.1")
		body := mustOK(t, f.handler(t), "/?range=7d")
		if strings.Count(body, `data-range="7d"`) != 2 {
			t.Fatalf("ranges\n%s", body)
		}
		for _, id := range []string{"uplink", "bandwidth"} {
			section := between(body, `id="`+id+`"`, `</section>`)
			if !strings.Contains(section, `<p class="range">7d</p>`) {
				t.Fatalf("%s range\n%s", id, section)
			}
		}
		body = mustOK(t, f.handler(t), "/?range=nope")
		if !strings.Contains(body, `data-range="1d"`) {
			t.Fatal("bad range was kept")
		}
	})
}

func TestRenderers(t *testing.T) {
	t.Run("renderer: native and grafana receive the same series list", func(t *testing.T) {
		series := []seriesView{{
			Legend:    "router eth0 in",
			Target:    "router",
			Metric:    "in",
			Interface: "eth0",
			Role:      "in",
			Query:     `if_in_octets_per_second{interface="eth0",target="router"}`,
		}, {
			Legend:    "router eth0 out",
			Target:    "router",
			Metric:    "out",
			Interface: "eth0",
			Role:      "out",
			Query:     `if_out_octets_per_second{interface="eth0",target="router"}`,
		}}
		g := config.Grafana{URL: "http://grafana.example:3000", OrgID: 1, DashboardUID: "barnacle"}
		native := string(draw("bandwidth", "Interface bandwidth", "1d", config.RendererNative, g, series))
		grafana := string(draw("bandwidth", "Interface bandwidth", "1d", config.RendererGrafana, g, series))
		if attr(native, "data-series") == "" || attr(native, "data-series") != attr(grafana, "data-series") {
			t.Fatalf("series\nnative %s\ngrafana %s", native, grafana)
		}
		for _, item := range series {
			esc := html.EscapeString(item.Query)
			if !strings.Contains(native, esc) || !strings.Contains(grafana, esc) {
				t.Fatalf("missing %s", item.Query)
			}
		}
		if !strings.Contains(native, "data-chart") || !strings.Contains(grafana, "/d-solo/") || !strings.Contains(grafana, "panelId=1") {
			t.Fatalf("drawings\n%s\n%s", native, grafana)
		}
	})
}

func TestRendererSession(t *testing.T) {
	now := time.Date(2026, 12, 10, 17, 16, 5, 0, time.UTC)

	t.Run("home: the session toggle renders grafana while the saved graphRenderer stays native", func(t *testing.T) {
		f := graphFixture(t, now)
		path := saveConfig(t, f.cfg)
		h := f.handlerAt(t, path, readyProbe{})
		res := postForm(t, h, "/graph/renderer", url.Values{"renderer": {"grafana"}, "next": {"/"}})
		if res.StatusCode != http.StatusSeeOther {
			t.Fatalf("status %d", res.StatusCode)
		}
		cookie := res.Cookies()
		if len(cookie) != 1 || cookie[0].Name != rendererCookie || cookie[0].Value != "grafana" {
			t.Fatalf("cookie %+v", cookie)
		}
		kept, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(kept), `"graphRenderer": "native"`) {
			t.Fatalf("config rewritten\n%s", kept)
		}
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.AddCookie(cookie[0])
		body := mustOKReq(t, h, req)
		if !strings.Contains(body, `data-renderer="grafana"`) || !strings.Contains(body, "/d-solo/") {
			t.Fatalf("home did not render grafana\n%s", between(body, `id="uplink"`, `</section>`))
		}
		detail := httptest.NewRequest(http.MethodGet, "/graph/uplink", nil)
		detail.AddCookie(cookie[0])
		page := mustOKReq(t, h, detail)
		if !strings.Contains(page, `data-renderer="grafana"`) {
			t.Fatal("detail renderer differs")
		}
	})

	t.Run("home: save-as-default writes the session choice into graphRenderer", func(t *testing.T) {
		f := graphFixture(t, now)
		path := saveConfig(t, f.cfg)
		h := f.handlerAt(t, path, readyProbe{})
		token := csrfFromGET(t, h, "/")
		req := httptest.NewRequest(http.MethodPost, "/graph/renderer", strings.NewReader(url.Values{"save": {"1"}, "next": {"/"}, "csrf": {token}}.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.AddCookie(&http.Cookie{Name: rendererCookie, Value: "grafana"})
		req.AddCookie(&http.Cookie{Name: csrfCookie, Value: token})
		res := do(t, h, req)
		defer func() { _ = res.Body.Close() }()
		if res.StatusCode != http.StatusSeeOther {
			t.Fatalf("status %d", res.StatusCode)
		}
		kept, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(kept), `"graphRenderer": "grafana"`) {
			t.Fatalf("config =\n%s", kept)
		}
	})

	t.Run("home: save-as-default with no renderer cookie keeps a saved grafana graphRenderer", func(t *testing.T) {
		f := graphFixture(t, now)
		f.cfg.GraphRenderer = config.RendererGrafana
		path := saveConfig(t, f.cfg)
		h := f.handlerAt(t, path, readyProbe{})
		res := postForm(t, h, "/graph/renderer", url.Values{"save": {"1"}, "next": {"/"}})
		defer func() { _ = res.Body.Close() }()
		if res.StatusCode != http.StatusSeeOther {
			t.Fatalf("status %d", res.StatusCode)
		}
		kept, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		loaded, err := config.Unmarshal(kept)
		if err != nil {
			t.Fatal(err)
		}
		if loaded.GraphRenderer != config.RendererGrafana {
			t.Fatalf("graphRenderer = %q\n%s", loaded.GraphRenderer, kept)
		}
	})

	t.Run("detail: the graph detail page uses the same session renderer as the home page", func(t *testing.T) {
		f := graphFixture(t, now)
		h := f.handlerAt(t, saveConfig(t, f.cfg), readyProbe{})
		home := httptest.NewRequest(http.MethodGet, "/", nil)
		home.AddCookie(&http.Cookie{Name: rendererCookie, Value: "grafana"})
		detail := httptest.NewRequest(http.MethodGet, "/graph/bandwidth", nil)
		detail.AddCookie(&http.Cookie{Name: rendererCookie, Value: "grafana"})
		if attr(mustOKReq(t, h, home), "data-renderer") != attr(mustOKReq(t, h, detail), "data-renderer") {
			t.Fatal("renderers differ")
		}
	})

	t.Run("home: Grafana unreachable falls back to native and the status bar carries a short note", func(t *testing.T) {
		f := graphFixture(t, now)
		f.cfg.GraphRenderer = config.RendererGrafana
		h := f.handlerAt(t, saveConfig(t, f.cfg), readyProbe{err: errStatus("down")})
		body := mustOK(t, h, "/")
		if !strings.Contains(body, `data-renderer="native"`) || !strings.Contains(statusList(body), "grafana unreachable") {
			t.Fatalf("fallback\n%s", statusList(body))
		}
	})

	t.Run("home: embedding not configured falls back the same way", func(t *testing.T) {
		f := graphFixture(t, now)
		f.cfg.GraphRenderer = config.RendererGrafana
		f.cfg.Grafana.AllowEmbedding = false
		h := f.handlerAt(t, saveConfig(t, f.cfg), readyProbe{})
		body := mustOK(t, h, "/")
		if !strings.Contains(body, `data-renderer="native"`) || !strings.Contains(statusList(body), "grafana embedding off") {
			t.Fatalf("fallback\n%s", statusList(body))
		}
	})
}

func TestSaveSelection(t *testing.T) {
	now := time.Date(2026, 12, 10, 17, 16, 5, 0, time.UTC)
	f := newFixture(t, now)
	f.target("gw", "192.0.2.1")
	path := saveConfig(t, f.cfg)
	h := f.handlerAt(t, path, readyProbe{})
	form := url.Values{}
	form.Set("mode.gw", "graph")
	form.Add("pick.gw", "avg")
	form.Add("pick.gw", "loss")
	res := postForm(t, h, "/graph/uplink/selection", form)
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("status %d", res.StatusCode)
	}
	body := mustOK(t, h, "/")
	uplink := between(body, `id="uplink"`, `</section>`)
	if !strings.Contains(uplink, "gw avg") || !strings.Contains(uplink, "gw loss") || strings.Contains(uplink, "gw min") {
		t.Fatalf("selection\n%s", uplink)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := config.Unmarshal(data)
	if err != nil {
		t.Fatal(err)
	}
	again, err := config.Marshal(loaded)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != string(again) {
		t.Fatalf("selection file is not stable pretty JSON\n%s\n%s", data, again)
	}
}

func TestUplinkSelectionEmpty(t *testing.T) {
	stored := []string{config.UplinkMin, config.UplinkMax}
	cfg := &config.Config{Targets: []config.Target{{
		Name: "gw", Address: "192.0.2.1", Display: config.DisplayGraph,
		UplinkMetrics: append([]string(nil), stored...),
	}}}

	t.Run("selection: status with nothing checked keeps the stored metrics", func(t *testing.T) {
		target := cfg.Targets[0]
		target.Display = config.DisplayStatus
		got := uplinkFromSelection(cfg, target, nil)
		if strings.Join(got, ",") != "min,max" {
			t.Fatalf("status %v", got)
		}
		if strings.Join(cfg.Targets[0].UplinkMetrics, ",") != "min,max" {
			t.Fatal("stored metrics were rewritten before save")
		}
	})

	t.Run("selection: graph with nothing checked saves avg and loss", func(t *testing.T) {
		got := uplinkFromSelection(cfg, cfg.Targets[0], []string{})
		if strings.Join(got, ",") != "avg,loss" {
			t.Fatalf("graph %v", got)
		}
	})

	t.Run("selection: checked boxes replace the stored metrics in either mode", func(t *testing.T) {
		target := cfg.Targets[0]
		target.Display = config.DisplayStatus
		got := uplinkFromSelection(cfg, target, []string{config.UplinkLoss, "nope", config.UplinkLoss})
		if strings.Join(got, ",") != "loss" {
			t.Fatalf("status picks %v", got)
		}
		got = uplinkFromSelection(cfg, cfg.Targets[0], []string{config.UplinkAvg})
		if strings.Join(got, ",") != "avg" {
			t.Fatalf("graph picks %v", got)
		}
	})
}

func TestGraphUncheckedSelection(t *testing.T) {
	now := time.Date(2026, 12, 10, 17, 16, 5, 0, time.UTC)

	t.Run("graph: status mode with no picks keeps avg and loss", func(t *testing.T) {
		f := newFixture(t, now)
		f.target("gw", "192.0.2.1")
		f.cfg.Targets[0].Display = config.DisplayGraph
		f.cfg.Targets[0].UplinkMetrics = []string{config.UplinkAvg, config.UplinkLoss}
		f.target("pi", "192.0.2.2")
		f.cfg.Targets[1].Display = config.DisplayStatus
		f.cfg.Targets[1].UplinkMetrics = []string{config.UplinkMin}
		path := saveConfig(t, f.cfg)
		h := f.handlerAt(t, path, readyProbe{})
		form := url.Values{}
		form.Set("mode.gw", config.DisplayStatus)
		res := postForm(t, h, "/graph/uplink/selection", form)
		if res.StatusCode != http.StatusSeeOther {
			t.Fatalf("status %d", res.StatusCode)
		}
		saved := mustConfig(t, readFile(t, path))
		if saved.Targets[0].Display != config.DisplayStatus || strings.Join(saved.Targets[0].UplinkMetrics, ",") != "avg,loss" {
			t.Fatalf("gw %+v", saved.Targets[0].UplinkMetrics)
		}
		if saved.Targets[1].Display != config.DisplayStatus || strings.Join(saved.Targets[1].UplinkMetrics, ",") != "min" {
			t.Fatalf("untouched %+v", saved.Targets[1])
		}
	})

	t.Run("graph: graph mode with no picks saves avg and loss, including when SNMP is set", func(t *testing.T) {
		f := newFixture(t, now)
		f.target("gw", "192.0.2.1")
		f.cfg.Targets[0].Display = config.DisplayGraph
		f.cfg.Targets[0].UplinkMetrics = []string{config.UplinkMin}
		f.cfg.Targets[0].SNMP = &config.SNMP{
			Port: 161, Version: "2c", Community: "public", Timeout: "2s", Retries: 1,
			Interfaces: []config.Interface{{Name: "eth0", Metrics: []string{"in"}}},
		}
		path := saveConfig(t, f.cfg)
		h := f.handlerAt(t, path, readyProbe{})
		form := url.Values{}
		form.Set("mode.gw", config.DisplayGraph)
		res := postForm(t, h, "/graph/uplink/selection", form)
		if res.StatusCode != http.StatusSeeOther {
			t.Fatalf("status %d", res.StatusCode)
		}
		saved := mustConfig(t, readFile(t, path))
		target := saved.Targets[0]
		if target.Display != config.DisplayGraph || strings.Join(target.UplinkMetrics, ",") != "avg,loss" {
			t.Fatalf("metrics %v", target.UplinkMetrics)
		}
		if target.SNMP == nil || target.SNMP.Interfaces[0].Name != "eth0" {
			t.Fatalf("snmp dropped %+v", target.SNMP)
		}
		body := mustOK(t, h, "/")
		uplink := between(body, `id="uplink"`, `</section>`)
		if !strings.Contains(uplink, "gw avg") || !strings.Contains(uplink, "gw loss") || strings.Contains(uplink, "gw min") {
			t.Fatalf("series\n%s", uplink)
		}
	})

	t.Run("graph: status mode with no picks keeps a non-default stored list", func(t *testing.T) {
		f := newFixture(t, now)
		f.target("gw", "192.0.2.1")
		f.cfg.Targets[0].Display = config.DisplayGraph
		f.cfg.Targets[0].UplinkMetrics = []string{config.UplinkMin, config.UplinkMax}
		path := saveConfig(t, f.cfg)
		h := f.handlerAt(t, path, readyProbe{})
		form := url.Values{}
		form.Set("mode.gw", config.DisplayStatus)
		res := postForm(t, h, "/graph/uplink/selection", form)
		if res.StatusCode != http.StatusSeeOther {
			t.Fatalf("status %d", res.StatusCode)
		}
		saved := mustConfig(t, readFile(t, path))
		if strings.Join(saved.Targets[0].UplinkMetrics, ",") != "min,max" {
			t.Fatalf("stored %v", saved.Targets[0].UplinkMetrics)
		}
		body := mustOK(t, h, "/")
		uplink := between(body, `id="uplink"`, `</section>`)
		if strings.Contains(uplink, "gw min") || strings.Contains(uplink, "gw avg") {
			t.Fatalf("status target was drawn\n%s", uplink)
		}
	})

	t.Run("graph: bandwidth selection keeps an interface name that contains slashes", func(t *testing.T) {
		f := newFixture(t, now)
		f.target("gw", "192.0.2.1")
		f.cfg.Targets[0].Display = config.DisplayGraph
		f.cfg.Targets[0].UplinkMetrics = []string{}
		f.cfg.Targets[0].SNMP = &config.SNMP{
			Port: 161, Version: "2c", Community: "public", Timeout: "2s", Retries: 1,
			Interfaces: []config.Interface{{Name: "GigabitEthernet1/0/1", Metrics: []string{"in", "out"}}},
		}
		path := saveConfig(t, f.cfg)
		h := f.handlerAt(t, path, readyProbe{})
		page := mustOK(t, h, "/graph/bandwidth")
		if !strings.Contains(page, `value="GigabitEthernet1/0/1/in"`) || !strings.Contains(page, `value="GigabitEthernet1/0/1/out"`) {
			t.Fatalf("picks\n%s", page)
		}
		form := url.Values{}
		form.Set("mode.gw", config.DisplayGraph)
		form.Add("pick.gw", "GigabitEthernet1/0/1/in")
		res := postForm(t, h, "/graph/bandwidth/selection", form)
		if res.StatusCode != http.StatusSeeOther {
			t.Fatalf("status %d", res.StatusCode)
		}
		saved := mustConfig(t, readFile(t, path))
		got := saved.Targets[0].SNMP.Interfaces[0]
		if got.Name != "GigabitEthernet1/0/1" || strings.Join(got.Metrics, ",") != "in" {
			t.Fatalf("saved %+v", got)
		}
	})
}

func graphFixture(t *testing.T, now time.Time) *fixture {
	t.Helper()
	f := newFixture(t, now)
	f.cfg.GraphRenderer = config.RendererNative
	f.cfg.Grafana = config.Grafana{URL: "http://grafana.example:3000", OrgID: 1, DashboardUID: "barnacle", AllowEmbedding: true}
	f.target("gw", "192.0.2.1")
	f.cfg.Targets[0].Display = config.DisplayGraph
	f.cfg.Targets[0].UplinkMetrics = []string{"avg"}
	f.target("router", "192.0.2.10")
	f.cfg.Targets[1].Display = config.DisplayGraph
	f.cfg.Targets[1].UplinkMetrics = []string{}
	f.cfg.Targets[1].SNMP = &config.SNMP{
		Port: 161, Version: "2c", Community: "public", Timeout: "2s", Retries: 1,
		Interfaces: []config.Interface{{Name: "eth0", Metrics: []string{"in", "out"}}},
	}
	return f
}

func (f *fixture) handlerAt(t *testing.T, path string, probe Reachability) http.Handler {
	t.Helper()
	loc := time.UTC
	srv, err := New(Options{
		Store:      f.store,
		Config:     f.cfg,
		Clock:      f.clk,
		Location:   loc,
		Persistent: f.persistent,
		Auth:       f.authn,
		Login:      f.login,
		Extra:      f.extra,
		ConfigPath: path,
		Probe:      probe,
	})
	if err != nil {
		t.Fatal(err)
	}
	return srv.Handler()
}

func saveConfig(t *testing.T, cfg config.Config) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.json")
	if err := config.Save(path, cfg); err != nil {
		t.Fatal(err)
	}
	return path
}

func postForm(t *testing.T, h http.Handler, path string, form url.Values) *http.Response {
	t.Helper()
	token := csrfFromGET(t, h, "/")
	if form.Get("csrf") == "" {
		form = cloneValues(form)
		form.Set("csrf", token)
	}
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(&http.Cookie{Name: csrfCookie, Value: token})
	return do(t, h, req)
}

func csrfFromGET(t *testing.T, h http.Handler, path string) string {
	t.Helper()
	res := do(t, h, httptest.NewRequest(http.MethodGet, path, nil))
	defer func() { _ = res.Body.Close() }()
	return csrfOf(t, res)
}

func cloneValues(form url.Values) url.Values {
	out := make(url.Values, len(form))
	for key, values := range form {
		out[key] = append([]string(nil), values...)
	}
	return out
}

func mustOKReq(t *testing.T, h http.Handler, req *http.Request) string {
	t.Helper()
	res := do(t, h, req)
	defer func() { _ = res.Body.Close() }()
	body, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	if res.StatusCode != http.StatusOK {
		t.Fatalf("%s: %d\n%s", req.URL.Path, res.StatusCode, body)
	}
	return string(body)
}

func attr(body, name string) string {
	key := name + `="`
	i := strings.Index(body, key)
	if i < 0 {
		return ""
	}
	rest := body[i+len(key):]
	j := strings.Index(rest, `"`)
	if j < 0 {
		return ""
	}
	return rest[:j]
}
