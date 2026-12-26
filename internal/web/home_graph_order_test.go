// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package web

import (
	"bytes"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/seanmcadam/barnacle/internal/config"
)

func TestApplyHomeGraphOrder(t *testing.T) {
	graphs := []graphView{
		{ID: "uplink-gw"},
		{ID: "bandwidth-gw"},
		{ID: "uplink-pi"},
	}

	t.Run("saved order rearranges the visible graphs", func(t *testing.T) {
		got := applyHomeGraphOrder(graphs, []string{"uplink-pi", "uplink-gw", "bandwidth-gw"})
		if graphIDs(got) != "uplink-pi,uplink-gw,bandwidth-gw" {
			t.Fatalf("order %s", graphIDs(got))
		}
	})

	t.Run("unknown and duplicate ids append the rest", func(t *testing.T) {
		got := applyHomeGraphOrder(graphs, []string{"uplink-pi", "gone", "uplink-pi", "  ", "bandwidth-gw"})
		if graphIDs(got) != "uplink-pi,bandwidth-gw,uplink-gw" {
			t.Fatalf("order %s", graphIDs(got))
		}
	})

	t.Run("a newly added graph stays at the end", func(t *testing.T) {
		got := applyHomeGraphOrder(graphs, []string{"bandwidth-gw", "uplink-gw"})
		if graphIDs(got) != "bandwidth-gw,uplink-gw,uplink-pi" {
			t.Fatalf("order %s", graphIDs(got))
		}
	})
}

func TestMergeHomeGraphOrder(t *testing.T) {
	known := []string{"uplink-gw", "bandwidth-gw", "uplink-pi", "bandwidth-pi"}

	t.Run("visible reorder keeps a hidden graph in its slot", func(t *testing.T) {
		got := mergeHomeGraphOrder(known, []string{"uplink-pi", "uplink-gw", "bandwidth-pi"}, known)
		if strings.Join(got, ",") != "uplink-pi,bandwidth-gw,uplink-gw,bandwidth-pi" {
			t.Fatalf("merged %v", got)
		}
	})

	t.Run("unknown posted ids are ignored and missing graphs append", func(t *testing.T) {
		got := mergeHomeGraphOrder(nil, []string{"uplink-pi", "ghost", "uplink-pi", "uplink-gw"}, known)
		if strings.Join(got, ",") != "uplink-pi,bandwidth-gw,uplink-gw,bandwidth-pi" {
			t.Fatalf("merged %v", got)
		}
	})

	t.Run("the default order is omitted", func(t *testing.T) {
		got := mergeHomeGraphOrder(nil, known, known)
		if got != nil {
			t.Fatalf("default written %v", got)
		}
	})

	t.Run("a removed target is dropped and a new target is appended", func(t *testing.T) {
		prev := []string{"uplink-gone", "bandwidth-gw", "uplink-gw"}
		nextKnown := []string{"uplink-gw", "bandwidth-gw", "uplink-nas", "bandwidth-nas"}
		got := mergeHomeGraphOrder(prev, []string{"bandwidth-gw", "uplink-gw"}, nextKnown)
		if strings.Join(got, ",") != "bandwidth-gw,uplink-gw,uplink-nas,bandwidth-nas" {
			t.Fatalf("merged %v", got)
		}
	})
}

func TestHomeGraphOrder(t *testing.T) {
	now := wireNow()

	t.Run("home: graphs carry ids and the reorder script posts the graph order", func(t *testing.T) {
		f := homeGraphOrderFixture(t, now)
		body := mustOK(t, f.handler(t), "/")
		for _, part := range []string{
			`id="home-target-graphs"`,
			`data-graph="uplink-gw"`,
			`data-graph="bandwidth-gw"`,
			`data-graph="uplink-pi"`,
			`src="/static/reorder.js"`,
			`<p class="addr">192.0.2.1</p>`,
			`home-graph-disable`,
			`id="home-ranges"`,
		} {
			if !strings.Contains(body, part) {
				t.Fatalf("home missing %q\n%s", part, body)
			}
		}
		if graphBoxOrder(body) != "uplink-gw,bandwidth-gw,uplink-pi" {
			t.Fatalf("default order %s\n%s", graphBoxOrder(body), body)
		}
		code, script := get(t, f.handler(t), "/static/reorder.js")
		if code != 200 || !strings.Contains(script, "/home-graphs/order") {
			t.Fatalf("reorder.js %d\n%s", code, script)
		}
	})

	t.Run("order: POST without CSRF is refused and a valid token persists pretty JSON", func(t *testing.T) {
		f := homeGraphOrderFixture(t, now)
		path := saveConfig(t, f.cfg)
		h := f.handlerAt(t, path, nil)
		token := csrfFromGET(t, h, "/")
		before := readFile(t, path)

		denied := postFormCookie(t, h, "/home-graphs/order", token, url.Values{
			"csrf": {"ffffffffffffffffffffffffffffffff"}, "order": {"uplink-pi", "uplink-gw", "bandwidth-gw"}, "next": {"/"},
		})
		if denied.StatusCode != http.StatusForbidden {
			t.Fatalf("csrf %d %s", denied.StatusCode, readBody(t, denied))
		}
		_ = denied.Body.Close()
		missing := postFormCookie(t, h, "/home-graphs/order", token, url.Values{
			"order": {"uplink-pi", "uplink-gw", "bandwidth-gw"}, "next": {"/"},
		})
		if missing.StatusCode != http.StatusForbidden {
			t.Fatalf("missing csrf %d %s", missing.StatusCode, readBody(t, missing))
		}
		_ = missing.Body.Close()
		if !bytes.Equal(before, readFile(t, path)) {
			t.Fatal("csrf failure wrote config")
		}

		ok := postFormCookie(t, h, "/home-graphs/order", token, url.Values{
			"csrf": {token}, "order": {"uplink-pi", "bandwidth-gw", "uplink-gw"}, "next": {"/?range=7d"},
		})
		if ok.StatusCode != http.StatusSeeOther || ok.Header.Get("Location") != "/?range=7d" {
			t.Fatalf("reorder %d %s", ok.StatusCode, ok.Header.Get("Location"))
		}
		_ = ok.Body.Close()

		saved := readFile(t, path)
		if !bytes.HasPrefix(saved, []byte("{\n  \"")) || saved[len(saved)-1] != '\n' {
			t.Fatalf("not pretty JSON\n%s", saved)
		}
		got := mustConfig(t, saved)
		if strings.Join(got.HomeGraphOrder, ",") != "uplink-pi,bandwidth-gw,uplink-gw,bandwidth-pi" {
			t.Fatalf("saved order %v\n%s", got.HomeGraphOrder, saved)
		}

		home := mustOK(t, h, "/")
		if graphBoxOrder(home) != "uplink-pi,bandwidth-gw,uplink-gw" {
			t.Fatalf("home order %s\n%s", graphBoxOrder(home), home)
		}
		uplink := between(home, `id="uplink-pi"`, `</section>`)
		if !strings.Contains(uplink, `<p class="addr">192.0.2.2</p>`) || !strings.Contains(uplink, `home-graph-disable`) {
			t.Fatalf("reordered graph lost subtitle or disable\n%s", uplink)
		}
		if !strings.Contains(uplink, `aria-label="Time range"`) {
			t.Fatalf("reordered graph lost range picker\n%s", uplink)
		}

		f.cfg = mustConfig(t, saved)
		restarted := f.handlerAt(t, path, nil)
		again := mustOK(t, restarted, "/")
		if graphBoxOrder(again) != "uplink-pi,bandwidth-gw,uplink-gw" {
			t.Fatalf("restart order %s\n%s", graphBoxOrder(again), again)
		}
	})

	t.Run("order: a disabled graph keeps its slot when it is shown again", func(t *testing.T) {
		f := homeGraphOrderFixture(t, now)
		path := saveConfig(t, f.cfg)
		h := f.handlerAt(t, path, nil)
		token := csrfFromGET(t, h, "/")
		ok := postFormCookie(t, h, "/home-graphs/order", token, url.Values{
			"csrf": {token}, "order": {"uplink-pi", "bandwidth-gw", "uplink-gw"}, "next": {"/"},
		})
		if ok.StatusCode != http.StatusSeeOther {
			t.Fatalf("reorder %d %s", ok.StatusCode, readBody(t, ok))
		}
		_ = ok.Body.Close()

		off := postFormCookie(t, h, "/device/192.0.2.1/home-graph", token, url.Values{
			"csrf": {token}, "kind": {"bandwidth"}, "disabled": {"1"}, "next": {"/"},
		})
		if off.StatusCode != http.StatusSeeOther {
			t.Fatalf("disable %d %s", off.StatusCode, readBody(t, off))
		}
		_ = off.Body.Close()
		hidden := mustOK(t, h, "/")
		if graphBoxOrder(hidden) != "uplink-pi,uplink-gw" {
			t.Fatalf("hidden order %s\n%s", graphBoxOrder(hidden), hidden)
		}

		token = csrfFromGET(t, h, "/")
		moved := postFormCookie(t, h, "/home-graphs/order", token, url.Values{
			"csrf": {token}, "order": {"uplink-gw", "uplink-pi"}, "next": {"/"},
		})
		if moved.StatusCode != http.StatusSeeOther {
			t.Fatalf("reorder hidden %d %s", moved.StatusCode, readBody(t, moved))
		}
		_ = moved.Body.Close()

		on := postFormCookie(t, h, "/device/192.0.2.1/home-graph", token, url.Values{
			"csrf": {token}, "kind": {"bandwidth"}, "disabled": {"0"}, "next": {"/"},
		})
		if on.StatusCode != http.StatusSeeOther {
			t.Fatalf("enable %d %s", on.StatusCode, readBody(t, on))
		}
		_ = on.Body.Close()
		shown := mustOK(t, h, "/")
		if graphBoxOrder(shown) != "uplink-gw,bandwidth-gw,uplink-pi" {
			t.Fatalf("restored order %s\n%s", graphBoxOrder(shown), shown)
		}
	})

	t.Run("order: a new target graph is appended and a removed id is ignored", func(t *testing.T) {
		f := homeGraphOrderFixture(t, now)
		f.cfg.HomeGraphOrder = []string{"uplink-gone", "uplink-pi", "bandwidth-gw", "uplink-gw"}
		body := mustOK(t, f.handler(t), "/")
		if graphBoxOrder(body) != "uplink-pi,bandwidth-gw,uplink-gw" {
			t.Fatalf("stale order %s\n%s", graphBoxOrder(body), body)
		}

		f.target("nas", "192.0.2.3")
		f.cfg.Targets[2].Display = config.DisplayGraph
		f.cfg.Targets[2].UplinkMetrics = []string{config.UplinkAvg}
		added := mustOK(t, f.handler(t), "/")
		if graphBoxOrder(added) != "uplink-pi,bandwidth-gw,uplink-gw,uplink-nas" {
			t.Fatalf("added order %s\n%s", graphBoxOrder(added), added)
		}
	})

	t.Run("order: a missing config path is refused", func(t *testing.T) {
		f := homeGraphOrderFixture(t, now)
		h := f.handler(t)
		token := csrfFromGET(t, h, "/")
		res := postFormCookie(t, h, "/home-graphs/order", token, url.Values{
			"csrf": {token}, "order": {"uplink-pi", "uplink-gw", "bandwidth-gw"}, "next": {"/"},
		})
		if res.StatusCode != http.StatusBadRequest {
			t.Fatalf("no path %d %s", res.StatusCode, readBody(t, res))
		}
		_ = res.Body.Close()
		home := mustOK(t, h, "/")
		if graphBoxOrder(home) != "uplink-gw,bandwidth-gw,uplink-pi" {
			t.Fatalf("order changed without a config path: %s", graphBoxOrder(home))
		}
	})

	t.Run("editor: saving another section keeps homeGraphOrder", func(t *testing.T) {
		cfg := config.Default()
		cfg.Targets = []config.Target{{
			Name: "gw", Address: "192.0.2.1", Display: config.DisplayGraph,
			DownAfter: 3, UpAfter: 2, UplinkMetrics: []string{config.UplinkAvg},
		}}
		cfg.HomeGraphOrder = []string{"bandwidth-gw", "uplink-gw"}
		h, path := editorHandler(t, cfg)
		token := csrfOf(t, editorGet(t, h, "/config?section=general"))
		save := postFormCookie(t, h, "/config/general", token, url.Values{
			"csrf": {token}, "section": {"general"}, "clock": {"24"}, "listen": {":8080"},
			"interval": {"30s"}, "retentionMetrics": {"90d"}, "retentionEvents": {"30d"},
			"notifier": {"null"}, "graphRenderer": {"native"},
		})
		if save.StatusCode != http.StatusSeeOther {
			t.Fatalf("save %d %s", save.StatusCode, readBody(t, save))
		}
		saved, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		got, err := config.Unmarshal(saved)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Join(got.HomeGraphOrder, ",") != "bandwidth-gw,uplink-gw" {
			t.Fatalf("editor dropped order %v\n%s", got.HomeGraphOrder, saved)
		}
	})
}

func homeGraphOrderFixture(t *testing.T, now time.Time) *fixture {
	t.Helper()
	f := newFixture(t, now)
	f.target("gw", "192.0.2.1")
	f.cfg.Targets[0].Display = config.DisplayGraph
	f.cfg.Targets[0].UplinkMetrics = []string{config.UplinkAvg}
	f.cfg.Targets[0].SNMP = &config.SNMP{
		Port: 161, Version: "2c", Community: "public", Timeout: "2s", Retries: 1,
		Interfaces: []config.Interface{{Name: "eth0", Metrics: []string{"in", "out"}}},
	}
	f.target("pi", "192.0.2.2")
	f.cfg.Targets[1].Display = config.DisplayGraph
	f.cfg.Targets[1].UplinkMetrics = []string{config.UplinkAvg}
	return f
}

func graphIDs(graphs []graphView) string {
	ids := make([]string, len(graphs))
	for i, graph := range graphs {
		ids[i] = graph.ID
	}
	return strings.Join(ids, ",")
}

func graphBoxOrder(body string) string {
	var ids []string
	rest := body
	for {
		const key = `data-graph="`
		i := strings.Index(rest, key)
		if i < 0 {
			break
		}
		rest = rest[i+len(key):]
		j := strings.Index(rest, `"`)
		if j < 0 {
			break
		}
		ids = append(ids, rest[:j])
		rest = rest[j+1:]
	}
	return strings.Join(ids, ",")
}
