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
	"net/url"
	"strings"
	"testing"

	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/model"
)

func TestHomeGraphsPickEmptyStates(t *testing.T) {
	t.Run("editor: homepage graphs asks for a target when none are configured", func(t *testing.T) {
		cfg := config.Default()
		cfg.Timezone = "UTC"
		h, _ := editorHandler(t, cfg)
		page := string(readBody(t, editorGet(t, h, "/config?section=homegraphs")))
		if !strings.Contains(page, "Add a target before choosing homepage graphs.") {
			t.Fatalf("empty config\n%s", page)
		}
		if strings.Contains(page, `name="graph"`) {
			t.Fatalf("graph toggles on empty config\n%s", page)
		}
	})

	t.Run("a target with no ping, SNMP, SSH, or checks has no graphs to pick", func(t *testing.T) {
		off := false
		cfg := config.Default()
		cfg.Targets = []config.Target{{
			Name: "idle", Address: "192.0.2.8", Ping: &off, DownAfter: 1, UpAfter: 1,
		}}
		pick := homeGraphsPickFrom(cfg, nil)
		if pick.Empty != "This target has no ping, SNMP, SSH, or check series to graph." {
			t.Fatalf("idle pick %+v", pick)
		}
		if len(pick.Graphs) != 0 {
			t.Fatalf("idle graphs %+v", pick.Graphs)
		}
	})

	t.Run("editor: an unknown target query falls back to the first target", func(t *testing.T) {
		cfg := config.Default()
		cfg.Timezone = "UTC"
		cfg.Targets = []config.Target{
			{Name: "gw", Address: "192.0.2.1", DownAfter: 1, UpAfter: 1},
			{Name: "pi", Address: "192.0.2.2", DownAfter: 1, UpAfter: 1},
		}
		h, _ := editorHandler(t, cfg)
		page := string(readBody(t, editorGet(t, h, "/config?section=homegraphs&target=missing")))
		if !strings.Contains(page, `value="gw" selected`) || strings.Contains(page, `value="pi" selected`) {
			t.Fatalf("fallback\n%s", page)
		}
	})
}

func TestHomeGraphChoicesRows(t *testing.T) {
	t.Run("editor: SSH, DNS, HTTP, host, and Starlink rows appear for a matching target", func(t *testing.T) {
		cfg := config.Default()
		cfg.Timezone = "UTC"
		cfg.Host.Enabled = true
		cfg.KeyStore.Keys = []config.KeyRef{{ID: "pi"}}
		cfg.Targets = []config.Target{
			{
				Name: "loop", Address: "127.0.0.1", DownAfter: 1, UpAfter: 1,
				SSH: &config.SSH{User: "barnacle", Port: 22, KeyID: "pi", Profile: config.ProfileLinux, Timeout: "10s"},
				Checks: []config.Check{
					{Name: "lookup", Kind: config.KindDNS, Server: "127.0.0.1", Query: "example.com", DownAfter: 1, UpAfter: 1, Timeout: "5s"},
					{Name: "admin", Kind: config.KindHTTP, URL: "https://127.0.0.1/admin", DownAfter: 1, UpAfter: 1, Timeout: "5s"},
				},
				SNMP: &config.SNMP{
					Version: config.SNMPV2c, Community: "public",
					Interfaces: []config.Interface{{Name: "eth0", Label: "WAN"}},
				},
			},
			{Name: "dish-box", Address: "192.168.100.1", DownAfter: 1, UpAfter: 1},
			{Name: "192.0.2.9", Address: "192.0.2.9", DownAfter: 1, UpAfter: 1},
			{Address: "192.0.2.10", DownAfter: 1, UpAfter: 1},
		}
		cfg.Starlink = []config.StarlinkDish{
			{Name: "loop-dish", Address: "127.0.0.1:9200", Display: config.DisplayStatus, DownAfter: 1, UpAfter: 1, Timeout: "5s", StatusInterval: "15s", HistoryInterval: "5m", MapInterval: "1h"},
			{Name: "yard", Address: "192.168.100.1:9200", Display: config.DisplayStatus, DownAfter: 1, UpAfter: 1, Timeout: "5s", StatusInterval: "15s", HistoryInterval: "5m", MapInterval: "1h"},
			{Name: "spare"},
		}
		h, _ := editorHandler(t, cfg)

		host := string(readBody(t, editorGet(t, h, "/config?section=homegraphs&target=loop")))
		for _, part := range []string{
			"loop (127.0.0.1)",
			"SSH CPU", "SSH load",
			"lookup DNS lookup", "lookup DNS ok",
			"admin HTTP time", "admin HTTP ok", "admin certificate days",
			"WAN bandwidth in",
			"Host CPU", "Host load", "Host memory",
			"Starlink latency", "Starlink drop rate", "Starlink downlink", "Starlink uplink",
		} {
			if !strings.Contains(host, part) {
				t.Fatalf("host missing %q\n%s", part, host)
			}
		}

		dish := string(readBody(t, editorGet(t, h, "/config?section=homegraphs&target=dish-box")))
		if !strings.Contains(dish, "Starlink latency") {
			t.Fatalf("default dish address\n%s", dish)
		}

		same := string(readBody(t, editorGet(t, h, "/config?section=homegraphs&target=192.0.2.9")))
		if !strings.Contains(same, ">192.0.2.9</option>") || strings.Contains(same, "192.0.2.9 (192.0.2.9)") {
			t.Fatalf("name equals address\n%s", same)
		}

		unnamed := string(readBody(t, editorGet(t, h, "/config?section=homegraphs&target=192.0.2.10")))
		if !strings.Contains(unnamed, ">192.0.2.10</option>") {
			t.Fatalf("unnamed target\n%s", unnamed)
		}
	})

	t.Run("editor: host rows stay hidden when the host collector is off", func(t *testing.T) {
		cfg := config.Default()
		cfg.Timezone = "UTC"
		cfg.Targets = []config.Target{{Name: "host", Address: "192.0.2.1", DownAfter: 1, UpAfter: 1}}
		h, _ := editorHandler(t, cfg)
		page := string(readBody(t, editorGet(t, h, "/config?section=homegraphs")))
		if strings.Contains(page, "Host CPU") {
			t.Fatalf("host rows with collector off\n%s", page)
		}
	})

	t.Run("editor: a saved series that is no longer a live choice stays listed", func(t *testing.T) {
		cfg := config.Default()
		cfg.Timezone = "UTC"
		cfg.Targets = []config.Target{{
			Name: "gw", Address: "192.0.2.1", DownAfter: 1, UpAfter: 1,
		}}
		cfg.HomeGraphs = &config.HomeGraphs{Groups: []config.HomeGraphGroup{{
			ID: "home", Title: "Homepage", Order: 1,
			Graphs: []config.HomeGraph{{
				Title:  "CPU",
				Series: []config.HomeSeries{{Target: "gw", Metric: model.MetricCPUPercent}},
			}},
		}}}
		h, path := editorHandler(t, cfg)
		page := string(readBody(t, editorGet(t, h, "/config?section=homegraphs")))
		if !strings.Contains(page, model.MetricCPUPercent) || !strings.Contains(page, `checked`) {
			t.Fatalf("saved series missing\n%s", page)
		}
		token := csrfOf(t, editorGet(t, h, "/config?section=homegraphs"))
		keep := postFormCookie(t, h, "/config/homegraphs/target", token, url.Values{
			"csrf": {token}, "section": {configSectionHomeGraphs}, "target": {"gw"},
			"graph": {
				homeGraphChoiceID(homeGraphChoice{Metric: model.MetricPingRTTAvg}),
				homeGraphChoiceID(homeGraphChoice{Metric: model.MetricCPUPercent}),
			},
		})
		if keep.StatusCode != http.StatusSeeOther {
			t.Fatalf("keep %d %s", keep.StatusCode, readBody(t, keep))
		}
		saved := mustConfig(t, readFile(t, path))
		if !homeGraphChoiceOn(saved, saved.Targets[0], homeGraphChoice{Metric: model.MetricCPUPercent}) {
			t.Fatalf("saved series dropped %+v", saved.HomeGraphs)
		}
	})
}

func TestStarlinkMatchesTarget(t *testing.T) {
	target := config.Target{Name: "gw", Address: "192.0.2.1"}
	cases := []struct {
		name string
		dish config.StarlinkDish
		want bool
	}{
		{"schedule name", config.StarlinkDish{Name: "gw", Address: "10.0.0.2:9200"}, true},
		{"target name", config.StarlinkDish{Name: "gw", Address: "10.0.0.3:9200"}, true},
		{"literal address", config.StarlinkDish{Name: "yard", Address: "192.0.2.1:9200"}, true},
		{"default address unused", config.StarlinkDish{Name: "spare"}, false},
		{"other dish", config.StarlinkDish{Name: "yard", Address: "10.0.0.4:9200"}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := starlinkMatchesTarget(tc.dish, target); got != tc.want {
				t.Fatalf("match %v want %v", got, tc.want)
			}
		})
	}
	if !starlinkMatchesTarget(config.StarlinkDish{Name: "spare"}, config.Target{Name: "box", Address: "192.168.100.1"}) {
		t.Fatal("empty dish address should use the default dish IP")
	}
}

func TestMatchingHomeChecks(t *testing.T) {
	target := config.Target{Checks: []config.Check{
		{Name: "lookup", Kind: config.KindDNS},
		{Name: "admin", Kind: config.KindHTTP},
		{Name: "docs", Kind: config.KindHTTP},
	}}
	if got := matchingHomeChecks(target, model.MetricDNSLookup); strings.Join(got, ",") != "lookup" {
		t.Fatalf("dns %v", got)
	}
	if got := matchingHomeChecks(target, model.MetricHTTPTotal); strings.Join(got, ",") != "admin,docs" {
		t.Fatalf("http %v", got)
	}
	if got := matchingHomeChecks(target, model.MetricProbeFail); strings.Join(got, ",") != "lookup,admin,docs" {
		t.Fatalf("probe %v", got)
	}
	if got := matchingHomeChecks(target, model.MetricPingRTTAvg); got != nil {
		t.Fatalf("ping %v", got)
	}

	choices := homeGraphChoices(config.Default(), config.Target{
		Name: "skip", Address: "192.0.2.8",
		SNMP:   &config.SNMP{Interfaces: []config.Interface{{Name: ""}, {Name: "eth0"}}},
		Checks: []config.Check{{Name: ""}, {Name: "lookup", Kind: config.KindDNS}},
	})
	var labels []string
	for _, choice := range choices {
		labels = append(labels, choice.Label)
	}
	joined := strings.Join(labels, ",")
	if !strings.Contains(joined, "eth0 bandwidth in") || !strings.Contains(joined, "lookup DNS lookup") {
		t.Fatalf("choices %v", labels)
	}
	for _, label := range labels {
		if strings.HasPrefix(label, " bandwidth") || strings.HasPrefix(label, " DNS") {
			t.Fatalf("blank name listed %v", labels)
		}
	}

	t.Run("editor: an omitted check on a saved HTTP series selects the only matching check", func(t *testing.T) {
		cfg := config.Default()
		cfg.Timezone = "UTC"
		cfg.Targets = []config.Target{{
			Name: "gw", Address: "192.0.2.1", DownAfter: 1, UpAfter: 1,
			Checks: []config.Check{{Name: "admin", Kind: config.KindHTTP, URL: "https://192.0.2.1/admin", DownAfter: 1, UpAfter: 1, Timeout: "5s"}},
		}}
		cfg.HomeGraphs = &config.HomeGraphs{Groups: []config.HomeGraphGroup{{
			ID: "home", Title: "Homepage", Order: 1,
			Graphs: []config.HomeGraph{{
				Title:  "Admin",
				Series: []config.HomeSeries{{Target: "gw", Metric: model.MetricHTTPTotal}},
			}},
		}}}
		h, _ := editorHandler(t, cfg)
		page := string(readBody(t, editorGet(t, h, "/config?section=homegraphs")))
		if !strings.Contains(page, "admin HTTP time") || !strings.Contains(page, "checked") {
			t.Fatalf("omitted check not selected\n%s", page)
		}
	})

	t.Run("an omitted check stays unmatched when two HTTP checks exist", func(t *testing.T) {
		cfg := config.Default()
		cfg.Targets = []config.Target{{
			Name: "gw", Address: "192.0.2.1", DownAfter: 1, UpAfter: 1,
			Checks: []config.Check{
				{Name: "admin", Kind: config.KindHTTP, URL: "https://192.0.2.1/admin"},
				{Name: "docs", Kind: config.KindHTTP, URL: "https://192.0.2.1/docs"},
			},
		}}
		cfg.HomeGraphs = &config.HomeGraphs{Groups: []config.HomeGraphGroup{{
			ID: "home", Title: "Homepage", Order: 1,
			Graphs: []config.HomeGraph{{
				Title:  "HTTP",
				Series: []config.HomeSeries{{Target: "gw", Metric: model.MetricHTTPTotal}},
			}},
		}}}
		if homeGraphChoiceOn(cfg, cfg.Targets[0], homeGraphChoice{Metric: model.MetricHTTPTotal, Check: "admin"}) {
			t.Fatal("ambiguous omitted check selected admin")
		}
		if homeGraphChoiceOn(cfg, cfg.Targets[0], homeGraphChoice{Metric: model.MetricHTTPTotal, Check: "docs"}) {
			t.Fatal("ambiguous omitted check selected docs")
		}
		pick := homeGraphsPickFrom(cfg, nil)
		for _, graph := range pick.Graphs {
			if graph.On && (graph.Label == "admin HTTP time" || graph.Label == "docs HTTP time") {
				t.Fatalf("ambiguous series checked %+v", graph)
			}
		}
	})
}

func TestApplyHomeGraphPickRejects(t *testing.T) {
	cfg := config.Default()
	cfg.Timezone = "UTC"
	cfg.Targets = []config.Target{{Name: "gw", Address: "192.0.2.1", DownAfter: 1, UpAfter: 1}}
	h, path := editorHandler(t, cfg)
	token := csrfOf(t, editorGet(t, h, "/config?section=homegraphs"))
	before := readFile(t, path)

	reject := func(form url.Values, want string) {
		t.Helper()
		form.Set("csrf", token)
		form.Set("section", configSectionHomeGraphs)
		res := postFormCookie(t, h, "/config/homegraphs/target", token, form)
		body := html.UnescapeString(string(readBody(t, res)))
		if res.StatusCode != http.StatusBadRequest || !strings.Contains(body, want) {
			t.Fatalf("reject %d %s want %q", res.StatusCode, body, want)
		}
		if string(before) != string(readFile(t, path)) {
			t.Fatal("rejected pick wrote the file")
		}
	}

	reject(url.Values{"target": {"gw"}, "graph": {"not-a-graph"}}, "homepage graph")
	reject(url.Values{"target": {"gw"}, "graph": {"|eth0|"}}, "homepage graph")
	reject(url.Values{
		"target": {"gw"},
		"graph":  {homeGraphChoiceID(homeGraphChoice{Metric: model.MetricIfInOctets, Interface: "eth0"})},
	}, "not available")
	reject(url.Values{
		"target": {"gw"},
		"graph":  {homeGraphChoiceID(homeGraphChoice{Metric: model.MetricCPUPercent})},
	}, "not available")
}

func TestApplyHomeGraphPickGroups(t *testing.T) {
	t.Run("pick: a missing selected group writes into the first remaining group", func(t *testing.T) {
		cfg := config.Default()
		cfg.Targets = []config.Target{{Name: "gw", Address: "192.0.2.1", DownAfter: 1, UpAfter: 1}}
		cfg.HomeGraphs = &config.HomeGraphs{
			SelectedGroup: "gone",
			Groups: []config.HomeGraphGroup{{
				ID: "kept", Title: "Kept", Order: 1,
				Graphs: []config.HomeGraph{{Title: "Other", Series: []config.HomeSeries{{Target: "gw", Metric: model.MetricPingLoss}}}},
			}},
		}
		if err := applyHomeGraphPick(&cfg, url.Values{
			"target": {"gw"},
			"graph": {
				homeGraphChoiceID(homeGraphChoice{Metric: model.MetricPingLoss}),
				homeGraphChoiceID(homeGraphChoice{Metric: model.MetricPingRTTAvg}),
			},
		}); err != nil {
			t.Fatal(err)
		}
		if cfg.HomeGraphs == nil || cfg.HomeGraphs.Groups[0].ID != "kept" {
			t.Fatalf("group %+v", cfg.HomeGraphs)
		}
		if !homeGraphChoiceOn(cfg, cfg.Targets[0], homeGraphChoice{Metric: model.MetricPingRTTAvg}) {
			t.Fatalf("avg missing %+v", cfg.HomeGraphs)
		}
	})

	t.Run("pick: clearing the last graph drops the homeGraphs block", func(t *testing.T) {
		cfg := config.Default()
		cfg.Targets = []config.Target{{Name: "gw", Address: "192.0.2.1", DownAfter: 1, UpAfter: 1}}
		cfg.HomeGraphs = &config.HomeGraphs{
			SelectedGroup: "home",
			Groups: []config.HomeGraphGroup{{
				ID: "home", Title: "Homepage", Order: 1,
				Graphs: []config.HomeGraph{{Title: "Avg", Series: []config.HomeSeries{{Target: "gw", Metric: model.MetricPingRTTAvg}}}},
			}},
		}
		if err := applyHomeGraphPick(&cfg, url.Values{"target": {"gw"}}); err != nil {
			t.Fatal(err)
		}
		if cfg.HomeGraphs != nil {
			t.Fatalf("cleared %+v", cfg.HomeGraphs)
		}
	})

	t.Run("pick: an empty groups list gets a homepage group", func(t *testing.T) {
		cfg := config.Default()
		cfg.Targets = []config.Target{{Name: "gw", Address: "192.0.2.1", DownAfter: 1, UpAfter: 1}}
		cfg.HomeGraphs = &config.HomeGraphs{Groups: []config.HomeGraphGroup{}}
		if err := applyHomeGraphPick(&cfg, url.Values{
			"target": {"gw"},
			"graph":  {homeGraphChoiceID(homeGraphChoice{Metric: model.MetricPingRTTAvg})},
		}); err != nil {
			t.Fatal(err)
		}
		if cfg.HomeGraphs == nil || len(cfg.HomeGraphs.Groups) != 1 || cfg.HomeGraphs.SelectedGroup != homeGraphPickGroup {
			t.Fatalf("created %+v", cfg.HomeGraphs)
		}
	})
}

func TestHomeGraphChoiceMatchCorners(t *testing.T) {
	cfg := config.Default()
	cfg.Targets = []config.Target{{
		Name: "gw", Address: "192.0.2.1",
		Checks: []config.Check{
			{Name: "admin", Kind: config.KindHTTP, URL: "https://192.0.2.1/admin"},
			{Name: "docs", Kind: config.KindHTTP, URL: "https://192.0.2.1/docs"},
		},
	}}
	series := config.HomeSeries{Target: "gw", Metric: model.MetricHTTPTotal, Interface: "eth0", Check: "admin"}
	if got := homeGraphSeriesLabel(series); got != "admin eth0 http_total_ms" {
		t.Fatalf("label %q", got)
	}
	if seriesMatchesChoice(cfg.Targets, series, cfg.Targets[0], homeGraphChoice{Metric: model.MetricHTTPTotal, Interface: "eth0", Check: "docs"}) {
		t.Fatal("explicit check matched a different choice")
	}
	if seriesMatchesChoice(cfg.Targets, config.HomeSeries{Target: "gw", Metric: model.MetricPingRTTAvg}, cfg.Targets[0], homeGraphChoice{Metric: model.MetricPingRTTAvg}) != true {
		t.Fatal("plain ping series should match")
	}
	removeHomeGraphChoice(&cfg, cfg.Targets[0], homeGraphChoice{Metric: model.MetricPingRTTAvg})

	cfg.HomeGraphs = &config.HomeGraphs{
		SelectedGroup: "home",
		Groups: []config.HomeGraphGroup{
			{ID: "empty", Title: "Empty", Order: 1},
			{ID: "home", Title: "Homepage", Order: 2, Graphs: []config.HomeGraph{{
				Title: "Avg", Series: []config.HomeSeries{{Target: "gw", Metric: model.MetricPingRTTAvg}},
			}}},
		},
	}
	if err := applyHomeGraphPick(&cfg, url.Values{
		"target": {"gw"},
		"graph":  {homeGraphChoiceID(homeGraphChoice{Metric: model.MetricPingRTTAvg})},
	}); err != nil {
		t.Fatal(err)
	}
	if cfg.HomeGraphs == nil || len(cfg.HomeGraphs.Groups) != 1 || cfg.HomeGraphs.Groups[0].ID != "home" {
		t.Fatalf("pruned %+v", cfg.HomeGraphs)
	}
}

func TestHomeGraphsPickFromNilRequest(t *testing.T) {
	cfg := config.Default()
	cfg.Targets = []config.Target{{Name: "gw", Address: "192.0.2.1"}}
	pick := homeGraphsPickFrom(cfg, nil)
	if pick.Selected != "gw" || len(pick.Graphs) == 0 {
		t.Fatalf("nil request %+v", pick)
	}
}

func TestMergeHomeGraphOrderEmptyPosted(t *testing.T) {
	known := []string{"uplink-gw", "bandwidth-gw", "uplink-pi", "bandwidth-pi"}

	t.Run("an empty posted list keeps the saved order and appends new graphs", func(t *testing.T) {
		prev := []string{"uplink-pi", "bandwidth-gw", "uplink-gw"}
		got := mergeHomeGraphOrder(prev, nil, known)
		if strings.Join(got, ",") != "uplink-pi,bandwidth-gw,uplink-gw,bandwidth-pi" {
			t.Fatalf("merged %v", got)
		}
	})

	t.Run("an empty posted list omits the default order", func(t *testing.T) {
		if got := mergeHomeGraphOrder(nil, []string{}, known); got != nil {
			t.Fatalf("default written %v", got)
		}
		if got := mergeHomeGraphOrder(known, nil, known); got != nil {
			t.Fatalf("saved default written %v", got)
		}
	})

	t.Run("order: POST with no graph ids keeps a custom saved order", func(t *testing.T) {
		f := homeGraphOrderFixture(t, wireNow())
		f.cfg.HomeGraphOrder = []string{"uplink-pi", "bandwidth-gw", "uplink-gw", "bandwidth-pi"}
		path := saveConfig(t, f.cfg)
		h := f.handlerAt(t, path)
		token := csrfFromGET(t, h, "/")
		ok := postFormCookie(t, h, "/home-graphs/order", token, url.Values{
			"csrf": {token}, "next": {"/"},
		})
		if ok.StatusCode != http.StatusSeeOther {
			t.Fatalf("empty order %d %s", ok.StatusCode, readBody(t, ok))
		}
		saved := mustConfig(t, readFile(t, path))
		if strings.Join(saved.HomeGraphOrder, ",") != "uplink-pi,bandwidth-gw,uplink-gw,bandwidth-pi" {
			t.Fatalf("saved order %v", saved.HomeGraphOrder)
		}
	})
}
