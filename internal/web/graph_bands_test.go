// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package web

import (
	"encoding/json"
	"html"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/seanmcadam/barnacle/internal/config"
)

func TestGraphMinMaxBands(t *testing.T) {
	now := time.Date(2026, 12, 10, 17, 16, 5, 0, time.UTC)

	t.Run("graph: two uplinks each band their own min and max", func(t *testing.T) {
		f := newFixture(t, now)
		f.target("gw", "192.0.2.1")
		f.cfg.Targets[0].Display = config.DisplayGraph
		f.cfg.Targets[0].UplinkMetrics = []string{config.UplinkMin, config.UplinkAvg, config.UplinkMax, config.UplinkLoss}
		f.target("pi", "192.0.2.2")
		f.cfg.Targets[1].Display = config.DisplayGraph
		f.cfg.Targets[1].UplinkMetrics = []string{config.UplinkMin, config.UplinkAvg, config.UplinkMax, config.UplinkLoss}
		body := mustOK(t, f.handler(t), "/")
		gw := uplinkChartSpec(t, body, "uplink-gw")
		assertPairedBands(t, gw, chartBands(t, gw), [][2]string{{"gw min", "gw max"}})
		pi := uplinkChartSpec(t, body, "uplink-pi")
		assertPairedBands(t, pi, chartBands(t, pi), [][2]string{{"pi min", "pi max"}})
	})

	t.Run("graph: a min and a max from different targets are not banded together", func(t *testing.T) {
		f := newFixture(t, now)
		f.target("gw", "192.0.2.1")
		f.cfg.Targets[0].Display = config.DisplayGraph
		f.cfg.Targets[0].UplinkMetrics = []string{config.UplinkMin}
		f.target("pi", "192.0.2.2")
		f.cfg.Targets[1].Display = config.DisplayGraph
		f.cfg.Targets[1].UplinkMetrics = []string{config.UplinkMax}
		body := mustOK(t, f.handler(t), "/")
		if !strings.Contains(body, `id="uplink-gw"`) || !strings.Contains(body, `id="uplink-pi"`) {
			t.Fatalf("missing per-target graphs\n%s", body)
		}
		gw := uplinkChartSpec(t, body, "uplink-gw")
		if len(chartBands(t, gw).Bands) != 0 {
			t.Fatalf("gw min without max was banded")
		}
		pi := uplinkChartSpec(t, body, "uplink-pi")
		if len(chartBands(t, pi).Bands) != 0 {
			t.Fatalf("pi max without min was banded")
		}
	})

	t.Run("graph: max listed before min still pairs within the same uplink", func(t *testing.T) {
		f := newFixture(t, now)
		f.target("gw", "192.0.2.1")
		f.cfg.Targets[0].Display = config.DisplayGraph
		f.cfg.Targets[0].UplinkMetrics = []string{config.UplinkMax, config.UplinkMin}
		spec := uplinkChartSpec(t, mustOK(t, f.handler(t), "/"), "uplink-gw")
		got := chartBands(t, spec)
		assertPairedBands(t, spec, got, [][2]string{{"gw min", "gw max"}})
	})
}

type chartCapture struct {
	Bands  []chartBand `json:"bands"`
	Labels []string    `json:"labels"`
}

type chartBand struct {
	Series []int  `json:"series"`
	Fill   string `json:"fill"`
}

func uplinkChartSpec(t *testing.T, body, id string) chartSpec {
	t.Helper()
	uplink := between(body, `id="`+id+`"`, `</section>`)
	raw := attr(uplink, "data-chart")
	if raw == "" {
		t.Fatalf("no data-chart\n%s", uplink)
	}
	var spec chartSpec
	if err := json.Unmarshal([]byte(html.UnescapeString(raw)), &spec); err != nil {
		t.Fatal(err)
	}
	if len(spec.Series) == 0 {
		t.Fatal("empty chart series")
	}
	return spec
}

func chartBands(t *testing.T, spec chartSpec) chartCapture {
	t.Helper()
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed; graph.js bands not run")
	}
	payload, err := json.Marshal(spec)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(node, filepath.Join("testdata", "graph_bands.js"), filepath.Join("static", "graph.js"))
	cmd.Stdin = strings.NewReader(string(payload))
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("graph.js: %v\n%s", err, out)
	}
	var captured []chartCapture
	if err := json.Unmarshal(out, &captured); err != nil {
		t.Fatalf("capture %s: %v", out, err)
	}
	if len(captured) != 1 {
		t.Fatalf("charts = %d\n%s", len(captured), out)
	}
	return captured[0]
}

func assertPairedBands(t *testing.T, spec chartSpec, got chartCapture, want [][2]string) {
	t.Helper()
	if len(got.Labels) != len(spec.Series)+1 {
		t.Fatalf("labels %v series %d", got.Labels, len(spec.Series))
	}
	if len(got.Bands) != len(want) {
		t.Fatalf("bands = %+v, want %d pairs; labels %v", got.Bands, len(want), got.Labels)
	}
	index := map[string]int{}
	for i, label := range got.Labels {
		index[label] = i
	}
	for i, pair := range want {
		minI, okMin := index[pair[0]]
		maxI, okMax := index[pair[1]]
		if !okMin || !okMax {
			t.Fatalf("missing labels %v in %v", pair, got.Labels)
		}
		band := got.Bands[i]
		if len(band.Series) != 2 {
			t.Fatalf("band %d = %+v", i, band)
		}
		lo, hi := band.Series[0], band.Series[1]
		if lo > hi {
			lo, hi = hi, lo
		}
		wantLo, wantHi := minI, maxI
		if wantLo > wantHi {
			wantLo, wantHi = wantHi, wantLo
		}
		if lo != wantLo || hi != wantHi {
			t.Fatalf("band %d series %v, want %s (%d) with %s (%d); labels %v", i, band.Series, pair[0], minI, pair[1], maxI, got.Labels)
		}
	}
}
