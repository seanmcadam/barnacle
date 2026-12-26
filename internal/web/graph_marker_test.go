// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package web

import (
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/seanmcadam/barnacle/internal/config"
)

func TestGraphSeriesCheckboxFill(t *testing.T) {
	now := time.Date(2026, 12, 10, 17, 16, 5, 0, time.UTC)

	t.Run("css: checked series checkboxes fill with the outline color and keep a light checkmark", func(t *testing.T) {
		f := newFixture(t, now)
		_, css := get(t, f.handler(t), "/static/barnacle.css")
		for _, part := range []string{
			"form.selection input.series-check",
			"border: 2px solid var(--series-color, #44403c)",
			"form.selection input.series-check:checked",
			"background-color: var(--series-color, #44403c)",
			"form.selection input.series-check:checked::after",
			"border: solid #fff",
			"form.selection input.series-loss { --series-color: #b45309; }",
			"form.selection input.series-in { --series-color: #0f766e; }",
			"form.selection input.series-out { --series-color: #9a3412; }",
			".chart .u-legend .u-off .u-marker",
			"opacity: 0.3",
		} {
			if !strings.Contains(css, part) {
				t.Fatalf("css missing %q\n%s", part, css)
			}
		}
		_, uplot := get(t, f.handler(t), "/static/uplot/uPlot.min.css")
		if !strings.Contains(uplot, ".u-legend .u-off > * {opacity: 0.3;}") {
			t.Fatalf("uplot css lost the hidden-series dimming\n%s", uplot)
		}
	})

	t.Run("graph: uplink selection checkboxes use the series stroke as outline and fill", func(t *testing.T) {
		f := newFixture(t, now)
		f.target("gw", "192.0.2.1")
		f.cfg.Targets[0].Display = config.DisplayGraph
		f.cfg.Targets[0].UplinkMetrics = []string{config.UplinkAvg, config.UplinkLoss}
		body := mustOK(t, f.handler(t), "/graph/uplink")
		for _, want := range []string{
			`class="series-check series-min" type="checkbox" name="pick.gw" value="min"`,
			`class="series-check series-avg" type="checkbox" name="pick.gw" value="avg" checked`,
			`class="series-check series-max" type="checkbox" name="pick.gw" value="max"`,
			`class="series-check series-loss" type="checkbox" name="pick.gw" value="loss" checked`,
		} {
			if !strings.Contains(body, want) {
				t.Fatalf("uplink checkbox missing %q\n%s", want, body)
			}
		}
		if strings.Contains(body, `style="--series-color`) {
			t.Fatalf("inline series color blocked by CSP\n%s", body)
		}
	})

	t.Run("graph: bandwidth selection checkboxes use the in and out series colors", func(t *testing.T) {
		f := newFixture(t, now)
		f.target("gw", "192.0.2.1")
		f.cfg.Targets[0].Display = config.DisplayGraph
		f.cfg.Targets[0].UplinkMetrics = []string{}
		f.cfg.Targets[0].SNMP = &config.SNMP{
			Port: 161, Version: "2c", Community: "public", Timeout: "2s", Retries: 1,
			Interfaces: []config.Interface{{Name: "eth0", Metrics: []string{"in", "out"}}},
		}
		body := mustOK(t, f.handler(t), "/graph/bandwidth")
		for _, want := range []string{
			`class="series-check series-in" type="checkbox" name="pick.gw" value="eth0/in" checked`,
			`class="series-check series-out" type="checkbox" name="pick.gw" value="eth0/out" checked`,
		} {
			if !strings.Contains(body, want) {
				t.Fatalf("bandwidth checkbox missing %q\n%s", want, body)
			}
		}
	})

	t.Run("graph: legend markers fill with the series stroke while line fills stay separate", func(t *testing.T) {
		node, err := exec.LookPath("node")
		if err != nil {
			t.Skip("node not installed")
		}
		uplink := chartSpec{
			Kind: "uplink", Range: "1d", Span: 86400, Step: 300, YLabel: "ms",
			Series: []chartSeries{
				{Label: "gw avg", Query: `ping_rtt_avg_ms{target="192.0.2.1"}`, Role: "avg"},
				{Label: "gw loss", Query: `ping_loss_ratio{target="192.0.2.1"}`, Role: "loss"},
			},
		}
		got := runGraphJS(t, node, uplink, "ok")
		if !got.Drawn || len(got.Strokes) < 3 || len(got.MarkerFills) != len(got.Strokes) {
			t.Fatalf("uplink chart %+v", got)
		}
		if got.Fills[1] != "rgba(0,0,0,0)" || got.Fills[2] != "rgba(0,0,0,0)" {
			t.Fatalf("line fills changed %+v", got.Fills)
		}
		if got.MarkerFills[1] != got.Strokes[1] || got.MarkerFills[2] != got.Strokes[2] {
			t.Fatalf("marker fills %v strokes %v", got.MarkerFills, got.Strokes)
		}
		if got.MarkerFillsWrapped[1] != got.Strokes[1] || got.MarkerFillsWrapped[2] != got.Strokes[2] {
			t.Fatalf("wrapped marker fills %v strokes %v", got.MarkerFillsWrapped, got.Strokes)
		}
		if got.Strokes[1] == "" || got.Strokes[2] == "" || got.MarkerFills[1] == "rgba(0,0,0,0)" {
			t.Fatalf("hollow marker stayed %+v", got)
		}

		bandwidth := chartSpec{
			Kind: "bandwidth", Range: "1d", Span: 86400, Step: 300, YLabel: "octets/s",
			Series: []chartSeries{
				{Label: "gw eth0 in", Query: `if_in_octets_per_second{target="192.0.2.1"}`, Role: "in"},
				{Label: "gw eth0 out", Query: `if_out_octets_per_second{target="192.0.2.1"}`, Role: "out"},
			},
		}
		got = runGraphJS(t, node, bandwidth, "ok")
		if !got.Drawn || len(got.MarkerFills) < 3 {
			t.Fatalf("bandwidth chart %+v", got)
		}
		if got.Fills[1] != "rgba(15, 118, 110, 0.28)" {
			t.Fatalf("inbound area fill %q", got.Fills[1])
		}
		if got.MarkerFills[1] != got.Strokes[1] || got.Strokes[1] != "#0f766e" {
			t.Fatalf("inbound marker fill %q stroke %q", got.MarkerFills[1], got.Strokes[1])
		}
		if got.Fills[2] != "rgba(0,0,0,0)" || got.MarkerFills[2] != got.Strokes[2] || got.Strokes[2] != "#9a3412" {
			t.Fatalf("outbound marker fill %q stroke %q line fill %q", got.MarkerFills[2], got.Strokes[2], got.Fills[2])
		}
	})
}
