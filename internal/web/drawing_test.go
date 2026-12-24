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
	"strings"
	"testing"

	"github.com/seanmcadam/barnacle/internal/config"
)

func TestDrawingHelpers(t *testing.T) {
	series := []seriesView{{
		Legend: "gw",
		Target: "192.0.2.1",
		Query:  `ping_rtt_seconds{target="192.0.2.1"}`,
		Role:   "rtt",
	}}

	t.Run("native graph marshals once and escapes data-chart", func(t *testing.T) {
		got := string(draw("uplink", "Uplink", "1d", config.RendererNative, config.Grafana{}, series))
		if !strings.Contains(got, `class="drawing"`) || !strings.Contains(got, "data-chart") {
			t.Fatalf("drawing %s", got)
		}
		raw := attr(got, "data-chart")
		if raw == "" {
			t.Fatalf("no data-chart\n%s", got)
		}
		unescaped := html.UnescapeString(raw)
		var spec chartSpec
		if err := json.Unmarshal([]byte(unescaped), &spec); err != nil {
			t.Fatalf("chart json %v\n%s", err, unescaped)
		}
		if spec.Kind != "uplink" || spec.Range != "1d" || len(spec.Series) != 1 {
			t.Fatalf("spec %+v", spec)
		}
		if spec.Span != 86400 || spec.Step != 300 {
			t.Fatalf("1d window %+v", spec)
		}
		if spec.YLabel != "" || spec.Dashes || spec.SpanGaps != nil {
			t.Fatalf("graph spec gained home fields %+v", spec)
		}
	})

	t.Run("home drawing writes unit, dashes, and spanGaps without a second marshal", func(t *testing.T) {
		got := string(homeDrawing("1d", "ms", series))
		if !strings.Contains(got, `<p class="unit">ms</p>`) {
			t.Fatalf("unit %s", got)
		}
		raw := html.UnescapeString(attr(got, "data-chart"))
		var spec chartSpec
		if err := json.Unmarshal([]byte(raw), &spec); err != nil {
			t.Fatal(err)
		}
		if spec.Kind != "home" || spec.YLabel != "ms" || !spec.Dashes {
			t.Fatalf("spec %+v", spec)
		}
		if spec.SpanGaps == nil || *spec.SpanGaps {
			t.Fatalf("spanGaps %+v", spec.SpanGaps)
		}
	})

	t.Run("iface drawing writes yLabel and spanGaps", func(t *testing.T) {
		got := string(ifaceDrawing("bandwidth", "1d", "bytes/s", series))
		if strings.Contains(got, `class="unit"`) {
			t.Fatalf("iface drawing included a unit paragraph %s", got)
		}
		raw := html.UnescapeString(attr(got, "data-chart"))
		var spec chartSpec
		if err := json.Unmarshal([]byte(raw), &spec); err != nil {
			t.Fatal(err)
		}
		if spec.Kind != "bandwidth" || spec.YLabel != "bytes/s" || spec.Dashes {
			t.Fatalf("spec %+v", spec)
		}
		if spec.SpanGaps == nil || *spec.SpanGaps {
			t.Fatalf("spanGaps %+v", spec.SpanGaps)
		}
	})

	t.Run("empty series stay empty for graph and home", func(t *testing.T) {
		if draw("uplink", "Uplink", "1d", config.RendererNative, config.Grafana{}, nil) != "" {
			t.Fatal("empty graph drawing")
		}
		if homeDrawing("1d", "ms", nil) != "" {
			t.Fatal("empty home drawing")
		}
	})

	t.Run("chart JSON with quotes is escaped in the attribute", func(t *testing.T) {
		quoted := []seriesView{{
			Legend: `a"b`,
			Query:  `ping_rtt_seconds{target="192.0.2.1"}`,
		}}
		got := string(homeDrawing("1d", `m"s`, quoted))
		if strings.Contains(got, `data-chart="{"`) {
			t.Fatalf("unescaped chart json\n%s", got)
		}
		if !strings.Contains(got, "data-chart=") {
			t.Fatalf("missing data-chart\n%s", got)
		}
	})
}
