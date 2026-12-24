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
	"html/template"
	"time"
)

// drawingWrap puts inner HTML inside the shared .drawing container.
func drawingWrap(series []seriesView, inner string) template.HTML {
	return template.HTML(`<div class="drawing" data-series="` + html.EscapeString(seriesKey(series)) + `">` + inner + `</div>`)
}

// chartInner HTML-escapes chart JSON into a data-chart attribute.
func chartInner(raw []byte) string {
	return `<div class="chart" data-chart="` + html.EscapeString(string(raw)) + `"></div>`
}

func marshalChart(spec chartSpec) ([]byte, error) {
	return json.Marshal(spec)
}

func chartSpecOf(kind, span string, series []seriesView) chartSpec {
	window, step := rangeWindow(span)
	spec := chartSpec{
		Kind:  kind,
		Range: span,
		Span:  int64(window / time.Second),
		Step:  int64(step / time.Second),
	}
	for _, item := range series {
		spec.Series = append(spec.Series, chartSeries{
			Label: item.Legend, Query: item.Query, Role: item.Role, Target: item.Target,
			Stroke: item.Stroke, Style: item.Style, Dash: item.Dash,
		})
	}
	return spec
}
