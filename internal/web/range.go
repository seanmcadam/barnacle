// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package web

import (
	"net/http"
	"net/url"
	"sort"
	"strconv"
)

// rangeSpans are the graph time-range choices, shortest first.
var rangeSpans = []string{"6h", "1d", "7d", "30d", "1y"}

// graphRangePrefix is the query key prefix for one graph box.
// A visit such as ?range=1d&r.uplink-gw=7d keeps the page range at 1d
// and draws the gw uplink graph over 7d.
const graphRangePrefix = "r."

// rangeChoice is one 6h/1d/7d/30d/1y link.
type rangeChoice struct {
	Span string
	Href string
	On   bool
}

func graphRangeParam(id string) string {
	return graphRangePrefix + id
}

// graphRange is one graph box's range. A missing or unknown override
// uses the page range.
func graphRange(r *http.Request, id, fallback string) string {
	fallback = pageRangeValue(fallback)
	if r == nil || id == "" {
		return fallback
	}
	switch r.URL.Query().Get(graphRangeParam(id)) {
	case "6h", "1d", "7d", "30d", "1y":
		return r.URL.Query().Get(graphRangeParam(id))
	default:
		return fallback
	}
}

// graphOverrides returns the per-graph ranges that differ from global.
func graphOverrides(r *http.Request, ids []string, global string) map[string]string {
	global = pageRangeValue(global)
	out := map[string]string{}
	for _, id := range ids {
		span := graphRange(r, id, global)
		if span != global {
			out[id] = span
		}
	}
	return out
}

func withGraphRange(overrides map[string]string, id, span, global string) map[string]string {
	out := make(map[string]string, len(overrides)+1)
	for key, value := range overrides {
		out[key] = value
	}
	span = pageRangeValue(span)
	global = pageRangeValue(global)
	if id == "" {
		return out
	}
	if span == global {
		delete(out, id)
		return out
	}
	out[id] = span
	return out
}

// rangeHref builds a page URL. Global range links pass a nil overrides
// map so every graph box follows that range. Per-graph links keep the
// other boxes' overrides.
func rangeHref(path, group, global string, overrides map[string]string) string {
	q := url.Values{}
	if group != "" {
		q.Set("group", group)
	}
	global = pageRangeValue(global)
	q.Set("range", global)
	ids := make([]string, 0, len(overrides))
	for id := range overrides {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		span := pageRangeValue(overrides[id])
		if id == "" || span == global {
			continue
		}
		q.Set(graphRangeParam(id), span)
	}
	return path + "?" + q.Encode()
}

func globalRangeChoices(path, group, global string) []rangeChoice {
	global = pageRangeValue(global)
	out := make([]rangeChoice, 0, len(rangeSpans))
	for _, span := range rangeSpans {
		out = append(out, rangeChoice{
			Span: span,
			Href: rangeHref(path, group, span, nil),
			On:   span == global,
		})
	}
	return out
}

func graphRangeChoices(path, group, global, id, current string, overrides map[string]string) []rangeChoice {
	current = pageRangeValue(current)
	out := make([]rangeChoice, 0, len(rangeSpans))
	for _, span := range rangeSpans {
		out = append(out, rangeChoice{
			Span: span,
			Href: rangeHref(path, group, global, withGraphRange(overrides, id, span, global)),
			On:   span == current,
		})
	}
	return out
}

func simpleRangeChoices(self, span string) []rangeChoice {
	span = pageRangeValue(span)
	out := make([]rangeChoice, 0, len(rangeSpans))
	for _, choice := range rangeSpans {
		out = append(out, rangeChoice{
			Span: choice,
			Href: self + "?range=" + choice,
			On:   choice == span,
		})
	}
	return out
}

func homeGraphID(i int) string {
	return "home-graph-" + strconv.Itoa(i)
}
