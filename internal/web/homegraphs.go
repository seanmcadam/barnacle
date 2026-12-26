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
	"html/template"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/model"
)

const mixedUnitNote = "Series with different units are drawn separately."

type lineStyle struct {
	Name   string
	Stroke string
	Dash   []int
}

// panelLineStyles are assigned once per series across a panel, including
// after a mixed-unit split, so the legend and the drawn line stay the same.
var panelLineStyles = []lineStyle{
	{Name: "solid", Stroke: "#1d4ed8"},
	{Name: "dashed", Stroke: "#0f766e", Dash: []int{7, 4}},
	{Name: "dotted", Stroke: "#9a3412", Dash: []int{2, 3}},
	{Name: "dash-dot", Stroke: "#7c3aed", Dash: []int{8, 3, 2, 3}},
	{Name: "long-dash", Stroke: "#b45309", Dash: []int{12, 4}},
	{Name: "dash-dot-dot", Stroke: "#0e7490", Dash: []int{8, 3, 2, 3, 2, 3}},
	{Name: "sparse-dot", Stroke: "#be123c", Dash: []int{2, 8}},
	{Name: "dense-dash", Stroke: "#3f6212", Dash: []int{4, 2}},
}

func panelLineStyle(i int) lineStyle {
	return panelLineStyles[i%len(panelLineStyles)]
}

type homeGroupChoice struct {
	ID    string
	Title string
	Href  string
	On    bool
}

type homeRangeChoice struct {
	Span string
	Href string
	On   bool
}

type homeSeriesLegend struct {
	Text   string
	Stroke string
	Target string
	Metric string
	Iface  string
	Check  string
}

type homeGraphPanel struct {
	ID       string
	Title    string
	Range    string
	Empty    string
	UnitNote string
	Series   []homeSeriesLegend
	Drawings []template.HTML
	Ranges   []rangeChoice
}

type homeGroupPage struct {
	Note     string
	Range    string
	Selected string
	Choices  []homeGroupChoice
	Ranges   []homeRangeChoice
	Panels   []homeGraphPanel
	Charts   bool
}

func homeGroupsConfigured(cfg config.Config) bool {
	return cfg.HomeGraphs != nil && len(cfg.HomeGraphs.Groups) > 0
}

func (s *Server) loadHomeGroups(r *http.Request, cfg config.Config) (homeGroupPage, error) {
	global := pageRange(r)
	groups := orderedHomeGroups(cfg.HomeGraphs.Groups)
	selected, note := pickHomeGroup(r, cfg.HomeGraphs, groups)
	page := homeGroupPage{
		Note:     note,
		Range:    global,
		Selected: selected.ID,
		Ranges:   homeRangeChoices(selected.ID, global),
	}
	for _, group := range groups {
		page.Choices = append(page.Choices, homeGroupChoice{
			ID:    group.ID,
			Title: group.Title,
			Href:  homeHref(group.ID, global),
			On:    group.ID == selected.ID,
		})
	}
	ids := make([]string, len(selected.Graphs))
	for i := range selected.Graphs {
		ids[i] = homeGraphID(i)
	}
	overrides := graphOverrides(r, ids, global)
	now := s.now()
	end := now.Add(time.Second)
	for i, graph := range selected.Graphs {
		id := ids[i]
		span := graphRange(r, id, global)
		window, _ := rangeWindow(span)
		start := now.Add(-window)
		panel, charts, err := s.homeGraphPanel(r.Context(), cfg, graph, span, start, end)
		if err != nil {
			return homeGroupPage{}, err
		}
		panel.ID = id
		panel.Ranges = graphRangeChoices("/", selected.ID, global, id, span, overrides)
		if charts {
			page.Charts = true
		}
		page.Panels = append(page.Panels, panel)
	}
	return page, nil
}

func orderedHomeGroups(groups []config.HomeGraphGroup) []config.HomeGraphGroup {
	out := append([]config.HomeGraphGroup(nil), groups...)
	sort.SliceStable(out, func(i, j int) bool {
		return out[i].Order < out[j].Order
	})
	return out
}

// pickHomeGroup chooses the group for this visit.
// The URL group wins when it names a configured group. An unknown URL
// group falls back to the saved default. An unset selectedGroup uses
// the first group after ordering. Nothing here writes config.
func pickHomeGroup(r *http.Request, graphs *config.HomeGraphs, groups []config.HomeGraphGroup) (config.HomeGraphGroup, string) {
	fallback := defaultHomeGroup(graphs, groups)
	if r == nil {
		return fallback, ""
	}
	want := strings.TrimSpace(r.URL.Query().Get("group"))
	if want == "" {
		return fallback, ""
	}
	for _, group := range groups {
		if group.ID == want {
			return group, ""
		}
	}
	return fallback, "Unknown graph group " + want + ". Showing " + fallback.Title + "."
}

func defaultHomeGroup(graphs *config.HomeGraphs, groups []config.HomeGraphGroup) config.HomeGraphGroup {
	if graphs != nil && graphs.SelectedGroup != "" {
		for _, group := range groups {
			if group.ID == graphs.SelectedGroup {
				return group
			}
		}
	}
	if len(groups) == 0 {
		return config.HomeGraphGroup{}
	}
	return groups[0]
}

func homeHref(group, span string) string {
	return rangeHref("/", group, span, nil)
}

func homeRangeChoices(group, span string) []homeRangeChoice {
	choices := globalRangeChoices("/", group, span)
	out := make([]homeRangeChoice, 0, len(choices))
	for _, choice := range choices {
		out = append(out, homeRangeChoice{Span: choice.Span, Href: choice.Href, On: choice.On})
	}
	return out
}

func (s *Server) homeGraphPanel(ctx context.Context, cfg config.Config, graph config.HomeGraph, span string, start, end time.Time) (homeGraphPanel, bool, error) {
	panel := homeGraphPanel{Title: graph.Title, Range: span}
	if len(graph.Series) == 0 {
		panel.Empty = "No series yet."
		return panel, false, nil
	}
	built := make([]seriesView, 0, len(graph.Series))
	anySamples := false
	var notes []string
	for i, item := range graph.Series {
		series := s.homeSeriesView(cfg, item)
		style := panelLineStyle(i)
		series.Style = style.Name
		series.Stroke = style.Stroke
		series.Dash = style.Dash
		built = append(built, series)
		panel.Series = append(panel.Series, homeSeriesLegend{
			Text:   series.Legend,
			Stroke: style.Name,
			Target: series.Target,
			Metric: series.Metric,
			Iface:  series.Interface,
			Check:  series.Check,
		})
		if series.Note != "" {
			notes = append(notes, series.Note)
			continue
		}
		has, err := s.seriesHasSamples(ctx, series, start, end)
		if err != nil {
			return homeGraphPanel{}, false, err
		}
		if has {
			anySamples = true
		}
	}
	if len(notes) > 0 {
		panel.UnitNote = strings.Join(notes, " ")
	}
	if !anySamples {
		if panel.UnitNote != "" {
			panel.Empty = panel.UnitNote
		} else {
			panel.Empty = noRangeSamples
		}
		return panel, false, nil
	}
	units := splitSeriesByUnit(built)
	if len(units) > 1 {
		panel.UnitNote = mixedUnitNote
	}
	for _, unit := range units {
		panel.Drawings = append(panel.Drawings, homeDrawing(span, unit.Unit, unit.Series))
	}
	return panel, true, nil
}

func (s *Server) homeSeriesView(cfg config.Config, item config.HomeSeries) seriesView {
	target, ok := findHomeTarget(cfg.Targets, item.Target)
	display := strings.TrimSpace(item.Target)
	key := ""
	if ok {
		display = homeTargetName(target)
		key = s.pageKey(target.Address)
	}
	check, checkNote := resolveHomeCheck(target, ok, item)
	legend := display + " " + item.Metric
	if item.Interface != "" {
		legend = display + " " + homeIfaceDisplay(target, ok, item.Interface) + " " + item.Metric
	}
	if check != "" {
		legend = display + " " + check + " " + item.Metric
	}
	if checkNote != "" {
		legend = checkNote
	}
	query := item.Metric + `{target="` + promEscape(key) + `"}`
	if item.Interface != "" {
		query = item.Metric + `{interface="` + promEscape(item.Interface) + `",target="` + promEscape(key) + `"}`
	}
	if check != "" {
		query = item.Metric + `{check="` + promEscape(check) + `",target="` + promEscape(key) + `"}`
	}
	return seriesView{
		Legend:    legend,
		Target:    key,
		Metric:    item.Metric,
		Interface: item.Interface,
		Check:     check,
		Note:      checkNote,
		Role:      homeSeriesRole(item.Metric),
		Query:     query,
	}
}

func homeIfaceDisplay(target config.Target, found bool, name string) string {
	if !found {
		return name
	}
	return configuredIfaceDisplay(target, name)
}

// resolveHomeCheck picks the check label for a homepage DNS or HTTP
// series. An explicit check wins. One matching check is used when the
// field is omitted. An ambiguous saved series returns a visible note
// and no check, so boot still draws the rest of the page.
func resolveHomeCheck(target config.Target, found bool, item config.HomeSeries) (check, note string) {
	if !found {
		return strings.TrimSpace(item.Check), ""
	}
	want := strings.TrimSpace(item.Check)
	matches := homeMatchingChecks(target, item.Metric)
	if len(matches) == 0 && want == "" {
		if homeCheckMetric(item.Metric) {
			return "", "homeGraphs series " + item.Metric + " on " + item.Target + " has no matching check"
		}
		return "", ""
	}
	if want != "" {
		for _, candidate := range matches {
			if strings.TrimSpace(candidate.Name) == want {
				return candidate.Name, ""
			}
		}
		return "", "homeGraphs check " + want + " is not a matching check on " + item.Target
	}
	switch len(matches) {
	case 0:
		return "", ""
	case 1:
		return matches[0].Name, ""
	default:
		choices := make([]string, 0, len(matches))
		for _, candidate := range matches {
			choices = append(choices, candidate.Name)
		}
		return "", "homeGraphs series " + item.Metric + " on " + item.Target + " needs check; choices: " + strings.Join(choices, ", ")
	}
}

func homeCheckMetric(metric string) bool {
	return strings.HasPrefix(metric, "dns_") || strings.HasPrefix(metric, "http_") || metric == model.MetricProbeFail
}

func homeMatchingChecks(target config.Target, metric string) []config.Check {
	var kind string
	switch {
	case strings.HasPrefix(metric, "dns_"):
		kind = config.KindDNS
	case strings.HasPrefix(metric, "http_"):
		kind = config.KindHTTP
	case metric == model.MetricProbeFail:
		kind = ""
	default:
		return nil
	}
	var out []config.Check
	for _, check := range target.Checks {
		if kind == "" || check.Kind == kind {
			out = append(out, check)
		}
	}
	return out
}

func homeTargetName(target config.Target) string {
	if name := strings.TrimSpace(target.Name); name != "" {
		return name
	}
	return strings.TrimSpace(target.Address)
}

func findHomeTarget(targets []config.Target, ref string) (config.Target, bool) {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return config.Target{}, false
	}
	want := ""
	if ip, err := model.CanonicalIP(ref); err == nil {
		want = ip
	}
	for _, target := range targets {
		if target.ScheduleName() == ref || target.Name == ref || strings.TrimSpace(target.Address) == ref {
			return target, true
		}
		if want == "" {
			continue
		}
		if ip, err := model.CanonicalIP(strings.TrimSpace(target.Address)); err == nil && ip == want {
			return target, true
		}
	}
	return config.Target{}, false
}

func homeSeriesRole(metric string) string {
	switch metric {
	case model.MetricIfInOctets, model.MetricIfInErrors:
		return "in"
	case model.MetricIfOutOctets, model.MetricIfOutErrors:
		return "out"
	case model.MetricPingLoss:
		return "loss"
	case model.MetricPingRTTMin:
		return "min"
	case model.MetricPingRTTMax:
		return "max"
	case model.MetricPingRTTAvg:
		return "avg"
	default:
		return "avg"
	}
}

func (s *Server) seriesHasSamples(ctx context.Context, series seriesView, start, end time.Time) (bool, error) {
	if series.Target == "" || series.Metric == "" {
		return false, nil
	}
	labels := []model.Label{{Name: model.LabelTarget, Value: series.Target}}
	if series.Interface != "" {
		labels = append(labels, model.Label{Name: model.LabelInterface, Value: series.Interface})
	}
	if series.Check != "" {
		labels = append(labels, model.Label{Name: model.LabelCheck, Value: series.Check})
	}
	samples, err := s.store.QuerySamples(ctx, model.Series{Name: series.Metric, Labels: labels}, start, end)
	if err != nil {
		return false, err
	}
	return len(samples) > 0, nil
}

type unitSeries struct {
	Unit   string
	Series []seriesView
}

// splitSeriesByUnit keeps one axis honest. Series that share a unit stay
// overlaid. A different unit becomes its own chart in the same panel.
func splitSeriesByUnit(series []seriesView) []unitSeries {
	var out []unitSeries
	index := map[string]int{}
	for _, item := range series {
		unit := metricUnit(item.Metric)
		if i, ok := index[unit]; ok {
			out[i].Series = append(out[i].Series, item)
			continue
		}
		index[unit] = len(out)
		out = append(out, unitSeries{Unit: unit, Series: []seriesView{item}})
	}
	return out
}

func metricUnit(metric string) string {
	switch metric {
	case model.MetricPingRTTMin, model.MetricPingRTTAvg, model.MetricPingRTTMax,
		model.MetricDNSLookup, model.MetricHTTPTotal, model.MetricHTTPDNS,
		model.MetricHTTPConnect, model.MetricHTTPTLS, model.MetricHTTPTTFB:
		return "ms"
	case model.MetricPingLoss, model.MetricCPUPercent, model.MetricHostCPU,
		model.MetricHostMemPercent, model.MetricHostDiskPercent:
		return "%"
	case model.MetricIfInOctets, model.MetricIfOutOctets:
		return "octets/s"
	case model.MetricIfInErrors, model.MetricIfOutErrors:
		return "errors/s"
	case model.MetricHostNetIn, model.MetricHostNetOut, model.MetricNetRxBps, model.MetricNetTxBps:
		return "bytes/s"
	case model.MetricMemTotalBytes, model.MetricMemUsedBytes, model.MetricDiskUsedBytes,
		model.MetricDiskFreeBytes, model.MetricHostMemTotal, model.MetricHostMemAvailable,
		model.MetricHostMemUsed, model.MetricHostDiskTotal, model.MetricHostDiskUsed,
		model.MetricHostDiskAvail:
		return "bytes"
	case model.MetricHostTemp:
		return "celsius"
	case model.MetricPingUnreachable, model.MetricProbeFail, model.MetricDNSOK,
		model.MetricHTTPOK, model.MetricHTTPCertValid, model.MetricSNMPOK:
		return "state"
	case model.MetricHTTPStatus:
		return "status"
	case model.MetricHTTPCertDays:
		return "days"
	case model.MetricLoad1, model.MetricLoad5, model.MetricLoad15,
		model.MetricHostLoad1, model.MetricHostLoad5, model.MetricHostLoad15:
		return "load"
	default:
		// Unknown metrics overlay only with the same metric name.
		return metric
	}
}

func homeDrawing(span, unit string, series []seriesView) template.HTML {
	if len(series) == 0 {
		return ""
	}
	spec := chartSpecOf("home", span, series)
	spec.YLabel = unit
	gaps := false
	spec.SpanGaps = &gaps
	spec.Dashes = true
	encoded, err := marshalChart(spec)
	if err != nil {
		return ""
	}
	inner := `<p class="unit">` + html.EscapeString(unit) + `</p>` + chartInner(encoded)
	return drawingWrap(series, inner)
}
