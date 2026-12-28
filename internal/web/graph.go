// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package web

import (
	"html/template"
	"net/http"
	"strings"
	"time"

	"github.com/seanmcadam/barnacle/internal/collect"
	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/model"
)

type seriesView struct {
	Legend    string
	Target    string
	Metric    string
	Interface string
	Check     string
	Note      string
	Query     string
	Role      string
	Style     string
	Stroke    string
	Dash      []int
}

type graphView struct {
	Kind        string
	ID          string
	Title       string
	Href        string
	Self        string
	Range       string
	Renderer    string
	Next        string
	CSRF        string
	Series      []seriesView
	Drawing     template.HTML
	DisableHref string
	DisableKind string
	Addr        string
	Ranges      []rangeChoice
}

type choiceView struct {
	Name  string
	Graph bool
	Boxes []boxView
}

type boxView struct {
	Owner string
	Value string
	Label string
	Tone  string
	On    bool
}

type chartSpec struct {
	Kind     string        `json:"kind"`
	Range    string        `json:"range"`
	Span     int64         `json:"span"`
	Step     int64         `json:"step"`
	Series   []chartSeries `json:"series"`
	YLabel   string        `json:"yLabel,omitempty"`
	SpanGaps *bool         `json:"spanGaps,omitempty"`
	Dashes   bool          `json:"dashes,omitempty"`
}

type chartSeries struct {
	Label  string `json:"label"`
	Query  string `json:"query"`
	Role   string `json:"role"`
	Target string `json:"target,omitempty"`
	Stroke string `json:"stroke,omitempty"`
	Style  string `json:"style,omitempty"`
	Dash   []int  `json:"dash,omitempty"`
}

func (s *Server) oneBand(kind, title, href, self, span string, series []seriesView) graphView {
	return graphView{
		Kind:     kind,
		ID:       kind,
		Title:    title,
		Href:     href,
		Self:     self,
		Range:    span,
		Renderer: "native",
		Next:     self + "?range=" + span,
		Series:   series,
		Drawing:  draw(kind, span, series),
		Ranges:   simpleRangeChoices(self, span),
	}
}

// homeTargetGraphs draws one uplink latency graph and one interface
// bandwidth graph per target that has those series. A target whose
// homeUplink or homeBandwidth flag is false is omitted.
func (s *Server) homeTargetGraphs(r *http.Request, cfg config.Config) (graphs []graphView, charts bool) {
	global := pageRange(r)
	uplinkAll := uplinkSeries(cfg, s.targetKey)
	bandwidthAll := bandwidthSeries(cfg, s.targetKey)
	for _, target := range cfg.Targets {
		name := target.ScheduleName()
		href := homeGraphHref(s, target)
		addr := s.homeGraphAddr(target)
		if target.HomeUplinkOn() {
			series := seriesForTarget(uplinkAll, name)
			if len(series) > 0 {
				id := "uplink-" + name
				span := graphRange(r, id, global)
				graph := s.oneBand("uplink", name+" uplink latency", "/graph/uplink", "/", span, series)
				graph.ID = id
				graph.DisableHref = href + "/home-graph"
				graph.DisableKind = "uplink"
				graph.Addr = addr
				graphs = append(graphs, graph)
				if len(graph.Series) > 0 {
					charts = true
				}
			}
		}
		if target.HomeBandwidthOn() {
			series := seriesForTarget(bandwidthAll, name)
			if len(series) > 0 {
				id := "bandwidth-" + name
				span := graphRange(r, id, global)
				graph := s.oneBand("bandwidth", name+" interface bandwidth", "/graph/bandwidth", "/", span, series)
				graph.ID = id
				graph.DisableHref = href + "/home-graph"
				graph.DisableKind = "bandwidth"
				graph.Addr = addr
				graphs = append(graphs, graph)
				if len(graph.Series) > 0 {
					charts = true
				}
			}
		}
	}
	graphs = applyHomeGraphOrder(graphs, cfg.HomeGraphOrder)
	ids := make([]string, len(graphs))
	for i, graph := range graphs {
		ids[i] = graph.ID
	}
	overrides := graphOverrides(r, ids, global)
	next := rangeHref("/", "", global, overrides)
	for i := range graphs {
		graphs[i].Ranges = graphRangeChoices("/", "", global, graphs[i].ID, graphs[i].Range, overrides)
		graphs[i].Next = next
	}
	return graphs, charts
}

func homeGraphHref(s *Server, target config.Target) string {
	href := "/device/" + target.ScheduleName()
	if key := s.pageKey(target.Address); key != "" {
		href = "/device/" + key
	}
	return href
}

// homeGraphAddr is the address shown under a per-target home graph title.
// A resolved or canonical IP wins. A hostname that has not resolved yet
// stays as the configured address, matching the traffic lights.
func (s *Server) homeGraphAddr(target config.Target) string {
	if key := s.pageKey(target.Address); key != "" {
		return key
	}
	return strings.TrimSpace(target.Address)
}

func seriesForTarget(series []seriesView, name string) []seriesView {
	var out []seriesView
	for _, item := range series {
		if item.Target == name {
			out = append(out, item)
		}
	}
	return out
}

func (s *Server) bandForRequest(r *http.Request, kind, title string, series []seriesView) graphView {
	span := pageRange(r)
	self := "/graph/" + kind
	return s.oneBand(kind, title, self, self, span, series)
}

func draw(kind, span string, series []seriesView) template.HTML {
	if len(series) == 0 {
		return ""
	}
	raw, err := marshalChart(chartSpecOf(kind, span, series))
	if err != nil {
		raw = []byte("{}")
	}
	return drawingWrap(series, chartInner(raw))
}

func seriesKey(series []seriesView) string {
	parts := make([]string, len(series))
	for i, item := range series {
		parts[i] = item.Query
	}
	return strings.Join(parts, "\n")
}

// uplinkSeries builds the homepage uplink queries.
// key returns the canonical IP for a configured address. The legend and
// the chart target stay the config name so min and max still band
// together. The PromQL target label is the IP collectors write.
func uplinkSeries(cfg config.Config, key func(string) string) []seriesView {
	if key == nil {
		key = collect.LiteralIdentity
	}
	var out []seriesView
	for _, target := range cfg.Targets {
		if target.Display != config.DisplayGraph {
			continue
		}
		id := key(target.Address)
		for _, metric := range target.UplinkMetrics {
			name, ok := uplinkMetric(metric)
			if !ok {
				continue
			}
			out = append(out, seriesView{
				Legend: target.ScheduleName() + " " + metric,
				Target: target.ScheduleName(),
				Metric: metric,
				Role:   metric,
				Query:  name + `{target="` + promEscape(id) + `"}`,
			})
		}
	}
	return out
}

// bandwidthSeries builds the homepage interface queries.
// key returns the canonical IP for a configured address.
func bandwidthSeries(cfg config.Config, key func(string) string) []seriesView {
	if key == nil {
		key = collect.LiteralIdentity
	}
	var out []seriesView
	for _, target := range cfg.Targets {
		if target.Display != config.DisplayGraph || target.SNMP == nil {
			continue
		}
		id := key(target.Address)
		for _, iface := range target.SNMP.Interfaces {
			for _, metric := range iface.Metrics {
				name, ok := bandwidthMetric(metric)
				if !ok {
					continue
				}
				out = append(out, seriesView{
					Legend:    target.ScheduleName() + " " + iface.DisplayName() + " " + metric,
					Target:    target.ScheduleName(),
					Metric:    metric,
					Interface: iface.Name,
					Role:      metric,
					Query:     name + `{interface="` + promEscape(iface.Name) + `",target="` + promEscape(id) + `"}`,
				})
			}
		}
	}
	return out
}

func uplinkMetric(metric string) (string, bool) {
	switch metric {
	case config.UplinkMin:
		return model.MetricPingRTTMin, true
	case config.UplinkAvg:
		return model.MetricPingRTTAvg, true
	case config.UplinkMax:
		return model.MetricPingRTTMax, true
	case config.UplinkLoss:
		return model.MetricPingLoss, true
	default:
		return "", false
	}
}

// splitIfacePick splits a bandwidth checkbox value of the form
// "<interface>/<in|out>". The metric is the suffix after the last slash
// so an interface name such as GigabitEthernet1/0/1 stays intact.
func splitIfacePick(pick string) (iface, metric string, ok bool) {
	i := strings.LastIndex(pick, "/")
	if i <= 0 || i == len(pick)-1 {
		return "", "", false
	}
	return pick[:i], pick[i+1:], true
}

func bandwidthMetric(metric string) (string, bool) {
	switch metric {
	case config.IfaceIn:
		return model.MetricIfInOctets, true
	case config.IfaceOut:
		return model.MetricIfOutOctets, true
	default:
		return "", false
	}
}

func promEscape(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	s = strings.ReplaceAll(s, "\n", `\n`)
	return s
}

func pageRange(r *http.Request) string {
	if r == nil {
		return "1d"
	}
	switch r.URL.Query().Get("range") {
	case "6h", "7d", "30d", "1y":
		return r.URL.Query().Get("range")
	default:
		return "1d"
	}
}

func pageRangeValue(raw string) string {
	switch raw {
	case "6h", "7d", "30d", "1y":
		return raw
	default:
		return "1d"
	}
}

func rangeWindow(span string) (time.Duration, time.Duration) {
	switch span {
	case "6h":
		// Six hours is shorter than a day, so query_range returns the
		// stored samples. A one-minute step keeps that raw path.
		return 6 * time.Hour, time.Minute
	case "7d":
		return 7 * 24 * time.Hour, time.Hour
	case "30d":
		return 30 * 24 * time.Hour, time.Hour
	case "1y":
		return 365 * 24 * time.Hour, time.Hour
	default:
		return 24 * time.Hour, 5 * time.Minute
	}
}

func (s *Server) choices(kind string, cfg config.Config) []choiceView {
	var out []choiceView
	for _, target := range cfg.Targets {
		if kind == "uplink" && !target.Pinged() {
			continue
		}
		if kind == "bandwidth" && target.SNMP == nil {
			continue
		}
		ch := choiceView{Name: target.ScheduleName(), Graph: target.Display == config.DisplayGraph}
		if kind == "uplink" {
			on := map[string]bool{}
			for _, metric := range target.UplinkMetrics {
				on[metric] = true
			}
			for _, metric := range []string{config.UplinkMin, config.UplinkAvg, config.UplinkMax, config.UplinkLoss} {
				ch.Boxes = append(ch.Boxes, boxView{Owner: target.ScheduleName(), Value: metric, Label: metric, Tone: metric, On: on[metric]})
			}
		}
		if kind == "bandwidth" && target.SNMP != nil {
			on := map[string]bool{}
			for _, iface := range target.SNMP.Interfaces {
				for _, metric := range iface.Metrics {
					on[iface.Name+"/"+metric] = true
				}
				for _, metric := range []string{config.IfaceIn, config.IfaceOut} {
					value := iface.Name + "/" + metric
					ch.Boxes = append(ch.Boxes, boxView{
						Owner: target.ScheduleName(),
						Value: value,
						Label: iface.DisplayName() + " " + metric,
						Tone:  metric,
						On:    on[value],
					})
				}
			}
		}
		out = append(out, ch)
	}
	return out
}

func (s *Server) postSelection(w http.ResponseWriter, r *http.Request) {
	kind := r.PathValue("kind")
	if kind != "uplink" && kind != "bandwidth" {
		http.NotFound(w, r)
		return
	}
	if err := s.parseBoundedForm(w, r); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	if err := checkWriteCSRF(r); err != nil {
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}
	span := pageRangeValue(r.PostFormValue("range"))
	err := s.updateConfig(func(cfg *config.Config) error {
		for i := range cfg.Targets {
			t := &cfg.Targets[i]
			mode := r.PostFormValue("mode." + t.ScheduleName())
			if mode == "" {
				continue
			}
			if mode == config.DisplayGraph {
				t.Display = config.DisplayGraph
			} else {
				t.Display = config.DisplayStatus
			}
			picks := r.PostForm["pick."+t.ScheduleName()]
			if kind == "uplink" {
				t.UplinkMetrics = uplinkFromSelection(cfg, *t, picks)
				continue
			}
			if t.SNMP == nil {
				continue
			}
			chosen := map[string][]string{}
			for _, pick := range picks {
				iface, metric, ok := splitIfacePick(pick)
				if !ok || (metric != config.IfaceIn && metric != config.IfaceOut) {
					continue
				}
				chosen[iface] = append(chosen[iface], metric)
			}
			for j := range t.SNMP.Interfaces {
				metrics := chosen[t.SNMP.Interfaces[j].Name]
				if metrics == nil {
					metrics = []string{}
				}
				t.SNMP.Interfaces[j].Metrics = metrics
			}
		}
		return nil
	})
	if err != nil {
		s.fail(w, "selection", err)
		return
	}
	http.Redirect(w, r, "/graph/"+kind+"?range="+span, http.StatusSeeOther)
}

// uplinkFromSelection stores one uplink choice from the graph page.
// Checked boxes are kept. With nothing checked, status keeps the metrics
// already stored for that target, and graph saves avg and loss. That is
// the same choice as finishUplink. An empty slice is not stored: prepare
// only fills a nil list, and it fills every metric, so the uplink would
// have no series or a different default than the editor.
func uplinkFromSelection(cfg *config.Config, target config.Target, picks []string) []string {
	target.UplinkMetrics = filterUplink(picks)
	return finishUplink(cfg, target)
}

func filterUplink(picks []string) []string {
	var out []string
	seen := map[string]struct{}{}
	for _, pick := range picks {
		switch pick {
		case config.UplinkMin, config.UplinkAvg, config.UplinkMax, config.UplinkLoss:
		default:
			continue
		}
		if _, ok := seen[pick]; ok {
			continue
		}
		seen[pick] = struct{}{}
		out = append(out, pick)
	}
	if out == nil {
		return []string{}
	}
	return out
}

func safeNext(v string) string {
	if v == "" || !strings.HasPrefix(v, "/") || strings.HasPrefix(v, "//") || strings.Contains(v, "://") || strings.ContainsAny(v, "\\\r\n") {
		return "/"
	}
	return v
}
