// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package web

import (
	"context"
	"html/template"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/seanmcadam/barnacle/internal/collect"
	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/model"
)

const noRangeSamples = "No samples in this range."

type ifaceView struct {
	Title           string
	Status          []StatusItem
	User            string
	Nav             string
	Label           string
	Addr            string
	Iface           string
	Tone            string
	State           string
	Detail          string
	TargetHref      string
	ScanHref        string
	Self            string
	Range           string
	Skip            string
	IfaceState      string
	Empty           string
	Bandwidth       template.HTML
	Errors          template.HTML
	BandwidthEmpty  string
	ErrorsEmpty     string
	BandwidthRange  string
	ErrorsRange     string
	Ranges          []rangeChoice
	BandwidthRanges []rangeChoice
	ErrorsRanges    []rangeChoice
}

func (s *Server) ifacePage(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	iface := r.PathValue("iface")
	if err := config.ValidIface(iface); err != nil {
		http.NotFound(w, r)
		return
	}
	target, ok := s.lookupIfaceTarget(name)
	if !ok {
		http.NotFound(w, r)
		return
	}
	if !configuredInterface(target, iface) {
		recorded, err := s.recordedInterface(r.Context(), s.ifaceTargetKey(target), iface)
		if err != nil {
			s.fail(w, "interface", err)
			return
		}
		if !recorded {
			http.NotFound(w, r)
			return
		}
	}
	view, err := s.loadIface(r, target, iface)
	if err != nil {
		s.fail(w, "interface", err)
		return
	}
	s.render(w, r, "iface", view)
}

// recordedIfaceNames returns interface names that have a stored
// bandwidth or error rate series for key. Names that fail ValidIface
// are dropped. The result is sorted.
func recordedIfaceNames(series []model.Series, key string) []string {
	if key == "" {
		return nil
	}
	seen := map[string]struct{}{}
	var names []string
	for _, item := range series {
		if labelValue(item, model.LabelTarget) != key || !ifaceRateMetric(item.Name) {
			continue
		}
		name := labelValue(item, model.LabelInterface)
		if err := config.ValidIface(name); err != nil {
			continue
		}
		if _, ok := seen[name]; ok {
			continue
		}
		seen[name] = struct{}{}
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func mergeIfaceNames(target config.Target, recorded []string) []string {
	seen := map[string]struct{}{}
	var names []string
	if target.SNMP != nil {
		for _, iface := range target.SNMP.Interfaces {
			if iface.Name == "" {
				continue
			}
			if _, ok := seen[iface.Name]; ok {
				continue
			}
			seen[iface.Name] = struct{}{}
			names = append(names, iface.Name)
		}
	}
	for _, name := range recorded {
		if _, ok := seen[name]; ok {
			continue
		}
		seen[name] = struct{}{}
		names = append(names, name)
	}
	return names
}

func (s *Server) recordedInterface(ctx context.Context, key, name string) (bool, error) {
	if key == "" || name == "" {
		return false, nil
	}
	series, err := s.store.ListSeries(ctx)
	if err != nil {
		return false, err
	}
	for _, item := range recordedIfaceNames(series, key) {
		if item == name {
			return true, nil
		}
	}
	return false, nil
}

func ifaceRateMetric(name string) bool {
	switch name {
	case model.MetricIfInOctets, model.MetricIfOutOctets, model.MetricIfInErrors, model.MetricIfOutErrors:
		return true
	default:
		return false
	}
}

// lookupIfaceTarget finds the configured target for an interface URL.
// Name, address, and a literal canonical IP match the same way the
// target page does. A hostname address is also matched by the resolved
// canonical IP, because interface links use that IP.
func (s *Server) lookupIfaceTarget(ref string) (config.Target, bool) {
	if target, ok := findConfiguredTarget(s.config(), ref); ok {
		return target, true
	}
	ip := collect.LiteralIdentity(ref)
	if ip == "" {
		return config.Target{}, false
	}
	for _, target := range s.config().Targets {
		if s.ifaceTargetKey(target) == ip {
			return target, true
		}
	}
	return config.Target{}, false
}

// ifaceTargetKey is the canonical IP used to read interface series.
// Unlike pageKey, this waits for a hostname lookup so a link that
// already uses the resolved IP can open on the first request.
func (s *Server) ifaceTargetKey(target config.Target) string {
	return s.targetKey(target.Address)
}

func configuredIfaceDisplay(target config.Target, name string) string {
	if target.SNMP != nil {
		for _, iface := range target.SNMP.Interfaces {
			if iface.Name == name {
				return iface.DisplayName()
			}
		}
	}
	return name
}

func configuredInterface(target config.Target, name string) bool {
	if target.SNMP == nil || name == "" {
		return false
	}
	for _, iface := range target.SNMP.Interfaces {
		if iface.Name == name {
			return true
		}
	}
	return false
}

func (s *Server) loadIface(r *http.Request, target config.Target, iface string) (ifaceView, error) {
	page, err := s.loadTarget(r, target)
	if err != nil {
		return ifaceView{}, err
	}
	key := s.ifaceTargetKey(target)
	ref := key
	if ref == "" {
		ref = target.ScheduleName()
	}
	global := pageRange(r)
	self := interfaceHref(ref, iface)
	ids := []string{"bandwidth", "errors"}
	overrides := graphOverrides(r, ids, global)
	bwSpan := graphRange(r, "bandwidth", global)
	errSpan := graphRange(r, "errors", global)
	scanKey, _ := s.scanIdentity(target)
	shown := configuredIfaceDisplay(target, iface)
	view := ifaceView{
		Title:           page.Label + " " + shown,
		Label:           page.Label,
		Addr:            page.Addr,
		Iface:           shown,
		Tone:            page.Tone,
		State:           page.State,
		Detail:          page.Detail,
		TargetHref:      targetHref(ref),
		ScanHref:        scanHref(scanRef(scanKey, target)),
		Self:            self,
		Range:           global,
		Skip:            page.InterfaceNote,
		BandwidthRange:  bwSpan,
		ErrorsRange:     errSpan,
		Ranges:          globalRangeChoices(self, "", global),
		BandwidthRanges: graphRangeChoices(self, "", global, "bandwidth", bwSpan, overrides),
		ErrorsRanges:    graphRangeChoices(self, "", global, "errors", errSpan, overrides),
	}
	if view.Skip == "" && key != "" {
		state, err := s.linkState(r.Context(), model.LinkTarget(key, iface))
		if err != nil {
			return ifaceView{}, err
		}
		view.IfaceState = state
	}
	now := s.now()
	end := now.Add(time.Second)
	bwWindow, _ := rangeWindow(bwSpan)
	errWindow, _ := rangeWindow(errSpan)
	bwHas, err := s.ifaceHasSamples(r.Context(), key, iface, now.Add(-bwWindow), end)
	if err != nil {
		return ifaceView{}, err
	}
	errHas, err := s.ifaceHasSamples(r.Context(), key, iface, now.Add(-errWindow), end)
	if err != nil {
		return ifaceView{}, err
	}
	if !bwHas && !errHas {
		view.Empty = noRangeSamples
		return view, nil
	}
	if bwHas {
		view.Bandwidth = ifaceDrawing("bandwidth", bwSpan, "octets/s", ifaceBandwidthSeries(key, iface))
	} else {
		view.BandwidthEmpty = noRangeSamples
	}
	if errHas {
		view.Errors = ifaceDrawing("errors", errSpan, "errors/s", ifaceErrorSeries(key, iface))
	} else {
		view.ErrorsEmpty = noRangeSamples
	}
	return view, nil
}

func (s *Server) ifaceHasSamples(ctx context.Context, key, iface string, start, end time.Time) (bool, error) {
	if key == "" {
		return false, nil
	}
	series, err := s.store.ListSeries(ctx)
	if err != nil {
		return false, err
	}
	for _, item := range series {
		if labelValue(item, model.LabelTarget) != key || labelValue(item, model.LabelInterface) != iface {
			continue
		}
		if !ifaceMetric(item.Name) {
			continue
		}
		samples, err := s.store.QuerySamples(ctx, item, start, end)
		if err != nil {
			return false, err
		}
		if len(samples) > 0 {
			return true, nil
		}
	}
	return false, nil
}

func ifaceMetric(name string) bool {
	switch name {
	case model.MetricIfInOctets, model.MetricIfOutOctets, model.MetricIfInErrors, model.MetricIfOutErrors, model.MetricSNMPOK:
		return true
	default:
		return false
	}
}

func ifaceBandwidthSeries(key, iface string) []seriesView {
	return []seriesView{
		ifaceSeries("in", "in", model.MetricIfInOctets, key, iface),
		ifaceSeries("out", "out", model.MetricIfOutOctets, key, iface),
	}
}

func ifaceErrorSeries(key, iface string) []seriesView {
	return []seriesView{
		ifaceSeries("in errors", "in", model.MetricIfInErrors, key, iface),
		ifaceSeries("out errors", "out", model.MetricIfOutErrors, key, iface),
	}
}

func ifaceSeries(legend, role, metric, key, iface string) seriesView {
	return seriesView{
		Legend:    legend,
		Target:    key,
		Metric:    metric,
		Interface: iface,
		Role:      role,
		Query:     metric + `{interface="` + promEscape(iface) + `",target="` + promEscape(key) + `"}`,
	}
}

func ifaceDrawing(kind, span, unit string, series []seriesView) template.HTML {
	gaps := false
	spec := chartSpecOf(kind, span, series)
	spec.YLabel = unit
	spec.SpanGaps = &gaps
	encoded, err := marshalChart(spec)
	if err != nil {
		return ""
	}
	return drawingWrap(series, chartInner(encoded))
}

func targetHref(ref string) string {
	return "/device/" + ref
}

// interfaceHref is the canonical path for one configured interface.
// Each slash-separated piece is escaped on its own so a name such as
// GigabitEthernet1/0/1 stays readable and a space or other reserved
// character cannot break the path.
func interfaceHref(target, iface string) string {
	parts := strings.Split(iface, "/")
	for i, part := range parts {
		parts[i] = url.PathEscape(part)
	}
	return targetHref(target) + "/interface/" + strings.Join(parts, "/")
}
