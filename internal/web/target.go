// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package web

import (
	"context"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/seanmcadam/barnacle/internal/collect"
	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/model"
	"github.com/seanmcadam/barnacle/internal/probe"
)

const (
	detailOutageRows = 50
	detailAlertRows  = 20
	detailTrapRows   = 50

	skipUpstream = "Skipped because the upstream device is down."
	skipPing     = "Skipped because ping failed."
	noSamples    = "No samples yet."
	noTraps      = "No traps stored."
)

type targetView struct {
	Title          string
	Status         []StatusItem
	User           string
	Nav            string
	Label          string
	Addr           string
	Tone           string
	State          string
	Reason         string
	Detail         string
	Mode           string
	Day            string
	Week           string
	Month          string
	Outages        []outageRow
	Alerts         []alertRow
	ShowInterfaces bool
	InterfaceNote  string
	Links          []linkRow
	Sections       []capabilityView
	ScanHref       string
	LastScan       *probe.Report
	CSRF           string
	Next           string
	Disabled       bool
	ToggleHref     string
	CollectError   string
	CollectSince   string
}

type capabilityView struct {
	ID    string
	Title string
	Note  string
	Rows  []metricRow
	Traps []trapRow
}

func (s *Server) loadTarget(r *http.Request, target config.Target) (targetView, error) {
	now := s.now()
	ctx := r.Context()
	cfg := s.config()
	key := s.pageTargetKey(target)
	window := s.interval() * freshIntervals
	sampleStart := now.Add(-window)
	sampleEnd := now.Add(time.Second)

	alerts, err := s.store.QueryAlerts(ctx, time.Time{}, time.Time{})
	if err != nil {
		return targetView{}, err
	}
	latest := latestAlerts(alerts)

	var deviceOutages []model.Outage
	var outages []model.Outage
	if key != "" {
		deviceOutages, err = s.store.ListOutages(ctx, key)
		if err != nil {
			return targetView{}, err
		}
		outages = append(outages, deviceOutages...)
		for _, check := range target.Checks {
			rows, err := s.store.ListOutages(ctx, model.CheckTarget(key, check.Name))
			if err != nil {
				return targetView{}, err
			}
			outages = append(outages, rows...)
		}
		sortOutages(outages)
	}
	gated, since, err := s.targetGate(ctx, cfg, key)
	if err != nil {
		return targetView{}, err
	}
	var viewLight lightView
	if target.Disabled {
		viewLight = s.lightView(target, key, disabledLight())
		gated = false
	} else {
		in, _, err := s.lightInput(ctx, target, key, deviceOutages, now, sampleStart, sampleEnd, latest)
		if err != nil {
			return targetView{}, err
		}
		if gated {
			in.Gated = true
			in.Upstream = upstreamText(now, since)
		}
		light := decideLight(in)
		viewLight = s.lightView(target, key, light)
	}

	pingFailed := false
	if target.Pinged() && key != "" && !gated {
		sample, fresh, err := s.latestSample(ctx, key, seriesUnreachable, sampleStart, sampleEnd)
		if err != nil {
			return targetView{}, err
		}
		pingFailed = fresh && sample.Value >= 1
	}

	storedTraps := false
	if key != "" && cfg.Traps.On() {
		traps, err := s.store.QueryTrapsBySource(ctx, key, time.Time{}, time.Time{}, 1)
		if err != nil {
			return targetView{}, err
		}
		storedTraps = len(traps) > 0
	}
	choices := targetSections(sectionInputFrom(target, cfg.Traps.On(), storedTraps))

	series, err := s.store.ListSeries(ctx)
	if err != nil {
		return targetView{}, err
	}
	sections := make([]capabilityView, 0, len(choices))
	for _, choice := range choices {
		section, err := s.capabilitySection(ctx, choice, target, key, series, now, gated, pingFailed)
		if err != nil {
			return targetView{}, err
		}
		sections = append(sections, section)
	}

	day, week, month := s.periods(now, outages)
	outRows, err := s.newestOutages(outages, now)
	if err != nil {
		return targetView{}, err
	}
	alertRows, err := s.targetAlerts(alerts, key)
	if err != nil {
		return targetView{}, err
	}
	recorded := recordedIfaceNames(series, key)
	showInterfaces := target.SNMP != nil || len(recorded) > 0
	ifaceNote := ""
	var links []linkRow
	if showInterfaces {
		ifaceNote = skipNote(gated, pingFailed)
		links, err = s.targetLinks(ctx, target, key, recorded, ifaceNote == "")
		if err != nil {
			return targetView{}, err
		}
	}

	label := viewLight.Label
	addr := key
	if addr == "" {
		addr = strings.TrimSpace(target.Address)
	}
	scanKey, scanHost := s.scanIdentity(target)
	view := targetView{
		Title:          label,
		Label:          label,
		Addr:           addr,
		Tone:           viewLight.Tone,
		State:          viewLight.State,
		Reason:         viewLight.Reason,
		Detail:         viewLight.Detail,
		Mode:           modeLabel(target.Display),
		Day:            day,
		Week:           week,
		Month:          month,
		Outages:        outRows,
		Alerts:         alertRows,
		ShowInterfaces: showInterfaces,
		InterfaceNote:  ifaceNote,
		Links:          links,
		Sections:       sections,
		ScanHref:       scanHref(scanRef(scanKey, target)),
		Disabled:       target.Disabled,
		ToggleHref:     viewLight.ToggleHref,
	}
	if target.SSH != nil && key != "" {
		errText, sinceText, err := s.collectFailureText(ctx, target, key)
		if err != nil {
			return targetView{}, err
		}
		view.CollectError = errText
		view.CollectSince = sinceText
	}
	if held, ok := s.scans.get(scanKey); ok {
		report := held.report
		if report.Host == "" {
			report.Host = scanHost
		}
		view.LastScan = &report
	}
	return view, nil
}

// skipNote is the page text when ping or an upstream gate stops later
// checks. An empty result means those checks are not skipped.
func skipNote(gated, pingFailed bool) string {
	if gated {
		return skipUpstream
	}
	if pingFailed {
		return skipPing
	}
	return ""
}

func (s *Server) pageTargetKey(target config.Target) string {
	if key := s.pageKey(target.Address); key != "" {
		return key
	}
	// A cache miss or a failed refresh still has the last successful IP.
	// Falling through to the check name would revive pre-resolution fails
	// after the check had already recovered on the IP series.
	return s.lastResolved(target.Address)
}

func (s *Server) targetGate(ctx context.Context, cfg config.Config, key string) (bool, time.Time, error) {
	if key == "" {
		return false, time.Time{}, nil
	}
	down := make(map[string]time.Time)
	depends := make(map[string]string)
	disabledParent := make(map[string]string)
	for _, target := range cfg.Targets {
		id := s.pageKey(target.Address)
		if id != "" && target.Disabled {
			disabledParent[id] = target.DependsOn
		}
	}
	for _, target := range cfg.Targets {
		id := s.pageKey(target.Address)
		if id == "" {
			continue
		}
		outages, err := s.store.ListOutages(ctx, id)
		if err != nil {
			return false, time.Time{}, err
		}
		if target.Disabled {
			continue
		}
		if start, ok := openOutageStart(outages); ok {
			down[id] = start
		}
		if target.DependsOn != "" {
			depends[id] = skipDisabledDepends(target.DependsOn, disabledParent)
		}
	}
	gated, since := gateFrom(depends, down)
	return gated[key], since[key], nil
}

func (s *Server) capabilitySection(ctx context.Context, choice sectionChoice, target config.Target, key string, series []model.Series, now time.Time, gated, pingFailed bool) (capabilityView, error) {
	view := capabilityView{ID: sectionID(choice), Title: sectionTitle(choice)}
	switch choice.Kind {
	case sectionTraps:
		if key == "" {
			view.Note = noTraps
			return view, nil
		}
		traps, err := s.store.QueryTrapsBySource(ctx, key, time.Time{}, time.Time{}, detailTrapRows)
		if err != nil {
			return capabilityView{}, err
		}
		if len(traps) == 0 {
			view.Note = noTraps
			return view, nil
		}
		rows := make([]trapRow, 0, len(traps))
		for _, event := range traps {
			when, err := s.stamp(event.Time)
			if err != nil {
				return capabilityView{}, err
			}
			name := event.Name
			if name == "" {
				name = "-"
			}
			rows = append(rows, trapRow{
				When:   when,
				Source: event.Source,
				OID:    event.OID,
				Name:   name,
				Binds:  bindText(event.VarBinds),
			})
		}
		view.Traps = rows
		return view, nil
	case sectionSNMP, sectionSSH, sectionSMART:
		if note := skipNote(gated, pingFailed); note != "" {
			view.Note = note
			return view, nil
		}
	case sectionPing:
		if gated {
			view.Note = skipUpstream
			return view, nil
		}
	}
	rows, err := s.sectionRows(ctx, choice, key, series, now.Add(-24*time.Hour), now.Add(time.Second))
	if err != nil {
		return capabilityView{}, err
	}
	if choice.Kind == sectionCheck {
		state, err := s.checkStateRow(ctx, choice, key, now)
		if err != nil {
			return capabilityView{}, err
		}
		if state.Name != "" {
			rows = append([]metricRow{state}, rows...)
		}
	}
	if len(rows) == 0 {
		view.Note = noSamples
		return view, nil
	}
	view.Rows = rows
	return view, nil
}

func (s *Server) sectionRows(ctx context.Context, choice sectionChoice, key string, series []model.Series, start, end time.Time) ([]metricRow, error) {
	if key == "" {
		if choice.Kind != sectionCheck || choice.CheckID == "" {
			return nil, nil
		}
		key = choice.CheckID
	}
	var rows []metricRow
	for _, item := range series {
		if labelValue(item, model.LabelTarget) == "" || labelValue(item, model.LabelTarget) != key {
			continue
		}
		if choice.Kind == sectionCheck && labelValue(item, model.LabelCheck) != choice.CheckID {
			continue
		}
		if !sectionMetric(choice, item.Name) {
			continue
		}
		sample, ok, err := s.store.LatestSample(ctx, item, end)
		if err != nil {
			return nil, err
		}
		if !ok || (!start.IsZero() && sample.Time.Before(start)) {
			continue
		}
		rows = append(rows, metricRow{
			Name:  metricLabel(item),
			Value: formatMetric(item.Name, sample.Value),
		})
	}
	return rows, nil
}

func (s *Server) checkStateRow(ctx context.Context, choice sectionChoice, key string, now time.Time) (metricRow, error) {
	if key == "" {
		key = choice.CheckID
	}
	if key == "" {
		return metricRow{}, nil
	}
	series := model.MetricProbeFail
	failAt := 1.0
	switch choice.CheckKind {
	case config.KindHTTP:
		series = model.MetricHTTPOK
		failAt = 0
	case config.KindDNS:
		series = model.MetricDNSOK
		failAt = 0
	}
	window := s.interval() * freshIntervals
	sample, ok, err := s.latestCheckSample(ctx, key, choice.CheckID, series, now.Add(-window), now.Add(time.Second))
	if err != nil {
		return metricRow{}, err
	}
	if !ok {
		return metricRow{Name: "state", Value: "no data"}, nil
	}
	fail := sample.Value >= failAt
	if series != model.MetricProbeFail {
		fail = sample.Value <= failAt
	}
	if fail {
		return metricRow{Name: "state", Value: "fail"}, nil
	}
	return metricRow{Name: "state", Value: "pass"}, nil
}

func sectionMetric(choice sectionChoice, name string) bool {
	family, ok := metricFamily(name)
	if !ok {
		return false
	}
	switch choice.Kind {
	case sectionPing:
		return family == "Ping"
	case sectionSNMP:
		return family == "SNMP"
	case sectionSSH:
		return family == "SSH"
	case sectionSMART:
		return family == "SMART"
	case sectionCheck:
		if choice.CheckKind == config.KindDNS {
			return family == "DNS"
		}
		if choice.CheckKind == config.KindHTTP {
			return family == "HTTP"
		}
	}
	return false
}

func sectionID(choice sectionChoice) string {
	if choice.Kind == sectionCheck {
		id := "check-" + choice.CheckName
		if choice.CheckName == "" {
			id = "check-" + choice.CheckKind
		}
		return id
	}
	return choice.Kind
}

func sectionTitle(choice sectionChoice) string {
	switch choice.Kind {
	case sectionPing:
		return "Ping"
	case sectionSNMP:
		return "SNMP"
	case sectionTraps:
		return "Traps"
	case sectionSSH:
		return "SSH"
	case sectionSMART:
		return "SMART"
	case sectionCheck:
		name := choice.CheckName
		if name == "" {
			name = choice.CheckKind
		}
		kind := strings.ToUpper(choice.CheckKind)
		if kind == "" {
			return name
		}
		return name + " (" + kind + ")"
	default:
		return choice.Kind
	}
}

func sortOutages(outages []model.Outage) {
	sort.Slice(outages, func(i, j int) bool {
		if outages[i].Start.Equal(outages[j].Start) {
			return outages[i].Target < outages[j].Target
		}
		return outages[i].Start.Before(outages[j].Start)
	})
}

func (s *Server) newestOutages(outages []model.Outage, now time.Time) ([]outageRow, error) {
	sortOutages(outages)
	if len(outages) > detailOutageRows {
		outages = outages[len(outages)-detailOutageRows:]
	}
	rows := make([]outageRow, 0, len(outages))
	for i := len(outages) - 1; i >= 0; i-- {
		row, err := s.outageRow(outages[i], now)
		if err != nil {
			return nil, err
		}
		if _, check, ok := model.SplitCheckTarget(outages[i].Target); ok {
			row.Check = check
		} else {
			row.Check = "ping"
		}
		rows = append(rows, row)
	}
	return rows, nil
}

func alertOnTarget(alertTarget, key string) bool {
	if alertTarget == key {
		return true
	}
	device, _, ok := model.SplitCheckTarget(alertTarget)
	return ok && device == key
}

func (s *Server) targetAlerts(alerts []model.Alert, key string) ([]alertRow, error) {
	if key == "" {
		return nil, nil
	}
	var matched []model.Alert
	for _, al := range alerts {
		if alertOnTarget(al.Target, key) {
			matched = append(matched, al)
		}
	}
	if len(matched) > detailAlertRows {
		matched = matched[len(matched)-detailAlertRows:]
	}
	rows := make([]alertRow, 0, len(matched))
	for i := len(matched) - 1; i >= 0; i-- {
		al := matched[i]
		when, err := s.stamp(al.Time)
		if err != nil {
			return nil, err
		}
		rows = append(rows, alertRow{
			When:    when,
			Target:  model.DisplayTarget(al.Target),
			Name:    al.Name,
			State:   string(al.State),
			Message: al.Message,
		})
	}
	return rows, nil
}

func (s *Server) targetLinks(ctx context.Context, target config.Target, key string, recorded []string, withState bool) ([]linkRow, error) {
	names := mergeIfaceNames(target, recorded)
	if len(names) == 0 {
		return nil, nil
	}
	ref := key
	if ref == "" {
		ref = target.ScheduleName()
	}
	rows := make([]linkRow, 0, len(names))
	for _, name := range names {
		row := linkRow{Name: configuredIfaceDisplay(target, name), Href: interfaceHref(ref, name)}
		if withState && key != "" {
			state, err := s.linkState(ctx, model.LinkTarget(key, name))
			if err != nil {
				return nil, err
			}
			row.State = state
		}
		rows = append(rows, row)
	}
	return rows, nil
}

// configuredTarget finds a target by schedule name, stored name, address,
// canonical literal IP, or the resolved IP of a hostname target.
func (s *Server) configuredTarget(ref string) (config.Target, bool) {
	cfg := s.config()
	if target, ok := findConfiguredTarget(cfg, ref); ok {
		return target, true
	}
	ip := collect.LiteralIdentity(ref)
	if ip == "" {
		return config.Target{}, false
	}
	for _, target := range cfg.Targets {
		if s.pageKey(target.Address) == ip {
			return target, true
		}
	}
	return config.Target{}, false
}

func (s *Server) collectFailureText(ctx context.Context, target config.Target, key string) (string, string, error) {
	notes := []struct {
		kind  string
		label string
	}{
		{model.BlobSSHCollect, "SSH"},
		{model.BlobSMARTCollect, "SMART"},
		{model.BlobSSHBanner, "SSH banner"},
	}
	var parts []string
	var since time.Time
	for _, item := range notes {
		if item.kind == model.BlobSMARTCollect && (target.SSH.SMART == nil || !target.SSH.SMART.Enabled) {
			continue
		}
		if item.kind == model.BlobSSHBanner && !target.SSH.BannerOn() {
			continue
		}
		note, ok, err := s.collectNote(ctx, key, item.kind)
		if err != nil {
			return "", "", err
		}
		if !ok || strings.TrimSpace(note.Error) == "" {
			continue
		}
		parts = append(parts, strings.TrimSpace(note.Error))
		if since.IsZero() || (!note.Since.IsZero() && note.Since.Before(since)) {
			since = note.Since
		}
	}
	if len(parts) == 0 {
		return "", "", nil
	}
	when := ""
	if !since.IsZero() {
		formatted, err := s.stamp(since)
		if err != nil {
			return "", "", err
		}
		when = formatted
	}
	return strings.Join(parts, "; "), when, nil
}

func findConfiguredTarget(cfg config.Config, ref string) (config.Target, bool) {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return config.Target{}, false
	}
	ip := collect.LiteralIdentity(ref)
	for _, target := range cfg.Targets {
		if target.ScheduleName() == ref || strings.TrimSpace(target.Name) == ref || strings.TrimSpace(target.Address) == ref {
			return target, true
		}
		if ip != "" && collect.LiteralIdentity(target.Address) == ip {
			return target, true
		}
	}
	for _, target := range cfg.Targets {
		for _, check := range target.Checks {
			if check.Name == ref {
				return target, true
			}
		}
	}
	return config.Target{}, false
}
