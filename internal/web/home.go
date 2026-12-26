// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package web

import (
	"context"
	"fmt"
	"net/http"
	"time"

	"net"
	"strings"

	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/model"
	"github.com/seanmcadam/barnacle/internal/timefmt"
	"github.com/seanmcadam/barnacle/internal/version"
)

const (
	// seriesUnreachable is the ping collector's liveness sample.
	// 0 means a reply arrived, 1 means the burst got none. The web package
	// reads the series. It does not import the collector.
	seriesUnreachable = model.MetricPingUnreachable
	labelTarget       = model.LabelTarget

	reasonUp        = "up"
	reasonWarn      = "warn"
	reasonDegraded  = "degraded"
	reasonFlapping  = "flapping"
	reasonDown      = "down"
	reasonCritical  = "critical"
	reasonUpstream  = "upstream"
	toneGreen       = "green"
	toneYellow      = "yellow"
	toneRed         = "red"
	toneGated       = "gated"
	toneDisabled    = "disabled"
	reasonDisabled  = "disabled"
	freshIntervals  = 3
	flapMinOutages  = 2
	recentAlertRows = 20

	// flapWindow is how far back two closed outages still count as flapping.
	// The up/down streak itself is not stored. The page reads outages only.
	flapWindow = 15 * time.Minute
)

// StatusItem is one entry on the home status line.
// Extra items are rendered in this list, on the same line.
// An empty Href renders the text without a link.
type StatusItem struct {
	Class string
	Text  string
	Href  string
}

type homeView struct {
	Title         string
	Status        []StatusItem
	Uplink        graphView
	Bandwidth     graphView
	TargetGraphs  []graphView
	Lights        []lightView
	Tiles         []tileView
	User          string
	Nav           string
	Charts        bool
	UseGroups     bool
	GroupNote     string
	GroupRange    string
	Groups        []homeGroupChoice
	HomeGraphs    []homeGraphPanel
	SelectedGroup string
	GroupRanges   []homeRangeChoice
	HomeRanges    []rangeChoice
	CSRF          string
	Next          string
}

// lightView is one homepage traffic light. Label is the display name,
// or the address when the entry has no name. Detail is visible text, so
// the reason does not depend on hover or color.
type lightView struct {
	Name       string
	Label      string
	Addr       string
	Title      string
	Href       string
	Tone       string
	State      string
	Reason     string
	Detail     string
	Disabled   bool
	ToggleHref string
}

type tileView struct {
	Name      string
	Addr      string
	Title     string
	Href      string
	Tone      string
	Reason    string
	Since     string
	Mode      string
	ModeLabel string
}

type alertKey struct {
	target string
	name   string
}

func (s *Server) loadHome(r *http.Request) (homeView, error) {
	now := s.now()
	ctx := r.Context()
	alerts, err := s.store.QueryAlerts(ctx, time.Time{}, time.Time{})
	if err != nil {
		return homeView{}, err
	}
	latest := latestAlerts(alerts)
	window := s.interval() * freshIntervals
	sampleStart := now.Add(-window)
	sampleEnd := now.Add(time.Second)

	cfg := s.config()
	lights, tiles, collectorsOK, err := s.homeLights(ctx, cfg, now, sampleStart, sampleEnd, latest)
	if err != nil {
		return homeView{}, err
	}

	view := homeView{
		Title:  "Home",
		Lights: lights,
		Tiles:  tiles,
		User:   s.user(r),
	}
	note := ""
	if homeGroupsConfigured(cfg) {
		groups, err := s.loadHomeGroups(r, cfg)
		if err != nil {
			return homeView{}, err
		}
		view.UseGroups = true
		view.GroupNote = groups.Note
		view.GroupRange = groups.Range
		view.Groups = groups.Choices
		view.HomeGraphs = groups.Panels
		view.SelectedGroup = groups.Selected
		view.GroupRanges = groups.Ranges
		view.Charts = groups.Charts
	} else {
		graphs, chartsNote, charts := s.homeTargetGraphs(r, cfg)
		note = chartsNote
		view.TargetGraphs = graphs
		view.HomeRanges = globalRangeChoices("/", "", pageRange(r))
		view.Charts = charts
	}
	items, err := s.statusItems(now, collectorsOK, openAlertCount(latest), note)
	if err != nil {
		return homeView{}, err
	}
	view.Status = items
	return view, nil
}

func checkDisplayName(check config.Check) string {
	return strings.TrimSpace(check.Name)
}

// loadStatus is the status line without the bingo board. It still
// checks that each monitor's canonical IP has a fresh sample.
func (s *Server) loadStatus(r *http.Request) ([]StatusItem, error) {
	now := s.now()
	ctx := r.Context()
	alerts, err := s.store.QueryAlerts(ctx, time.Time{}, time.Time{})
	if err != nil {
		return nil, err
	}
	fresh, err := s.collectorsFresh(ctx, now)
	if err != nil {
		return nil, err
	}
	_, _, note, _ := s.bands(r, s.config())
	return s.statusItems(now, fresh, openAlertCount(latestAlerts(alerts)), note)
}

func (s *Server) collectorsFresh(ctx context.Context, now time.Time) (bool, error) {
	window := s.interval() * freshIntervals
	start := now.Add(-window)
	end := now.Add(time.Second)
	_, _, ok, err := s.homeLights(ctx, s.config(), now, start, end, nil)
	return ok, err
}

type loadedMonitor struct {
	monitor config.Monitor
	key     string
	outages []model.Outage
	sample  model.Sample
	fresh   bool
}

type gateInfo struct {
	gated map[string]bool
	since map[string]time.Time
}

// gateInfo is the device-to-device hold for this page.
// A monitor is gated when any upstream target has an open outage.
// since is that upstream outage's start. A gated monitor is not shown
// as down and is not a stale collector: the poll wrote nothing for it.
func (s *Server) gateInfo(ctx context.Context, monitors []config.Monitor) (gateInfo, error) {
	down := make(map[string]time.Time)
	depends := make(map[string]string)
	for _, monitor := range monitors {
		key := s.pageKey(monitor.Address)
		if monitor.Kind == config.KindHost {
			key = s.monitorKey(monitor)
		}
		if key == "" {
			continue
		}
		outages, err := s.store.ListOutages(ctx, key)
		if err != nil {
			return gateInfo{}, err
		}
		if start, ok := openOutageStart(outages); ok {
			down[key] = start
		}
		if monitor.DependsOn != "" {
			depends[key] = monitor.DependsOn
		}
	}
	gated, since := gateFrom(depends, down)
	return gateInfo{gated: gated, since: since}, nil
}

// gateFrom walks dependsOn. down maps a canonical IP to its open outage
// start. A device is gated when the walk reaches one of those IPs.
// The returned since is the nearest down ancestor's start.
func gateFrom(depends map[string]string, down map[string]time.Time) (map[string]bool, map[string]time.Time) {
	gated := map[string]bool{}
	since := map[string]time.Time{}
	for key := range depends {
		start, held := upstreamOpen(key, depends, down)
		if !held {
			continue
		}
		gated[key] = true
		since[key] = start
	}
	return gated, since
}

// upstreamOpen walks from key's parent toward the root.
// The first open outage on that walk is the gate. A cycle is a gate
// with no start; validation rejects cycles before a poll runs.
func upstreamOpen(key string, depends map[string]string, down map[string]time.Time) (time.Time, bool) {
	seen := map[string]struct{}{}
	cur := depends[key]
	for cur != "" {
		if _, ok := seen[cur]; ok {
			return time.Time{}, true
		}
		seen[cur] = struct{}{}
		if start, ok := down[cur]; ok {
			return start, true
		}
		cur = depends[cur]
	}
	return time.Time{}, false
}

func openOutageStart(outages []model.Outage) (time.Time, bool) {
	var start time.Time
	found := false
	for _, outage := range outages {
		if !outage.End.IsZero() {
			continue
		}
		if !found || outage.Start.After(start) {
			start = outage.Start
			found = true
		}
	}
	return start, found
}

// upstreamTile is the traffic light for a device that was not checked
// because an upstream device is down. It is not green, yellow, or red:
// those colors are the device's own reachability, latency, and alerts.
// The gate writes no outage, so this color is derived from the upstream
// outage and disappears when that outage closes.
func upstreamTile(name string, now, since time.Time) tileView {
	text := "upstream down"
	if !since.IsZero() {
		text = "upstream down for " + formatFor(age(now, since))
	}
	return tileView{
		Href:   "/device/" + name,
		Tone:   toneGated,
		Reason: reasonUpstream,
		Since:  text,
	}
}

func (s *Server) statusItems(now time.Time, collectorsOK bool, alerts int, note string) ([]StatusItem, error) {
	cfg := s.config()
	clockText, err := timefmt.Format(now, s.location(), cfg.Clock)
	if err != nil {
		return nil, err
	}
	storageMode := "storage persistent"
	if cfg.Ephemeral() {
		storageMode = "storage ephemeral"
	}
	collectors := "collectors ok"
	if !collectorsOK {
		collectors = "collectors stale"
	}
	items := []StatusItem{
		{Class: "status-clock", Text: clockText + "  " + version.Label()},
		{Class: "status-alerts", Text: fmt.Sprintf("alerts %d", alerts), Href: "/status"},
		{Class: "status-storage", Text: storageMode, Href: "/status"},
		{Class: "status-collectors", Text: collectors, Href: "/status"},
	}
	if !s.persistent {
		items = append(items, StatusItem{Class: "status-config", Text: "config not persistent", Href: "/status"})
	}
	items = append(items, s.extra...)
	if note != "" {
		items = append(items, StatusItem{Class: "status-grafana", Text: note, Href: "/status"})
	}
	for i := range items {
		if items[i].Class == "status-clock" {
			items[i].Href = ""
			continue
		}
		if items[i].Href == "" {
			items[i].Href = "/status"
		}
	}
	items = append(items, StatusItem{Class: "status-reserve", Text: "..", Href: "/status"})
	return items, nil
}

func openAlertCount(latest map[alertKey]model.Alert) int {
	n := 0
	for _, al := range latest {
		switch al.State {
		case model.StateWarn, model.StateCritical:
			n++
		}
	}
	return n
}

func latestAlerts(alerts []model.Alert) map[alertKey]model.Alert {
	out := make(map[alertKey]model.Alert, len(alerts))
	for _, al := range alerts {
		out[alertKey{target: al.Target, name: al.Name}] = al
	}
	return out
}

// classify colors one tile from stored outages and alerts.
// name is the config name and the /device/ path. key is the canonical
// IP used for outages, samples, and target-scoped alerts.
// It does not re-evaluate thresholds. Warn and critical are the latest
// stored alert states from internal/alert. Down is an open outage.
// Flapping is two or more closed outages that ended inside flapWindow.
// Degraded is an up target whose latest fresh unreachable sample is at
// least 1, which is a failing probe that has not reached N yet.
// A target with no display mode is Status: a tile, and not a graph series.
// upSince is the first stored liveness sample. An up target with no
// closed outage uses that time, so "up for" is not 0s just because the
// target has never gone down.
func classify(name, key string, now time.Time, outages []model.Outage, latest map[alertKey]model.Alert, sample model.Sample, fresh bool, upSince time.Time) tileView {
	var open *model.Outage
	var lastClose time.Time
	var flaps []model.Outage
	cutoff := now.Add(-flapWindow)
	for i := range outages {
		outage := outages[i]
		if outage.End.IsZero() {
			if open == nil || outage.Start.After(open.Start) {
				cp := outage
				open = &cp
			}
			continue
		}
		if lastClose.IsZero() || outage.End.After(lastClose) {
			lastClose = outage.End
		}
		if !outage.End.Before(cutoff) {
			flaps = append(flaps, outage)
		}
	}

	reason := reasonUp
	since := lastClose
	if since.IsZero() {
		since = upSince
	}
	switch {
	case open != nil:
		reason = reasonDown
		since = open.Start
	case alertTime(latest, key, model.StateCritical):
		reason = reasonCritical
		since, _ = alertWhen(latest, key, model.StateCritical)
	case alertTime(latest, key, model.StateWarn):
		reason = reasonWarn
		since, _ = alertWhen(latest, key, model.StateWarn)
	case len(flaps) >= flapMinOutages:
		reason = reasonFlapping
		since = flaps[0].Start
		for _, outage := range flaps[1:] {
			if outage.Start.Before(since) {
				since = outage.Start
			}
		}
	case fresh && sample.Value >= 1:
		reason = reasonDegraded
		since = sample.Time
	}

	tone := toneGreen
	switch reason {
	case reasonDown, reasonCritical:
		tone = toneRed
	case reasonWarn, reasonDegraded, reasonFlapping:
		tone = toneYellow
	}
	return tileView{
		Href:   "/device/" + name,
		Tone:   tone,
		Reason: reason,
		Since:  reason + " for " + formatFor(age(now, since)),
	}
}

// tileText is the bingo label. A named target keeps its name and puts the
// address on a second line. A target with no name shows that address once.
// configured is the canonical IP when the read path knows one. resolved
// replaces that address when a caller already has a more specific one.
func tileText(name, configured, resolved string) (label, addr, title string) {
	shown := configured
	if resolved != "" {
		shown = resolved
	}
	unnamed := name == "" || name == configured || (shown != "" && name == shown) || net.ParseIP(name) != nil
	if unnamed {
		if shown == "" {
			shown = name
		}
		return shown, "", shown
	}
	if shown == "" {
		return name, "", name
	}
	return name, shown, strings.TrimSpace(name + " " + shown)
}

func alertTime(latest map[alertKey]model.Alert, target string, state model.State) bool {
	_, ok := alertWhen(latest, target, state)
	return ok
}

func alertWhen(latest map[alertKey]model.Alert, target string, state model.State) (time.Time, bool) {
	var when time.Time
	found := false
	for key, al := range latest {
		if key.target != target || al.State != state {
			continue
		}
		if !found || al.Time.After(when) {
			when = al.Time
			found = true
		}
	}
	return when, found
}

func age(now, since time.Time) time.Duration {
	if since.IsZero() || now.Before(since) {
		return 0
	}
	return now.Sub(since)
}

func formatFor(d time.Duration) string {
	if d < 0 {
		d = 0
	}
	d = d.Truncate(time.Second)
	switch {
	case d >= time.Hour && d%time.Hour == 0:
		return fmt.Sprintf("%dh", int(d/time.Hour))
	case d >= time.Hour:
		return fmt.Sprintf("%dh%dm", int(d/time.Hour), int((d%time.Hour)/time.Minute))
	case d >= time.Minute && d%time.Minute == 0:
		return fmt.Sprintf("%dm", int(d/time.Minute))
	case d >= time.Minute:
		return fmt.Sprintf("%dm%ds", int(d/time.Minute), int((d%time.Minute)/time.Second))
	default:
		return fmt.Sprintf("%ds", int(d/time.Second))
	}
}
