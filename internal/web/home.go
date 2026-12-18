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
	toneGreen       = "green"
	toneYellow      = "yellow"
	toneRed         = "red"
	freshIntervals  = 3
	flapMinOutages  = 2
	recentAlertRows = 20

	// flapWindow is how far back two closed outages still count as flapping.
	// The up/down streak itself is not stored. The page reads outages only.
	flapWindow = 15 * time.Minute
)

// StatusItem is one entry on the home status line.
// Extra items are rendered in this list, on the same line.
type StatusItem struct {
	Class string
	Text  string
	Href  string
}

type homeView struct {
	Title     string
	Status    []StatusItem
	Uplink    graphView
	Bandwidth graphView
	Tiles     []tileView
	User      string
	Charts    bool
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
	monitors := cfg.Monitors()
	var ips map[string][]model.Series
	if len(monitors) > 0 {
		series, err := s.store.ListSeries(ctx)
		if err != nil {
			return homeView{}, err
		}
		ips = indexTargetIP(series)
	}
	tiles := make([]tileView, 0, len(monitors))
	collectorsOK := true
	for _, monitor := range monitors {
		outages, err := s.store.ListOutages(ctx, monitor.Name)
		if err != nil {
			return homeView{}, err
		}
		sample, fresh, err := s.latestSample(ctx, monitor.Name, failSeries(monitor.Kind), sampleStart, sampleEnd)
		if err != nil {
			return homeView{}, err
		}
		if !fresh {
			collectorsOK = false
		}
		tile := classify(monitor.Name, now, outages, latest, sample, fresh)
		resolved, err := s.lastIP(ctx, ips[monitor.Name])
		if err != nil {
			return homeView{}, err
		}
		tile.Name, tile.Addr, tile.Title = tileText(monitor.Name, monitor.Address, resolved)
		tile.Mode = monitor.Display
		if tile.Mode == "" {
			tile.Mode = "status"
		}
		tile.ModeLabel = modeLabel(tile.Mode)
		tiles = append(tiles, tile)
	}

	uplink, bandwidth, note, charts := s.bands(r, cfg)
	items, err := s.statusItems(now, collectorsOK, openAlertCount(latest), note)
	if err != nil {
		return homeView{}, err
	}

	return homeView{
		Title:     "Home",
		Status:    items,
		Uplink:    uplink,
		Bandwidth: bandwidth,
		Tiles:     tiles,
		User:      s.user(r),
		Charts:    charts,
	}, nil
}

func (s *Server) latestSample(ctx context.Context, target, series string, start, end time.Time) (model.Sample, bool, error) {
	sample, ok, err := s.store.LatestSample(ctx, model.Series{
		Name:   series,
		Labels: []model.Label{{Name: labelTarget, Value: target}},
	}, end)
	if err != nil || !ok {
		return model.Sample{}, false, err
	}
	if !start.IsZero() && sample.Time.Before(start) {
		return model.Sample{}, false, nil
	}
	return sample, true, nil
}

// loadStatus is the status line without the bingo board. It does not
// resolve target addresses, so a page that only needs the line does not
// read target_ip history.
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
	ok := true
	for _, monitor := range s.config().Monitors() {
		_, fresh, err := s.latestSample(ctx, monitor.Name, failSeries(monitor.Kind), start, end)
		if err != nil {
			return false, err
		}
		if !fresh {
			ok = false
		}
	}
	return ok, nil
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
		{Class: "status-clock", Text: clockText + "  " + version.Label(), Href: "/status"},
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

func failSeries(kind string) string {
	if kind == "ping" {
		return seriesUnreachable
	}
	return model.MetricProbeFail
}

func latestAlerts(alerts []model.Alert) map[alertKey]model.Alert {
	out := make(map[alertKey]model.Alert, len(alerts))
	for _, al := range alerts {
		out[alertKey{target: al.Target, name: al.Name}] = al
	}
	return out
}

// classify colors one tile from stored outages and alerts.
// It does not re-evaluate thresholds. Warn and critical are the latest
// stored alert states from internal/alert. Down is an open outage.
// Flapping is two or more closed outages that ended inside flapWindow.
// Degraded is an up target whose latest fresh unreachable sample is at
// least 1, which is a failing probe that has not reached N yet.
// A target with no display mode is Status: a tile, and not a graph series.
func classify(name string, now time.Time, outages []model.Outage, latest map[alertKey]model.Alert, sample model.Sample, fresh bool) tileView {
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
	switch {
	case open != nil:
		reason = reasonDown
		since = open.Start
	case alertTime(latest, name, model.StateCritical):
		reason = reasonCritical
		since, _ = alertWhen(latest, name, model.StateCritical)
	case alertTime(latest, name, model.StateWarn):
		reason = reasonWarn
		since, _ = alertWhen(latest, name, model.StateWarn)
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
// resolved replaces a DNS name when the last check stored an IP.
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

// indexTargetIP groups stored target_ip series by target name.
func indexTargetIP(series []model.Series) map[string][]model.Series {
	out := make(map[string][]model.Series)
	for _, item := range series {
		if item.Name != model.MetricTargetIP {
			continue
		}
		name := labelValue(item, model.LabelTarget)
		if name == "" {
			continue
		}
		out[name] = append(out[name], item)
	}
	return out
}

func (s *Server) lastIP(ctx context.Context, series []model.Series) (string, error) {
	var best time.Time
	var ip string
	for _, item := range series {
		sample, ok, err := s.store.LatestSample(ctx, item, time.Time{})
		if err != nil {
			return "", err
		}
		if !ok {
			continue
		}
		if ip == "" || sample.Time.After(best) {
			best = sample.Time
			ip = labelValue(item, model.LabelIP)
		}
	}
	return ip, nil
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
