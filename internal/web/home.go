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
	Lights        []lightView
	Tiles         []tileView
	User          string
	Charts        bool
	UseGroups     bool
	GroupNote     string
	GroupRange    string
	Groups        []homeGroupChoice
	HomeGraphs    []homeGraphPanel
	SelectedGroup string
	GroupRanges   []homeRangeChoice
	CSRF          string
	Next          string
}

// lightView is one homepage traffic light. Label is the display name,
// or the address when the entry has no name. Detail is visible text, so
// the reason does not depend on hover or color.
type lightView struct {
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
		var uplink, bandwidth graphView
		var charts bool
		uplink, bandwidth, note, charts = s.bands(r, cfg)
		view.Uplink = uplink
		view.Bandwidth = bandwidth
		view.Charts = charts
	}
	items, err := s.statusItems(now, collectorsOK, openAlertCount(latest), note)
	if err != nil {
		return homeView{}, err
	}
	view.Status = items
	return view, nil
}

// latestSample reads one series for a canonical target IP.
// target is the store key, for example 192.0.2.1, not the config name.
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

// latestCheckSample reads one DNS or HTTP series for a canonical IP and
// check identity. Ping and host series stay on latestSample.
func (s *Server) latestCheckSample(ctx context.Context, target, check, series string, start, end time.Time) (model.Sample, bool, error) {
	sample, ok, err := s.store.LatestSample(ctx, model.Series{
		Name: series,
		Labels: []model.Label{
			{Name: labelTarget, Value: target},
			{Name: model.LabelCheck, Value: check},
		},
	}, end)
	if err != nil || !ok {
		return model.Sample{}, false, err
	}
	if !start.IsZero() && sample.Time.Before(start) {
		return model.Sample{}, false, nil
	}
	return sample, true, nil
}

func checkDisplayName(check config.Check) string {
	return strings.TrimSpace(check.Name)
}

func (s *Server) latestMonitorSample(ctx context.Context, monitor config.Monitor, key string, start, end time.Time) (model.Sample, bool, error) {
	if monitor.Check == "" {
		return s.latestSample(ctx, key, failSeries(monitor.Kind), start, end)
	}
	device, check, ok := model.SplitCheckTarget(key)
	if !ok {
		device, check = key, monitor.Check
	}
	return s.latestCheckSample(ctx, device, check, model.MetricProbeFail, start, end)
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

// homeLights builds one traffic light per target entry, then the host
// and Starlink tiles. Nested checks are not separate lights.
func (s *Server) homeLights(ctx context.Context, cfg config.Config, now, sampleStart, sampleEnd time.Time, latest map[alertKey]model.Alert) ([]lightView, []tileView, bool, error) {
	type loadedTarget struct {
		target  config.Target
		key     string
		outages []model.Outage
	}
	loaded := make([]loadedTarget, 0, len(cfg.Targets))
	down := make(map[string]time.Time, len(cfg.Targets))
	depends := make(map[string]string)
	disabledParent := make(map[string]string)
	for _, target := range cfg.Targets {
		key := s.pageKey(target.Address)
		if key != "" && target.Disabled {
			disabledParent[key] = target.DependsOn
		}
	}
	for _, target := range cfg.Targets {
		key := s.pageKey(target.Address)
		var outages []model.Outage
		if key != "" {
			var err error
			outages, err = s.store.ListOutages(ctx, key)
			if err != nil {
				return nil, nil, false, err
			}
			if !target.Disabled {
				if start, ok := openOutageStart(outages); ok {
					down[key] = start
				}
				if target.DependsOn != "" {
					depends[key] = skipDisabledDepends(target.DependsOn, disabledParent)
				}
			}
		}
		loaded = append(loaded, loadedTarget{target: target, key: key, outages: outages})
	}
	gated, heldSince := gateFrom(depends, down)

	lights := make([]lightView, 0, len(loaded))
	collectorsOK := true
	for _, row := range loaded {
		if row.target.Disabled {
			lights = append(lights, s.lightView(row.target, row.key, disabledLight()))
			continue
		}
		in, fresh, err := s.lightInput(ctx, row.target, row.key, row.outages, now, sampleStart, sampleEnd, latest)
		if err != nil {
			return nil, nil, false, err
		}
		if gated[row.key] {
			in.Gated = true
			in.Upstream = upstreamText(now, heldSince[row.key])
		}
		if !fresh && !in.Gated {
			collectorsOK = false
		}
		result := decideLight(in)
		lights = append(lights, s.lightView(row.target, row.key, result))
	}

	tiles, hostOK, err := s.sideTiles(ctx, cfg, now, sampleStart, sampleEnd, latest)
	if err != nil {
		return nil, nil, false, err
	}
	if !hostOK {
		collectorsOK = false
	}
	return lights, tiles, collectorsOK, nil
}

func (s *Server) lightView(target config.Target, key string, result lightResult) lightView {
	name := strings.TrimSpace(target.Name)
	// A check-only unit folded from a named check often has no target
	// name. One named check is the label; otherwise the address is.
	if name == "" && !target.Pinged() && len(target.Checks) == 1 {
		name = strings.TrimSpace(target.Checks[0].Name)
	}
	shown := target.Address
	if key != "" {
		shown = key
	}
	label, addr, title := tileText(name, shown, "")
	href := "/device/" + target.ScheduleName()
	if key != "" {
		href = "/device/" + key
	}
	state := result.Tone
	if result.Tone == toneUnknown {
		state = "no data"
		if result.Reason == reasonStale {
			state = "stale"
		}
	}
	toggle := href + "/disabled"
	return lightView{
		Label:      label,
		Addr:       addr,
		Title:      title,
		Href:       href,
		Tone:       result.Tone,
		State:      state,
		Reason:     result.Reason,
		Detail:     result.Detail,
		Disabled:   target.Disabled,
		ToggleHref: toggle,
	}
}

func disabledLight() lightResult {
	return lightResult{Tone: toneDisabled, Reason: reasonDisabled, Detail: "checks disabled"}
}

// skipDisabledDepends walks past disabled parents. disabled maps a
// disabled target's canonical IP to that target's DependsOn.
func skipDisabledDepends(parent string, disabled map[string]string) string {
	seen := map[string]struct{}{}
	for parent != "" {
		next, skipped := disabled[parent]
		if !skipped {
			return parent
		}
		if _, loop := seen[parent]; loop {
			return ""
		}
		seen[parent] = struct{}{}
		parent = next
	}
	return ""
}

func (s *Server) lightInput(ctx context.Context, target config.Target, key string, outages []model.Outage, now, sampleStart, sampleEnd time.Time, latest map[alertKey]model.Alert) (lightInput, bool, error) {
	in := lightInput{Pinged: target.Pinged()}
	if key == "" {
		in.Checks = unknownChecks(target)
		return in, false, nil
	}
	fresh := true
	open, _ := openOutageStart(outages)
	pingOK := false
	if target.Pinged() {
		sample, pingFresh, err := s.latestSample(ctx, key, seriesUnreachable, sampleStart, sampleEnd)
		if err != nil {
			return lightInput{}, false, err
		}
		any, _, err := s.latestSample(ctx, key, seriesUnreachable, time.Time{}, sampleEnd)
		if err != nil {
			return lightInput{}, false, err
		}
		in.HasPing = pingFresh || !any.Time.IsZero()
		in.PingFresh = pingFresh
		if pingFresh {
			in.Unreachable = sample.Value >= 1
			pingOK = sample.Value < 1
		} else {
			fresh = false
		}
		// Down is the ping up/down state. A check outage can share this
		// IP, so an open outage is ping-down only when ping is not a
		// fresh success.
		in.Down = !open.IsZero()
		if pingFresh && pingOK {
			rtt, rttFresh, err := s.latestSample(ctx, key, model.MetricPingRTTAvg, sampleStart, sampleEnd)
			if err != nil {
				return lightInput{}, false, err
			}
			if rttFresh {
				value := rtt.Value
				in.LatencyMS = &value
			}
			if target.Latency != nil {
				warn := target.Latency.Warn
				crit := target.Latency.Critical
				in.LatencyWarn = &warn
				in.LatencyCritical = &crit
			}
			loss, lossFresh, err := s.latestSample(ctx, key, model.MetricPingLoss, sampleStart, sampleEnd)
			if err != nil {
				return lightInput{}, false, err
			}
			if lossFresh && target.Loss != nil && loss.Value >= target.Loss.Warn {
				in.Other = append(in.Other, fmt.Sprintf("packet loss %s%%, warn %s%%", formatMS(loss.Value), formatMS(target.Loss.Warn)))
			}
			in.Degraded = in.Unreachable
			in.Flapping = flapping(outages, now)
			in.Other = append(in.Other, otherAlertDetails(latest, key)...)
		}
	}

	checks, checkFresh, err := s.targetChecks(ctx, target, key, sampleStart, sampleEnd)
	if err != nil {
		return lightInput{}, false, err
	}
	in.Checks = checks
	if target.Pinged() && target.SNMP != nil && pingOK {
		snmp, err := s.snmpCheck(ctx, target, key, sampleStart, sampleEnd)
		if err != nil {
			return lightInput{}, false, err
		}
		in.Checks = append(in.Checks, snmp)
	}
	if target.Pinged() && in.Down && pingOK && anyCheckFailed(in.Checks) {
		// Ping is answering, so an open outage on this IP is a check
		// liveness failure. The light stays yellow, not red.
		in.Down = false
	}
	if !target.Pinged() {
		fresh = checkFresh
	}
	return in, fresh, nil
}

func unknownChecks(target config.Target) []lightCheck {
	out := make([]lightCheck, 0, len(target.Checks)+1)
	for _, check := range target.Checks {
		out = append(out, lightCheck{Name: checkDisplayName(check), Kind: check.Kind})
	}
	if target.SNMP != nil {
		out = append(out, lightCheck{Name: target.ScheduleName(), Kind: "snmp"})
	}
	return out
}

func (s *Server) targetChecks(ctx context.Context, target config.Target, key string, start, end time.Time) ([]lightCheck, bool, error) {
	out := make([]lightCheck, 0, len(target.Checks))
	fresh := len(target.Checks) > 0
	for _, check := range target.Checks {
		series := model.MetricProbeFail
		failAt := 1.0
		switch check.Kind {
		case config.KindHTTP:
			series = model.MetricHTTPOK
			failAt = 0
		case config.KindDNS:
			series = model.MetricDNSOK
			failAt = 0
		}
		id := check.Name
		sample, ok, err := s.latestCheckSample(ctx, key, id, series, start, end)
		if err != nil {
			return nil, false, err
		}
		row := lightCheck{Name: checkDisplayName(check), Kind: check.Kind}
		if ok {
			row.Known = true
			if series == model.MetricProbeFail {
				row.Fail = sample.Value >= failAt
			} else {
				row.Fail = sample.Value <= failAt
			}
		} else {
			fresh = false
			any, _, err := s.latestCheckSample(ctx, key, id, series, time.Time{}, end)
			if err != nil {
				return nil, false, err
			}
			row.Stale = !any.Time.IsZero()
		}
		out = append(out, row)
	}
	if len(target.Checks) == 0 {
		fresh = false
	}
	return out, fresh, nil
}

// latestIfaceSample reads one SNMP series for a canonical IP and interface.
func (s *Server) latestIfaceSample(ctx context.Context, target, iface, series string, start, end time.Time) (model.Sample, bool, error) {
	sample, ok, err := s.store.LatestSample(ctx, model.Series{
		Name: series,
		Labels: []model.Label{
			{Name: labelTarget, Value: target},
			{Name: model.LabelInterface, Value: iface},
		},
	}, end)
	if err != nil || !ok {
		return model.Sample{}, false, err
	}
	if !start.IsZero() && sample.Time.Before(start) {
		return model.Sample{}, false, nil
	}
	return sample, true, nil
}

func (s *Server) snmpCheck(ctx context.Context, target config.Target, key string, start, end time.Time) (lightCheck, error) {
	row := lightCheck{Name: target.ScheduleName(), Kind: "snmp"}
	if target.SNMP == nil || len(target.SNMP.Interfaces) == 0 {
		return row, nil
	}
	var failed []string
	fresh := 0
	stale := false
	for _, iface := range target.SNMP.Interfaces {
		sample, ok, err := s.latestIfaceSample(ctx, key, iface.Name, model.MetricSNMPOK, start, end)
		if err != nil {
			return lightCheck{}, err
		}
		if ok {
			fresh++
			if sample.Value < 1 {
				failed = append(failed, iface.Name)
			}
			continue
		}
		any, _, err := s.latestIfaceSample(ctx, key, iface.Name, model.MetricSNMPOK, time.Time{}, end)
		if err != nil {
			return lightCheck{}, err
		}
		if !any.Time.IsZero() {
			stale = true
		}
	}
	if fresh == 0 {
		// No SNMP poll has completed yet. A reachable pinged target stays
		// green, matching a DNS or HTTP check with no sample.
		row.Stale = stale
		return row, nil
	}
	row.Known = true
	if len(failed) == 0 {
		return row, nil
	}
	row.Fail = true
	if len(failed) == len(target.SNMP.Interfaces) {
		row.Detail = "SNMP is not answering"
		return row, nil
	}
	row.Detail = strings.Join(failed, ", ") + " not answering"
	return row, nil
}

func anyCheckFailed(checks []lightCheck) bool {
	for _, check := range checks {
		if check.Known && check.Fail {
			return true
		}
	}
	return false
}

func otherAlertDetails(latest map[alertKey]model.Alert, key string) []string {
	if latest == nil {
		return nil
	}
	var out []string
	seen := map[string]struct{}{}
	for alertKey, al := range latest {
		if !alertOnTarget(alertKey.target, key) {
			continue
		}
		if al.State != model.StateWarn && al.State != model.StateCritical {
			continue
		}
		switch al.Name {
		case "latency", "loss", "unreachable", "updown":
			continue
		}
		if _, ok := seen[al.Name]; ok {
			continue
		}
		seen[al.Name] = struct{}{}
		msg := strings.TrimSpace(al.Message)
		if msg == "" {
			msg = al.Name
		}
		out = append(out, msg)
	}
	return out
}

func flapping(outages []model.Outage, now time.Time) bool {
	cutoff := now.Add(-flapWindow)
	n := 0
	for _, outage := range outages {
		if outage.End.IsZero() {
			continue
		}
		if !outage.End.Before(cutoff) {
			n++
		}
	}
	return n >= flapMinOutages
}

func (s *Server) sideTiles(ctx context.Context, cfg config.Config, now, sampleStart, sampleEnd time.Time, latest map[alertKey]model.Alert) ([]tileView, bool, error) {
	var tiles []tileView
	ok := true
	for _, monitor := range cfg.Monitors() {
		if monitor.Kind != config.KindHost && monitor.Kind != config.KindStarlink {
			continue
		}
		key := s.monitorKey(monitor)
		outages, err := s.store.ListOutages(ctx, key)
		if err != nil {
			return nil, false, err
		}
		sample, fresh, err := s.latestSample(ctx, key, failSeries(monitor.Kind), sampleStart, sampleEnd)
		if err != nil {
			return nil, false, err
		}
		if !fresh {
			ok = false
		}
		tile := classify(monitor.Name, key, now, outages, latest, sample, fresh)
		shown := monitor.Address
		if key != "" {
			shown = key
		}
		tile.Name, tile.Addr, tile.Title = tileText(monitor.Name, shown, "")
		tile.Mode = monitor.Display
		if tile.Mode == "" {
			tile.Mode = "status"
		}
		tile.ModeLabel = modeLabel(tile.Mode)
		tiles = append(tiles, tile)
	}
	return tiles, ok, nil
}

func upstreamText(now, since time.Time) string {
	if since.IsZero() {
		return "upstream down"
	}
	return "upstream down for " + formatFor(age(now, since))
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
// name is the config name and the /device/ path. key is the canonical
// IP used for outages, samples, and target-scoped alerts.
// It does not re-evaluate thresholds. Warn and critical are the latest
// stored alert states from internal/alert. Down is an open outage.
// Flapping is two or more closed outages that ended inside flapWindow.
// Degraded is an up target whose latest fresh unreachable sample is at
// least 1, which is a failing probe that has not reached N yet.
// A target with no display mode is Status: a tile, and not a graph series.
func classify(name, key string, now time.Time, outages []model.Outage, latest map[alertKey]model.Alert, sample model.Sample, fresh bool) tileView {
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
