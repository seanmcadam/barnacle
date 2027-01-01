// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package web

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"strings"

	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/model"
)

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
	if result.Detail != "" {
		title = strings.TrimSpace(title + ": " + result.Detail)
	}
	return lightView{
		Name:       target.ScheduleName(),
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
	bannerDown := false
	if target.SSH != nil && target.SSH.BannerOn() && pingOK {
		fail, detail, err := s.bannerState(ctx, key, sampleStart, sampleEnd)
		if err != nil {
			return lightInput{}, false, err
		}
		in.BannerFail = fail
		in.BannerDetail = detail
		bannerDown = fail
	}
	if target.SSH != nil && pingOK {
		warns, err := s.collectWarns(ctx, target, key, sampleEnd)
		if err != nil {
			return lightInput{}, false, err
		}
		in.Other = append(in.Other, warns...)
	}
	if target.Pinged() && in.Down && pingOK && bannerDown {
		detail := strings.TrimSpace(in.BannerDetail)
		if detail == "" {
			detail = "ssh banner failing"
		}
		in.DownDetail = "down: " + detail
	}
	if target.Pinged() && in.Down && pingOK && anyCheckFailed(in.Checks) && !bannerDown {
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
				failed = append(failed, iface.DisplayName())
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
		upSince, err := s.monitorUpSince(ctx, monitor, key)
		if err != nil {
			return nil, false, err
		}
		tile := classify(monitor.Name, key, now, outages, latest, sample, fresh, upSince)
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

func (s *Server) bannerState(ctx context.Context, key string, start, end time.Time) (bool, string, error) {
	sample, fresh, err := s.latestSample(ctx, key, model.MetricSSHBannerOK, start, end)
	if err != nil || !fresh {
		return false, "", err
	}
	if sample.Value >= 1 {
		return false, "", nil
	}
	detail := "ssh banner failing"
	note, ok, err := s.collectNote(ctx, key, model.BlobSSHBanner)
	if err != nil {
		return false, "", err
	}
	if ok && strings.TrimSpace(note.Error) != "" {
		detail = strings.TrimSpace(note.Error)
	}
	return true, detail, nil
}

func (s *Server) collectWarns(ctx context.Context, target config.Target, key string, end time.Time) ([]string, error) {
	need := target.CollectFailAfter
	if need < 1 {
		need = config.DefaultCollectFailAfter
	}
	var out []string
	sshWarn, err := s.collectWarn(ctx, key, model.MetricSSHOK, model.BlobSSHCollect, "SSH", need, end)
	if err != nil {
		return nil, err
	}
	if sshWarn != "" {
		out = append(out, sshWarn)
	}
	if target.SSH != nil && target.SSH.SMART != nil && target.SSH.SMART.Enabled {
		smartWarn, err := s.collectWarn(ctx, key, model.MetricSMARTCollectOK, model.BlobSMARTCollect, "SMART", need, end)
		if err != nil {
			return nil, err
		}
		if smartWarn != "" {
			out = append(out, smartWarn)
		}
	}
	return out, nil
}

func (s *Server) collectWarn(ctx context.Context, key, metric, kind, label string, need int, end time.Time) (string, error) {
	samples, err := s.store.QuerySamples(ctx, model.Series{
		Name:   metric,
		Labels: []model.Label{{Name: labelTarget, Value: key}},
	}, time.Time{}, end)
	if err != nil {
		return "", err
	}
	streak, since := failStreak(samples)
	if streak < need {
		return "", nil
	}
	detail := label + " collection failing"
	note, ok, err := s.collectNote(ctx, key, kind)
	if err != nil {
		return "", err
	}
	if ok && strings.TrimSpace(note.Error) != "" {
		detail = strings.TrimSpace(note.Error)
	}
	if !note.Since.IsZero() {
		since = note.Since
	}
	if !since.IsZero() {
		when, err := s.stamp(since)
		if err != nil {
			return "", err
		}
		detail += " since " + when
	}
	return detail, nil
}

func failStreak(samples []model.Sample) (int, time.Time) {
	n := 0
	var since time.Time
	for i := len(samples) - 1; i >= 0; i-- {
		if samples[i].Value >= 1 {
			break
		}
		n++
		since = samples[i].Time
	}
	return n, since
}

func (s *Server) collectNote(ctx context.Context, key, kind string) (model.CollectNote, bool, error) {
	blob, ok, err := s.store.LatestBlob(ctx, key, kind)
	if err != nil || !ok {
		return model.CollectNote{}, false, err
	}
	var note model.CollectNote
	if err := json.Unmarshal(blob.Data, &note); err != nil {
		return model.CollectNote{}, false, nil
	}
	return note, true, nil
}

func upstreamText(now, since time.Time) string {
	if since.IsZero() {
		return "upstream down"
	}
	return "upstream down for " + formatFor(age(now, since))
}
