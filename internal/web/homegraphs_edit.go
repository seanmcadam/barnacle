// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package web

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/seanmcadam/barnacle/internal/collect"
	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/model"
)

const homeGraphPickGroup = "home"

// homeGraphsPick is the homepage-graph editor for one configured target.
type homeGraphsPick struct {
	Targets  []homeGraphTargetOption
	Selected string
	Graphs   []homeGraphToggle
	Empty    string
}

type homeGraphTargetOption struct {
	Value string
	Label string
	On    bool
}

type homeGraphToggle struct {
	ID    string
	Label string
	On    bool
}

type homeGraphChoice struct {
	Metric    string
	Interface string
	Check     string
	Label     string
}

func homeGraphsPickFrom(cfg config.Config, r *http.Request) homeGraphsPick {
	pick := homeGraphsPick{}
	selected := selectedHomeTarget(cfg, r)
	pick.Selected = selected
	for _, target := range cfg.Targets {
		key := target.ScheduleName()
		pick.Targets = append(pick.Targets, homeGraphTargetOption{
			Value: key,
			Label: homeGraphTargetLabel(target),
			On:    key == selected,
		})
	}
	if selected == "" {
		pick.Empty = "Add a target before choosing homepage graphs."
		return pick
	}
	target, ok := findHomeTarget(cfg.Targets, selected)
	if !ok {
		pick.Empty = "Add a target before choosing homepage graphs."
		return pick
	}
	choices := homeGraphChoices(cfg, target)
	for _, extra := range existingHomeGraphChoices(cfg, target) {
		if !homeGraphChoiceListed(choices, extra) {
			choices = append(choices, extra)
		}
	}
	for _, choice := range choices {
		pick.Graphs = append(pick.Graphs, homeGraphToggle{
			ID:    homeGraphChoiceID(choice),
			Label: choice.Label,
			On:    homeGraphChoiceOn(cfg, target, choice),
		})
	}
	if len(pick.Graphs) == 0 {
		pick.Empty = "This target has no ping, SNMP, SSH, or check series to graph."
	}
	return pick
}

func selectedHomeTarget(cfg config.Config, r *http.Request) string {
	want := ""
	if r != nil {
		want = strings.TrimSpace(r.FormValue("target"))
	}
	if want != "" {
		if target, ok := findHomeTarget(cfg.Targets, want); ok {
			return target.ScheduleName()
		}
	}
	if len(cfg.Targets) == 0 {
		return ""
	}
	return cfg.Targets[0].ScheduleName()
}

func homeGraphTargetLabel(target config.Target) string {
	name := strings.TrimSpace(target.Name)
	addr := strings.TrimSpace(target.Address)
	if name == "" {
		return addr
	}
	if addr == "" || addr == name {
		return name
	}
	return name + " (" + addr + ")"
}

func homeGraphChoices(cfg config.Config, target config.Target) []homeGraphChoice {
	var out []homeGraphChoice
	if target.Pinged() {
		out = append(out,
			homeGraphChoice{Metric: model.MetricPingRTTMin, Label: "Latency min"},
			homeGraphChoice{Metric: model.MetricPingRTTAvg, Label: "Latency avg"},
			homeGraphChoice{Metric: model.MetricPingRTTMax, Label: "Latency max"},
			homeGraphChoice{Metric: model.MetricPingLoss, Label: "Ping loss"},
			homeGraphChoice{Metric: model.MetricPingUnreachable, Label: "Ping unreachable"},
		)
	}
	if target.SNMP != nil {
		for _, iface := range target.SNMP.Interfaces {
			name := strings.TrimSpace(iface.Name)
			if name == "" {
				continue
			}
			shown := iface.DisplayName()
			out = append(out,
				homeGraphChoice{Metric: model.MetricIfInOctets, Interface: name, Label: shown + " bandwidth in"},
				homeGraphChoice{Metric: model.MetricIfOutOctets, Interface: name, Label: shown + " bandwidth out"},
				homeGraphChoice{Metric: model.MetricIfInErrors, Interface: name, Label: shown + " errors in"},
				homeGraphChoice{Metric: model.MetricIfOutErrors, Interface: name, Label: shown + " errors out"},
			)
		}
	}
	if target.SSH != nil {
		out = append(out,
			homeGraphChoice{Metric: model.MetricCPUPercent, Label: "SSH CPU"},
			homeGraphChoice{Metric: model.MetricLoad1, Label: "SSH load"},
		)
	}
	for _, check := range target.Checks {
		name := strings.TrimSpace(check.Name)
		if name == "" {
			continue
		}
		switch check.Kind {
		case config.KindDNS:
			out = append(out,
				homeGraphChoice{Metric: model.MetricDNSLookup, Check: name, Label: name + " DNS lookup"},
				homeGraphChoice{Metric: model.MetricDNSOK, Check: name, Label: name + " DNS ok"},
			)
		case config.KindHTTP:
			out = append(out,
				homeGraphChoice{Metric: model.MetricHTTPTotal, Check: name, Label: name + " HTTP time"},
				homeGraphChoice{Metric: model.MetricHTTPOK, Check: name, Label: name + " HTTP ok"},
				homeGraphChoice{Metric: model.MetricHTTPCertDays, Check: name, Label: name + " certificate days"},
			)
		}
	}
	if targetIsHost(target) && cfg.Host.Enabled {
		out = append(out,
			homeGraphChoice{Metric: model.MetricHostCPU, Label: "Host CPU"},
			homeGraphChoice{Metric: model.MetricHostLoad1, Label: "Host load"},
			homeGraphChoice{Metric: model.MetricHostMemPercent, Label: "Host memory"},
		)
	}
	for _, dish := range cfg.Starlink {
		if !starlinkMatchesTarget(dish, target) {
			continue
		}
		out = append(out,
			homeGraphChoice{Metric: model.MetricStarlinkPopPingLatencyMs, Label: "Starlink latency"},
			homeGraphChoice{Metric: model.MetricStarlinkPopPingDropRate, Label: "Starlink drop rate"},
			homeGraphChoice{Metric: model.MetricStarlinkDownlinkBps, Label: "Starlink downlink"},
			homeGraphChoice{Metric: model.MetricStarlinkUplinkBps, Label: "Starlink uplink"},
		)
	}
	return out
}

func targetIsHost(target config.Target) bool {
	if ip, err := model.CanonicalIP(strings.TrimSpace(target.Address)); err == nil && ip == collect.HostIdentity {
		return true
	}
	return strings.EqualFold(strings.TrimSpace(target.Name), "host")
}

func starlinkMatchesTarget(dish config.StarlinkDish, target config.Target) bool {
	name := strings.TrimSpace(dish.Name)
	if name != "" && (name == target.ScheduleName() || name == strings.TrimSpace(target.Name)) {
		return true
	}
	addr := strings.TrimSpace(dish.Address)
	if addr == "" {
		addr = config.DefaultStarlinkAddress
	}
	dishIP := collect.LiteralIdentity(addr)
	targetIP := collect.LiteralIdentity(target.Address)
	return dishIP != "" && dishIP == targetIP
}

func existingHomeGraphChoices(cfg config.Config, target config.Target) []homeGraphChoice {
	if cfg.HomeGraphs == nil {
		return nil
	}
	var out []homeGraphChoice
	for _, group := range cfg.HomeGraphs.Groups {
		for _, graph := range group.Graphs {
			for _, series := range graph.Series {
				if !seriesMatchesTarget(cfg.Targets, series, target) {
					continue
				}
				choice := homeGraphChoice{
					Metric:    series.Metric,
					Interface: series.Interface,
					Check:     series.Check,
					Label:     homeGraphSeriesLabel(series),
				}
				if !homeGraphChoiceListed(out, choice) {
					out = append(out, choice)
				}
			}
		}
	}
	return out
}

func homeGraphSeriesLabel(series config.HomeSeries) string {
	label := series.Metric
	if series.Interface != "" {
		label = series.Interface + " " + label
	}
	if series.Check != "" {
		label = series.Check + " " + label
	}
	return label
}

func homeGraphChoiceListed(choices []homeGraphChoice, want homeGraphChoice) bool {
	for _, choice := range choices {
		if choice.Metric == want.Metric && choice.Interface == want.Interface && choice.Check == want.Check {
			return true
		}
	}
	return false
}

func homeGraphChoiceID(choice homeGraphChoice) string {
	return choice.Metric + "|" + choice.Interface + "|" + choice.Check
}

func parseHomeGraphChoiceID(id string) (homeGraphChoice, bool) {
	parts := strings.Split(id, "|")
	if len(parts) != 3 || strings.TrimSpace(parts[0]) == "" {
		return homeGraphChoice{}, false
	}
	return homeGraphChoice{Metric: parts[0], Interface: parts[1], Check: parts[2]}, true
}

func homeGraphChoiceOn(cfg config.Config, target config.Target, choice homeGraphChoice) bool {
	if cfg.HomeGraphs == nil {
		return false
	}
	for _, group := range cfg.HomeGraphs.Groups {
		for _, graph := range group.Graphs {
			for _, series := range graph.Series {
				if seriesMatchesChoice(cfg.Targets, series, target, choice) {
					return true
				}
			}
		}
	}
	return false
}

func seriesMatchesTarget(targets []config.Target, series config.HomeSeries, target config.Target) bool {
	found, ok := findHomeTarget(targets, series.Target)
	return ok && found.ScheduleName() == target.ScheduleName()
}

func seriesMatchesChoice(targets []config.Target, series config.HomeSeries, target config.Target, choice homeGraphChoice) bool {
	if !seriesMatchesTarget(targets, series, target) || series.Metric != choice.Metric || series.Interface != choice.Interface {
		return false
	}
	if series.Check == choice.Check {
		return true
	}
	if series.Check != "" || choice.Check == "" {
		return false
	}
	matches := matchingHomeChecks(target, series.Metric)
	return len(matches) == 1 && matches[0] == choice.Check
}

func matchingHomeChecks(target config.Target, metric string) []string {
	kind := ""
	switch {
	case strings.HasPrefix(metric, "dns_"):
		kind = config.KindDNS
	case strings.HasPrefix(metric, "http_"):
		kind = config.KindHTTP
	case metric == "probe_fail":
	default:
		return nil
	}
	var out []string
	for _, check := range target.Checks {
		if kind == "" || check.Kind == kind {
			out = append(out, check.Name)
		}
	}
	return out
}

func applyHomeGraphPick(cfg *config.Config, v url.Values) error {
	name := strings.TrimSpace(v.Get("target"))
	target, ok := findHomeTarget(cfg.Targets, name)
	if !ok {
		return fmt.Errorf("no target named %q", name)
	}
	want := map[string]homeGraphChoice{}
	for _, id := range v["graph"] {
		choice, ok := parseHomeGraphChoiceID(id)
		if !ok {
			return fmt.Errorf("homepage graph %q", id)
		}
		want[homeGraphChoiceID(choice)] = choice
	}
	choices := homeGraphChoices(*cfg, target)
	for _, extra := range existingHomeGraphChoices(*cfg, target) {
		if !homeGraphChoiceListed(choices, extra) {
			choices = append(choices, extra)
		}
	}
	known := map[string]homeGraphChoice{}
	for _, choice := range choices {
		known[homeGraphChoiceID(choice)] = choice
	}
	for id := range want {
		if _, ok := known[id]; !ok {
			return fmt.Errorf("homepage graph %q is not available for %s", id, target.ScheduleName())
		}
	}
	for _, choice := range choices {
		id := homeGraphChoiceID(choice)
		on := homeGraphChoiceOn(*cfg, target, choice)
		_, enable := want[id]
		switch {
		case enable && !on:
			addHomeGraphChoice(cfg, target, choice)
		case !enable && on:
			removeHomeGraphChoice(cfg, target, choice)
		}
	}
	pruneHomeGraphs(cfg)
	return prepareConfig(cfg)
}

func addHomeGraphChoice(cfg *config.Config, target config.Target, choice homeGraphChoice) {
	ensureHomeGraphs(cfg)
	group := homeGraphEditGroup(cfg.HomeGraphs)
	title := homeGraphTargetLabel(target) + " " + choice.Label
	series := config.HomeSeries{
		Target:    target.ScheduleName(),
		Metric:    choice.Metric,
		Interface: choice.Interface,
		Check:     choice.Check,
	}
	group.Graphs = append(group.Graphs, config.HomeGraph{Title: title, Series: []config.HomeSeries{series}})
}

func removeHomeGraphChoice(cfg *config.Config, target config.Target, choice homeGraphChoice) {
	if cfg.HomeGraphs == nil {
		return
	}
	for i := range cfg.HomeGraphs.Groups {
		group := &cfg.HomeGraphs.Groups[i]
		graphs := group.Graphs[:0]
		for _, graph := range group.Graphs {
			series := graph.Series[:0]
			for _, item := range graph.Series {
				if seriesMatchesChoice(cfg.Targets, item, target, choice) {
					continue
				}
				series = append(series, item)
			}
			graph.Series = series
			if len(graph.Series) == 0 {
				continue
			}
			graphs = append(graphs, graph)
		}
		group.Graphs = graphs
	}
}

func ensureHomeGraphs(cfg *config.Config) {
	if cfg.HomeGraphs != nil {
		return
	}
	cfg.HomeGraphs = &config.HomeGraphs{
		SelectedGroup: homeGraphPickGroup,
		Groups: []config.HomeGraphGroup{{
			ID: homeGraphPickGroup, Title: "Homepage", Order: 1, Graphs: []config.HomeGraph{},
		}},
	}
}

func homeGraphEditGroup(graphs *config.HomeGraphs) *config.HomeGraphGroup {
	if graphs.SelectedGroup != "" {
		for i := range graphs.Groups {
			if graphs.Groups[i].ID == graphs.SelectedGroup {
				return &graphs.Groups[i]
			}
		}
	}
	if len(graphs.Groups) == 0 {
		graphs.Groups = append(graphs.Groups, config.HomeGraphGroup{
			ID: homeGraphPickGroup, Title: "Homepage", Order: 1, Graphs: []config.HomeGraph{},
		})
		if graphs.SelectedGroup == "" {
			graphs.SelectedGroup = homeGraphPickGroup
		}
	}
	return &graphs.Groups[0]
}

func pruneHomeGraphs(cfg *config.Config) {
	if cfg.HomeGraphs == nil {
		return
	}
	groups := cfg.HomeGraphs.Groups[:0]
	for _, group := range cfg.HomeGraphs.Groups {
		if len(group.Graphs) == 0 {
			continue
		}
		groups = append(groups, group)
	}
	cfg.HomeGraphs.Groups = groups
	if len(cfg.HomeGraphs.Groups) == 0 {
		cfg.HomeGraphs = nil
		return
	}
	if cfg.HomeGraphs.SelectedGroup == "" {
		return
	}
	for _, group := range cfg.HomeGraphs.Groups {
		if group.ID == cfg.HomeGraphs.SelectedGroup {
			return
		}
	}
	cfg.HomeGraphs.SelectedGroup = cfg.HomeGraphs.Groups[0].ID
}
