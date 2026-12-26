// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package config

import (
	"fmt"
	"strings"

	"github.com/seanmcadam/barnacle/internal/model"
)

const maxHomeGraphOrderID = 280

func (c *Config) prepareHomeGraphOrder() {
	if len(c.HomeGraphOrder) == 0 {
		c.HomeGraphOrder = nil
		return
	}
	for i, id := range c.HomeGraphOrder {
		c.HomeGraphOrder[i] = strings.TrimSpace(id)
	}
}

func validHomeGraphOrder(order []string) error {
	seen := make(map[string]struct{}, len(order))
	for _, id := range order {
		if err := validHomeGraphOrderID(id); err != nil {
			return err
		}
		if _, ok := seen[id]; ok {
			return fmt.Errorf("config: duplicate homeGraphOrder %q", id)
		}
		seen[id] = struct{}{}
	}
	return nil
}

func validHomeGraphOrderID(id string) error {
	if id == "" || len(id) > maxHomeGraphOrderID || strings.ContainsAny(id, "\r\n\x00") {
		return fmt.Errorf("config: homeGraphOrder %q", id)
	}
	if strings.HasPrefix(id, "uplink-") && len(id) > len("uplink-") {
		return nil
	}
	if strings.HasPrefix(id, "bandwidth-") && len(id) > len("bandwidth-") {
		return nil
	}
	return fmt.Errorf("config: homeGraphOrder %q", id)
}

func (c *Config) prepareHomeGraphs() {
	if c.HomeGraphs == nil {
		return
	}
	if c.HomeGraphs.Groups == nil {
		c.HomeGraphs.Groups = []HomeGraphGroup{}
	}
	for i := range c.HomeGraphs.Groups {
		group := &c.HomeGraphs.Groups[i]
		if group.Graphs == nil {
			group.Graphs = []HomeGraph{}
		}
		for j := range group.Graphs {
			if group.Graphs[j].Series == nil {
				group.Graphs[j].Series = []HomeSeries{}
			}
		}
	}
}

func (h *HomeGraphs) validate(targets []Target, strictCheck bool) error {
	if h == nil {
		return nil
	}
	ids := make(map[string]struct{}, len(h.Groups))
	for _, group := range h.Groups {
		if err := validToken("homeGraphs group id", group.ID, 64); err != nil {
			return err
		}
		if err := validHomeTitle("homeGraphs group title", group.Title); err != nil {
			return err
		}
		if group.Order < minHomeOrder || group.Order > maxHomeOrder {
			return fmt.Errorf("config: homeGraphs group %s order %d", group.ID, group.Order)
		}
		if _, ok := ids[group.ID]; ok {
			return fmt.Errorf("config: duplicate homeGraphs group %q", group.ID)
		}
		ids[group.ID] = struct{}{}
		for _, graph := range group.Graphs {
			if err := validHomeTitle("homeGraphs graph title", graph.Title); err != nil {
				return err
			}
			for _, series := range graph.Series {
				if series.Metric == "" || len(series.Metric) > 128 || strings.ContainsAny(series.Metric, " \r\n\x00") {
					return fmt.Errorf("config: homeGraphs series metric %q", series.Metric)
				}
				if !seriesTargetKnown(targets, series.Target) {
					return fmt.Errorf("config: homeGraphs series target %q is not configured", series.Target)
				}
				if series.Interface != "" {
					if err := validIface(series.Interface); err != nil {
						return fmt.Errorf("config: homeGraphs %w", err)
					}
				}
				if err := validateHomeSeriesCheck(targets, series, strictCheck); err != nil {
					return err
				}
			}
		}
	}
	if h.SelectedGroup == "" {
		return nil
	}
	if _, ok := ids[h.SelectedGroup]; !ok {
		return fmt.Errorf("config: homeGraphs selectedGroup %q is not a group", h.SelectedGroup)
	}
	return nil
}

func seriesTargetKnown(targets []Target, ref string) bool {
	_, ok := findSeriesTarget(targets, ref)
	return ok
}

func findSeriesTarget(targets []Target, ref string) (Target, bool) {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return Target{}, false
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
	return Target{}, false
}

func checkMetricKind(metric string) string {
	switch {
	case strings.HasPrefix(metric, "dns_"):
		return KindDNS
	case strings.HasPrefix(metric, "http_"):
		return KindHTTP
	case metric == "probe_fail":
		return ""
	default:
		return "none"
	}
}

func matchingChecks(target Target, metric string) []Check {
	kind := checkMetricKind(metric)
	if kind == "none" {
		return nil
	}
	var out []Check
	for _, check := range target.Checks {
		if kind == "" || check.Kind == kind {
			out = append(out, check)
		}
	}
	return out
}

func validateHomeSeriesCheck(targets []Target, series HomeSeries, strict bool) error {
	check := strings.TrimSpace(series.Check)
	kind := checkMetricKind(series.Metric)
	if kind == "none" {
		if check != "" {
			return fmt.Errorf("config: homeGraphs series %s is not a DNS or HTTP metric", series.Metric)
		}
		return nil
	}
	target, ok := findSeriesTarget(targets, series.Target)
	if !ok {
		return nil
	}
	matches := matchingChecks(target, series.Metric)
	if check != "" {
		for _, candidate := range matches {
			if strings.TrimSpace(candidate.Name) == check {
				return nil
			}
		}
		if !strict {
			return nil
		}
		return &HomeGraphCheckError{Target: series.Target, Metric: series.Metric, Check: check}
	}
	switch len(matches) {
	case 0:
		if !strict {
			return nil
		}
		return &HomeGraphCheckError{Target: series.Target, Metric: series.Metric}
	case 1:
		return nil
	default:
		if !strict {
			return nil
		}
		return &HomeGraphAmbiguousError{Target: series.Target, Metric: series.Metric, Choices: checkChoices(matches)}
	}
}

func checkChoices(checks []Check) []string {
	out := make([]string, 0, len(checks))
	for _, check := range checks {
		out = append(out, check.Name)
	}
	return out
}
