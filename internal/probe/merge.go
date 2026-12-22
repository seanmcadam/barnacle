// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package probe

import (
	"fmt"
	"strings"

	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/model"
	"github.com/seanmcadam/barnacle/internal/preflight"
)

// Merge copies cfg and adds each checked suggestion.
// A checked SSH suggestion whose preflight failed is not applied, and
// Merge returns the preflight error with cfg unchanged. thresholds lists
// the threshold checkbox ids the operator turned on. acknowledge allows
// a preflight warning to be saved.
func Merge(cfg config.Config, suggestions []Suggestion, checked, thresholds []string, acknowledge bool) (config.Config, error) {
	data, err := config.Marshal(cfg)
	if err != nil {
		return config.Config{}, err
	}
	next, err := config.Unmarshal(data)
	if err != nil {
		return config.Config{}, err
	}
	want := setOf(checked)
	th := setOf(thresholds)
	byName := map[string]int{}
	for i, target := range next.Targets {
		byName[target.ScheduleName()] = i
	}
	for _, sug := range suggestions {
		if _, ok := want[sug.ID]; !ok {
			continue
		}
		if sug.Blocked != "" {
			return config.Config{}, fmt.Errorf("probe: %s: %s", sug.ID, sug.Blocked)
		}
		if sug.Preflight != nil {
			if err := preflight.AllowSave(*sug.Preflight, acknowledge); err != nil {
				return config.Config{}, err
			}
		}
		if sug.Check != nil {
			check := *sug.Check
			if _, ok := th[sug.ThresholdID()]; ok {
				applyCheckThreshold(&check)
			}
			addCheck(&next, check)
			continue
		}
		target := sug.Target
		wantThreshold := false
		if _, ok := th[sug.ThresholdID()]; ok {
			wantThreshold = true
		}
		if idx, ok := byName[target.Name]; ok {
			mergeTarget(&next.Targets[idx], target, sug.Kind, wantThreshold)
			continue
		}
		if idx, ok := targetByAddress(&next, target.Address); ok {
			mergeTarget(&next.Targets[idx], target, sug.Kind, wantThreshold)
			continue
		}
		if wantThreshold {
			applyTargetThreshold(&target, sug.Kind)
		}
		next.Targets = append(next.Targets, target)
		byName[target.ScheduleName()] = len(next.Targets) - 1
	}
	// Marshal fills defaults on a detached copy, so a failure leaves both
	// cfg and this local next untouched. Unmarshal returns that prepared
	// config.
	data, err = config.Marshal(next)
	if err != nil {
		return config.Config{}, err
	}
	return config.Unmarshal(data)
}

// ThresholdID is the checkbox id, or empty when the suggestion has none.
func (s Suggestion) ThresholdID() string {
	if s.Threshold == nil {
		return ""
	}
	return s.Threshold.ID
}

func setOf(values []string) map[string]struct{} {
	out := make(map[string]struct{}, len(values))
	for _, value := range values {
		if value != "" {
			out[value] = struct{}{}
		}
	}
	return out
}

func addCheck(cfg *config.Config, check config.Check) {
	if checkAlreadyPresent(cfg, check) {
		return
	}
	cfg.SetCheck(check)
}

func checkAlreadyPresent(cfg *config.Config, check config.Check) bool {
	for _, existing := range cfg.Checks() {
		if existing.Name == check.Name {
			return true
		}
		if existing.Kind != check.Kind {
			continue
		}
		switch check.Kind {
		case config.KindHTTP:
			if existing.URL != "" && existing.URL == check.URL {
				return true
			}
		case config.KindDNS:
			if existing.Server == check.Server && existing.Query == check.Query && existing.Type == check.Type {
				return true
			}
		}
	}
	return false
}

// targetByAddress finds a unit with the same literal address.
// Hostnames are not resolved. The first match is the one probe settings
// fold into, so a second suggestion does not create a second unit.
func targetByAddress(cfg *config.Config, address string) (int, bool) {
	for i, target := range cfg.Targets {
		if sameLiteral(target.Address, address) {
			return i, true
		}
	}
	return 0, false
}

func sameLiteral(a, b string) bool {
	a = strings.TrimSpace(a)
	b = strings.TrimSpace(b)
	if a == "" || b == "" {
		return false
	}
	if strings.EqualFold(a, b) {
		return true
	}
	ai, aerr := model.CanonicalIP(a)
	bi, berr := model.CanonicalIP(b)
	return aerr == nil && berr == nil && ai == bi
}

// ApplyDisplay copies suggestions. An id mapped to graph sets that
// target's display and, when it has no uplink metrics, avg and loss.
// Status leaves the suggestion unchanged. Checks are skipped.
func ApplyDisplay(suggestions []Suggestion, display map[string]string) []Suggestion {
	out := make([]Suggestion, len(suggestions))
	copy(out, suggestions)
	if len(display) == 0 {
		return out
	}
	for i := range out {
		if out[i].Check != nil || display[out[i].ID] != config.DisplayGraph {
			continue
		}
		out[i].Target.Display = config.DisplayGraph
		if len(out[i].Target.UplinkMetrics) == 0 {
			out[i].Target.UplinkMetrics = []string{config.UplinkAvg, config.UplinkLoss}
		}
	}
	return out
}

func mergeTarget(dst *config.Target, src config.Target, kind string, wantThreshold bool) {
	if dst.Address == "" {
		dst.Address = src.Address
	}
	if dst.Name == "" && src.Name != "" && src.Name != dst.Address {
		dst.Name = src.Name
	}
	if src.Pinged() && !dst.Pinged() && (kind == "ping" || kind == "snmp" || kind == "ssh" || kind == "starlink") {
		dst.Ping = nil
	}
	if src.Display == config.DisplayGraph && dst.Display != config.DisplayGraph {
		dst.Display = config.DisplayGraph
	}
	if len(dst.UplinkMetrics) == 0 && len(src.UplinkMetrics) > 0 {
		dst.UplinkMetrics = append([]string(nil), src.UplinkMetrics...)
	}
	if wantThreshold {
		if dst.Latency == nil {
			applyTargetThreshold(dst, kind)
		} else if kind == "snmp" {
			applyMissingSNMPThreshold(dst)
		}
	}
	if src.SNMP != nil && dst.SNMP == nil {
		copied := *src.SNMP
		dst.SNMP = &copied
		if wantThreshold {
			applyTargetThreshold(dst, "snmp")
		}
	}
	if src.SSH != nil {
		mergeSSH(dst, src.SSH)
	}
}

func applyMissingSNMPThreshold(target *config.Target) {
	if target.SNMP == nil {
		return
	}
	for i := range target.SNMP.Interfaces {
		if target.SNMP.Interfaces[i].Bandwidth == nil {
			target.SNMP.Interfaces[i].Bandwidth = &config.Threshold{Warn: bwWarn, Critical: bwCrit}
		}
	}
}

// mergeSSH keeps a saved login. User, port, key, and the fields the probe
// does not rediscover (timeout, from, SMART, warn acknowledgement) stay.
// An empty profile is filled from the banner. A host-key pin from
// preflight replaces the saved pin.
func mergeSSH(dst *config.Target, src *config.SSH) {
	if dst.SSH == nil {
		copied := *src
		dst.SSH = &copied
		return
	}
	kept := *dst.SSH
	if kept.User == "" {
		kept.User = src.User
	}
	if kept.Port == 0 {
		kept.Port = src.Port
	}
	if kept.KeyID == "" {
		kept.KeyID = src.KeyID
	}
	if kept.Profile == "" {
		kept.Profile = src.Profile
	}
	if src.HostKey != "" {
		kept.HostKey = src.HostKey
	}
	dst.SSH = &kept
}

func applyTargetThreshold(target *config.Target, kind string) {
	switch kind {
	case "ping", "starlink":
		target.Latency = &config.Threshold{Warn: latencyWarn, Critical: latencyCrit}
		target.Loss = &config.Threshold{Warn: lossWarn, Critical: lossCrit}
	case "snmp":
		if target.SNMP == nil {
			return
		}
		for i := range target.SNMP.Interfaces {
			target.SNMP.Interfaces[i].Bandwidth = &config.Threshold{Warn: bwWarn, Critical: bwCrit}
		}
	}
}

func applyCheckThreshold(check *config.Check) {
	if check.Kind != config.KindHTTP {
		return
	}
	check.Slow = &config.Threshold{Warn: slowWarn, Critical: slowCrit}
	if strings.HasPrefix(check.URL, "https://") {
		check.CertDays = &config.CertDays{Warn: certWarn, Critical: certCrit}
	}
}
