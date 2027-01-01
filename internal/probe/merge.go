// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package probe

import (
	"fmt"
	"net"
	"net/url"
	"strconv"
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
//
// An existing target is matched by canonical IP first, then by address
// or name, so a second capability on the same IP updates that one entry.
// HTTP and DNS checks land on that IP's nested checks. Trap association
// stays the global listener plus source-IP match: applying SNMP on the
// IP entry is what lets that target's traps show, and Merge does not
// rewrite the top-level traps block.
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
		if idx, ok := findTarget(&next, target); ok {
			mergeTarget(&next.Targets[idx], target, sug.Kind, wantThreshold)
			continue
		}
		if wantThreshold {
			applyTargetThreshold(&target, sug.Kind)
		}
		target.Name = uniqueTargetName(&next, target)
		next.Targets = append(next.Targets, target)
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

// FilterHost keeps suggestions whose address or check host is host.
// Canonical IP spellings of the same address match. The target scan
// apply path uses this so a held report cannot write another IP.
func FilterHost(suggestions []Suggestion, host string) []Suggestion {
	host = strings.TrimSpace(host)
	if host == "" {
		return nil
	}
	out := make([]Suggestion, 0, len(suggestions))
	for _, sug := range suggestions {
		if sameLiteral(suggestionHost(sug), host) || sameHost(suggestionHost(sug), host) {
			out = append(out, sug)
		}
	}
	return out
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
	check.Name = uniqueCheckName(cfg, check.Name)
	host := checkHost(check)
	if idx, ok := targetByHost(cfg, host); ok {
		cfg.Targets[idx].Checks = append(cfg.Targets[idx].Checks, check)
		return
	}
	cfg.SetCheck(check)
}

func checkAlreadyPresent(cfg *config.Config, check config.Check) bool {
	for _, existing := range cfg.Checks() {
		if existing.Kind != check.Kind {
			continue
		}
		switch check.Kind {
		case config.KindHTTP:
			if existing.URL != "" && existing.URL == check.URL {
				return true
			}
		case config.KindDNS:
			if existing.Server == check.Server && existing.Query == check.Query && dnsType(existing.Type) == dnsType(check.Type) {
				return true
			}
		}
	}
	return false
}

func uniqueCheckName(cfg *config.Config, want string) string {
	want = strings.TrimSpace(want)
	if want == "" || !validCheckName(want) {
		want = "check"
	}
	used := usedMonitorNames(cfg)
	if _, ok := used[want]; !ok && validCheckName(want) {
		return want
	}
	base := want
	for n := 2; ; n++ {
		suffix := "-" + strconv.Itoa(n)
		stem := base
		if keep := 128 - len(suffix); len(stem) > keep {
			stem = stem[:keep]
		}
		stem = strings.Trim(stem, "-.")
		if stem == "" {
			stem = "check"
		}
		name := stem + suffix
		if _, ok := used[name]; !ok && validCheckName(name) {
			return name
		}
	}
}

func uniqueTargetName(cfg *config.Config, target config.Target) string {
	used := usedMonitorNames(cfg)
	want := strings.TrimSpace(target.Name)
	if want != "" {
		if _, ok := used[want]; !ok && validCheckName(want) {
			return want
		}
	}
	address := strings.TrimSpace(target.Address)
	if address != "" {
		if _, ok := used[address]; !ok {
			return ""
		}
	}
	base := want
	if base == "" {
		base = address
	}
	if base == "" {
		base = "device"
	}
	return uniqueCheckName(cfg, base)
}

func usedMonitorNames(cfg *config.Config) map[string]struct{} {
	used := map[string]struct{}{}
	for _, target := range cfg.Targets {
		if target.Pinged() {
			used[target.ScheduleName()] = struct{}{}
		}
		for _, check := range target.Checks {
			used[check.Name] = struct{}{}
		}
	}
	for _, dish := range cfg.Starlink {
		used[dish.Name] = struct{}{}
	}
	if cfg.Host.Enabled {
		used[config.HostName] = struct{}{}
	}
	return used
}

func validCheckName(name string) bool {
	if name == "" || len(name) > 128 {
		return false
	}
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case r == '-' || r == '_' || r == '.':
		default:
			return false
		}
	}
	return true
}

func checkHost(check config.Check) string {
	switch check.Kind {
	case config.KindDNS:
		return hostOnly(check.Server)
	case config.KindHTTP:
		u, err := url.Parse(check.URL)
		if err != nil {
			return ""
		}
		return u.Hostname()
	default:
		return ""
	}
}

func suggestionHost(sug Suggestion) string {
	if sug.Check != nil {
		return checkHost(*sug.Check)
	}
	return strings.TrimSpace(sug.Target.Address)
}

func dnsType(record string) string {
	if strings.TrimSpace(record) == "" {
		return "A"
	}
	return record
}

func hostOnly(address string) string {
	address = strings.TrimSpace(address)
	if address == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(address); err == nil && host != "" {
		return strings.Trim(host, "[]")
	}
	return strings.Trim(address, "[]")
}

// findTarget locates the unit a ping, SNMP, SSH, or Starlink suggestion
// belongs to. Canonical IP wins so a reverse-DNS name cannot attach the
// suggestion to a different address. Address and name still match a
// hostname target. A name match is refused when both sides are literal
// IPs and those IPs differ.
func findTarget(cfg *config.Config, target config.Target) (int, bool) {
	if idx, ok := targetByCanonicalIP(cfg, target.Address); ok {
		return idx, true
	}
	if idx, ok := targetByAddress(cfg, target.Address); ok {
		return idx, true
	}
	name := strings.TrimSpace(target.Name)
	if name == "" {
		name = target.ScheduleName()
	}
	if name == "" {
		return 0, false
	}
	for i, existing := range cfg.Targets {
		if existing.ScheduleName() != name && existing.Name != name {
			continue
		}
		if nameMatchOK(existing.Address, target.Address) {
			return i, true
		}
	}
	return 0, false
}

func nameMatchOK(existing, suggestion string) bool {
	sip, serr := model.CanonicalIP(strings.TrimSpace(suggestion))
	eip, eerr := model.CanonicalIP(strings.TrimSpace(existing))
	if serr == nil && eerr == nil && sip != eip {
		return false
	}
	return true
}

func targetByCanonicalIP(cfg *config.Config, address string) (int, bool) {
	want, err := model.CanonicalIP(strings.TrimSpace(address))
	if err != nil {
		return 0, false
	}
	for i, target := range cfg.Targets {
		got, err := model.CanonicalIP(strings.TrimSpace(target.Address))
		if err == nil && got == want {
			return i, true
		}
	}
	return 0, false
}

func targetByHost(cfg *config.Config, host string) (int, bool) {
	if idx, ok := targetByCanonicalIP(cfg, host); ok {
		return idx, true
	}
	return targetByAddress(cfg, host)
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
