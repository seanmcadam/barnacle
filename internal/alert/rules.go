// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package alert

import (
	"fmt"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/seanmcadam/barnacle/internal/model"
)

// RuleSpec is one log or trap rule before its expression is compiled.
// A nil Severity matches every severity. A set Severity matches events
// that are at least that severe: syslog severity 0 is the most severe,
// so an event matches when its number is less than or equal to Severity.
// Empty Host, Facility, OID, and Message are wildcards. Message is a RE2
// expression. OID is an exact numeric OID and matches traps only.
// Facility matches logs only.
type RuleSpec struct {
	Name     string
	Host     string
	Severity *int
	Facility *int
	OID      string
	Message  string
}

// Rule is a compiled rule.
type Rule struct {
	Name     string
	Host     string
	Severity *int
	Facility *int
	OID      string
	Message  *regexp.Regexp
}

// Compile compiles message expressions. Specs are not modified.
func Compile(specs []RuleSpec) ([]Rule, error) {
	out := make([]Rule, len(specs))
	for i, spec := range specs {
		rule := Rule{
			Name:     spec.Name,
			Host:     spec.Host,
			Severity: spec.Severity,
			Facility: spec.Facility,
			OID:      strings.TrimPrefix(spec.OID, "."),
		}
		if spec.Message != "" {
			re, err := regexp.Compile(spec.Message)
			if err != nil {
				return nil, fmt.Errorf("alert: rule %s: %w", spec.Name, err)
			}
			rule.Message = re
		}
		out[i] = rule
	}
	return out, nil
}

// MatchLog returns one alert for each rule that matches event.
// The alert name is the rule name. The alert state is critical.
func MatchLog(rules []Rule, event model.LogEvent) []model.Alert {
	var out []model.Alert
	for _, rule := range rules {
		if rule.OID != "" || !matchCommon(rule, event.Host, event.Severity, event.Message) {
			continue
		}
		if rule.Facility != nil && event.Facility != *rule.Facility {
			continue
		}
		out = append(out, model.Alert{
			Time:    event.Time,
			Target:  event.Host,
			Name:    rule.Name,
			State:   model.StateCritical,
			Message: clip(event.Message),
		})
	}
	return out
}

// MatchTrap returns one alert for each rule that matches trap.
// text is the message the expression is applied to. A trap has no syslog
// severity or facility, so a rule that sets either of those matches a trap
// only when some other trap field (host, OID, or message) also matches.
// A severity-only or facility-only rule does not match traps.
func MatchTrap(rules []Rule, trap model.TrapEvent, text string) []model.Alert {
	var out []model.Alert
	for _, rule := range rules {
		if rule.Host == "" && rule.OID == "" && rule.Message == nil {
			continue
		}
		if rule.Host != "" && rule.Host != trap.Source {
			continue
		}
		if rule.OID != "" && !oidEqual(rule.OID, trap.OID) {
			continue
		}
		if rule.Message != nil && !rule.Message.MatchString(text) {
			continue
		}
		out = append(out, model.Alert{
			Time:    trap.Time,
			Target:  trap.Source,
			Name:    rule.Name,
			State:   model.StateCritical,
			Message: clip(text),
		})
	}
	return out
}

func matchCommon(rule Rule, host string, severity int, text string) bool {
	if rule.Host != "" && rule.Host != host {
		return false
	}
	if rule.Severity != nil && severity > *rule.Severity {
		return false
	}
	if rule.Message != nil && !rule.Message.MatchString(text) {
		return false
	}
	return true
}

func oidEqual(rule, got string) bool {
	return strings.TrimPrefix(rule, ".") == strings.TrimPrefix(got, ".")
}

func clip(s string) string {
	s = strings.ReplaceAll(s, "\n", " ")
	if len(s) <= 200 {
		return s
	}
	n := 200
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// TrapText is the text a message expression sees for a trap.
func TrapText(trap model.TrapEvent) string {
	var b strings.Builder
	b.WriteString(trap.Name)
	if trap.Name != "" {
		b.WriteByte(' ')
	}
	b.WriteString(trap.OID)
	for _, vb := range trap.VarBinds {
		fmt.Fprintf(&b, " %s=%s", vb.OID, vb.Value)
	}
	return b.String()
}

// Severity returns a pointer to n for a rule spec.
func Severity(n int) *int {
	return &n
}
