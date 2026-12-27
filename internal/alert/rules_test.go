// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package alert

import (
	"context"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/seanmcadam/barnacle/internal/model"
	"github.com/seanmcadam/barnacle/internal/notify/recording"
)

func TestRuleRegexNotifies(t *testing.T) {
	t.Run("a message regex match fires an alert and the recording notifier receives it", func(t *testing.T) {
		rules, err := Compile([]RuleSpec{{
			Name:    "su",
			Host:    "mymachine",
			Message: "su root",
		}})
		if err != nil {
			t.Fatal(err)
		}
		when := time.Date(2026, 10, 11, 22, 14, 15, 0, time.UTC)
		event := model.LogEvent{
			Time:     when,
			Host:     "mymachine",
			Facility: 4,
			Severity: 2,
			Message:  "su: 'su root' failed for lonvick on /dev/pts/8",
		}
		alerts := MatchLog(rules, event)
		if len(alerts) != 1 || alerts[0].Name != "su" || alerts[0].State != model.StateCritical {
			t.Fatalf("%+v", alerts)
		}
		note := &recording.Recording{}
		if err := note.Notify(context.Background(), alerts[0]); err != nil {
			t.Fatal(err)
		}
		got := note.Alerts()
		if len(got) != 1 || got[0].Target != "mymachine" || got[0].Message == "" {
			t.Fatalf("%+v", got)
		}
		other := event
		other.Host = "elsewhere"
		if len(MatchLog(rules, other)) != 0 {
			t.Fatal("host wildcard")
		}
	})
}

func TestRuleSeverityFloor(t *testing.T) {
	t.Run("a lower severity than the rule does not fire", func(t *testing.T) {
		rules, err := Compile([]RuleSpec{{
			Name:     "errors",
			Severity: Severity(3),
			Message:  "disk",
		}})
		if err != nil {
			t.Fatal(err)
		}
		when := time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)
		warn := model.LogEvent{Time: when, Host: "pi", Facility: 1, Severity: 4, Message: "disk warning"}
		if len(MatchLog(rules, warn)) != 0 {
			t.Fatal("warning matched an error rule")
		}
		errEvent := warn
		errEvent.Severity = 3
		crit := warn
		crit.Severity = 2
		if len(MatchLog(rules, errEvent)) != 1 || len(MatchLog(rules, crit)) != 1 {
			t.Fatal("error and critical should match")
		}
	})
}

func TestCompileRejectsBadRegex(t *testing.T) {
	if _, err := Compile([]RuleSpec{{Name: "bad", Message: "["}}); err == nil {
		t.Fatal("invalid regex was accepted")
	}
}

func TestMatchLogFacilityAndClip(t *testing.T) {
	fac := 16
	rules, err := Compile([]RuleSpec{{
		Name:     "local0",
		Facility: &fac,
		Message:  "disk",
	}})
	if err != nil {
		t.Fatal(err)
	}
	when := time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)
	miss := model.LogEvent{Time: when, Host: "pi", Facility: 1, Severity: 3, Message: "disk failed"}
	if len(MatchLog(rules, miss)) != 0 {
		t.Fatal("wrong facility matched")
	}
	hit := miss
	hit.Facility = 16
	hit.Message = "disk\n" + strings.Repeat("x", 220)
	got := MatchLog(rules, hit)
	if len(got) != 1 {
		t.Fatalf("alerts %+v", got)
	}
	if strings.Contains(got[0].Message, "\n") {
		t.Fatalf("newline kept: %q", got[0].Message)
	}
	if len(got[0].Message) != 200 {
		t.Fatalf("clipped length %d", len(got[0].Message))
	}
}

func TestClipKeepsValidUTF8(t *testing.T) {
	rules, err := Compile([]RuleSpec{{Name: "disk", Message: "disk"}})
	if err != nil {
		t.Fatal(err)
	}
	when := time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)
	event := model.LogEvent{
		Time: when, Host: "pi", Severity: 3,
		Message: "disk" + strings.Repeat("a", 195) + "€ leftover",
	}
	got := MatchLog(rules, event)
	if len(got) != 1 {
		t.Fatalf("alerts %+v", got)
	}
	if !utf8.ValidString(got[0].Message) {
		t.Fatalf("clipped message is invalid UTF-8: %q", got[0].Message)
	}
	if len(got[0].Message) > 200 {
		t.Fatalf("clipped length %d", len(got[0].Message))
	}
	if strings.Contains(got[0].Message, "leftover") {
		t.Fatalf("clip kept the tail: %q", got[0].Message)
	}
}

func TestMatchTrap(t *testing.T) {
	oidRules, err := Compile([]RuleSpec{{
		Name: "link",
		OID:  ".1.3.6.1.6.3.1.1.5.3",
	}})
	if err != nil {
		t.Fatal(err)
	}
	when := time.Date(2026, 12, 11, 16, 0, 0, 0, time.UTC)
	trap := model.TrapEvent{
		Time:   when,
		Source: "192.0.2.9",
		OID:    "1.3.6.1.6.3.1.1.5.3",
		Name:   "linkDown",
		VarBinds: []model.VarBind{{
			OID: "1.3.6.1.2.1.2.2.1.1.1", Value: "1",
		}},
	}
	text := TrapText(trap)
	if text != "linkDown 1.3.6.1.6.3.1.1.5.3 1.3.6.1.2.1.2.2.1.1.1=1" {
		t.Fatalf("TrapText = %q", text)
	}
	got := MatchTrap(oidRules, trap, text)
	if len(got) != 1 || got[0].Name != "link" || got[0].Target != "192.0.2.9" || got[0].State != model.StateCritical {
		t.Fatalf("oid match %+v", got)
	}

	sevOnly, err := Compile([]RuleSpec{{Name: "errors", Severity: Severity(3)}})
	if err != nil {
		t.Fatal(err)
	}
	if len(MatchTrap(sevOnly, trap, text)) != 0 {
		t.Fatal("severity-only rule matched a trap")
	}

	hostRules, err := Compile([]RuleSpec{{Name: "from-switch", Host: "192.0.2.9", Message: "linkDown"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(MatchTrap(hostRules, trap, text)) != 1 {
		t.Fatal("host and message rule missed")
	}
	other := trap
	other.Source = "192.0.2.10"
	if len(MatchTrap(hostRules, other, text)) != 0 {
		t.Fatal("host mismatch matched")
	}

	emptyName := trap
	emptyName.Name = ""
	if TrapText(emptyName) != "1.3.6.1.6.3.1.1.5.3 1.3.6.1.2.1.2.2.1.1.1=1" {
		t.Fatalf("empty name TrapText = %q", TrapText(emptyName))
	}
}
