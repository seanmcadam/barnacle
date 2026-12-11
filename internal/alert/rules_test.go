// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package alert

import (
	"context"
	"testing"
	"time"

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
