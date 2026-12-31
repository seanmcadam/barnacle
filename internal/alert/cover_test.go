// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package alert

import (
	"testing"
	"time"

	"github.com/seanmcadam/barnacle/internal/model"
)

func TestRecoveryMessages(t *testing.T) {
	now := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	th := Threshold{Warn: 50, Critical: 200}
	cases := []struct {
		name    string
		alert   string
		recover string
	}{
		{name: "latency", alert: NameLatency, recover: "latency recovered"},
		{name: "check", alert: NameCheck, recover: "check recovered"},
		{name: "slow", alert: NameSlow, recover: "response time recovered"},
		{name: "named rule", alert: "disk-full", recover: "disk-full recovered"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			level, fired := Evaluate(LevelOK, 80, th, now, "pi", tc.alert)
			if level != LevelWarn || fired == nil {
				t.Fatalf("fire = %s %+v", level, fired)
			}
			level, recovered := Evaluate(level, 10, th, now, "pi", tc.alert)
			if level != LevelOK || recovered == nil || recovered.State != model.StateRecovered {
				t.Fatalf("recover = %s %+v", level, recovered)
			}
			if recovered.Message != tc.recover {
				t.Fatalf("message %q, want %q", recovered.Message, tc.recover)
			}
		})
	}

	level, fired := Evaluate("", 1, Threshold{Warn: 1, Critical: 1}, now, "web", NameCheck)
	if fired == nil || fired.Message != "check failed" {
		t.Fatalf("check fire %+v", fired)
	}
	_, recovered := Evaluate(level, 0, Threshold{Warn: 1, Critical: 1}, now, "web", NameCheck)
	if recovered == nil || recovered.Message != "check recovered" {
		t.Fatalf("check recover %+v", recovered)
	}
}

func TestMatchTrapAndLogMisses(t *testing.T) {
	when := time.Date(2026, 12, 11, 16, 0, 0, 0, time.UTC)
	trap := model.TrapEvent{
		Time: when, Source: "192.0.2.9", OID: "1.3.6.1.6.3.1.1.5.3", Name: "linkDown",
	}
	text := TrapText(trap)

	oidRules, err := Compile([]RuleSpec{{Name: "other", OID: "1.3.6.1.6.3.1.1.5.4"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(MatchTrap(oidRules, trap, text)) != 0 {
		t.Fatal("oid mismatch matched")
	}

	msgRules, err := Compile([]RuleSpec{{Name: "up", Message: "linkUp"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(MatchTrap(msgRules, trap, text)) != 0 {
		t.Fatal("message mismatch matched")
	}

	logRules, err := Compile([]RuleSpec{{Name: "disk", Message: "disk"}})
	if err != nil {
		t.Fatal(err)
	}
	event := model.LogEvent{Time: when, Host: "pi", Severity: 3, Message: "cpu hot"}
	if len(MatchLog(logRules, event)) != 0 {
		t.Fatal("log message mismatch matched")
	}
}
