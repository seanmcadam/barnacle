// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package alert

import (
	"math"
	"testing"
	"time"

	"github.com/seanmcadam/barnacle/internal/model"
)

func TestLatency(t *testing.T) {
	now := time.Date(2026, 12, 10, 17, 16, 5, 0, time.UTC)
	th := Threshold{Warn: 50, Critical: 200}
	const target = "router"

	t.Run("latency between warn and critical emits a warning Alert", func(t *testing.T) {
		level, al := Evaluate(LevelOK, 80, th, now, target, NameLatency)
		if level != LevelWarn {
			t.Fatalf("level = %s", level)
		}
		if al == nil || al.State != model.StateWarn || al.Name != NameLatency || al.Target != target || !al.Time.Equal(now) {
			t.Fatalf("alert = %+v", al)
		}
		again, quiet := Evaluate(level, 90, th, now, target, NameLatency)
		if again != LevelWarn || quiet != nil {
			t.Fatalf("repeat = %s %+v", again, quiet)
		}
	})

	t.Run("latency at or above critical emits a critical Alert", func(t *testing.T) {
		for _, value := range []float64{200, 250} {
			level, al := Evaluate(LevelOK, value, th, now, target, NameLatency)
			if level != LevelCritical {
				t.Fatalf("value %v level = %s", value, level)
			}
			if al == nil || al.State != model.StateCritical {
				t.Fatalf("value %v alert = %+v", value, al)
			}
		}
		level, al := Evaluate(LevelWarn, 200, th, now, target, NameLatency)
		if level != LevelCritical || al == nil || al.State != model.StateCritical {
			t.Fatalf("from warn = %s %+v", level, al)
		}
	})

	t.Run("the next sample inside the warn bound emits a recovered Alert", func(t *testing.T) {
		level, warn := Evaluate(LevelOK, 80, th, now, target, NameLatency)
		if warn == nil || warn.State != model.StateWarn {
			t.Fatal("expected a warning")
		}
		next := now.Add(time.Minute)
		level, al := Evaluate(level, 49.9, th, next, target, NameLatency)
		if level != LevelOK {
			t.Fatalf("level = %s", level)
		}
		if al == nil || al.State != model.StateRecovered || !al.Time.Equal(next) {
			t.Fatalf("alert = %+v", al)
		}
		if _, quiet := Evaluate(level, 10, th, next, target, NameLatency); quiet != nil {
			t.Fatal("recovery repeated")
		}
	})
}

func TestLoss(t *testing.T) {
	t.Run("packet loss above the critical level fires critical; between warn and critical fires warning", func(t *testing.T) {
		now := time.Date(2026, 12, 10, 17, 16, 5, 0, time.UTC)
		th := Threshold{Warn: 20, Critical: 50}
		level, al := Evaluate(LevelOK, 60, th, now, "pi", NameLoss)
		if level != LevelCritical || al == nil || al.State != model.StateCritical || al.Name != NameLoss {
			t.Fatalf("critical = %s %+v", level, al)
		}
		level, al = Evaluate(LevelOK, 35, th, now, "pi", NameLoss)
		if level != LevelWarn || al == nil || al.State != model.StateWarn {
			t.Fatalf("warning = %s %+v", level, al)
		}
		level, al = Evaluate(LevelCritical, 19, th, now, "pi", NameLoss)
		if level != LevelOK || al == nil || al.State != model.StateRecovered {
			t.Fatalf("recovered = %s %+v", level, al)
		}
	})
}

func TestCriticalFallsToWarn(t *testing.T) {
	now := time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)
	th := Threshold{Warn: 20, Critical: 50}
	level, al := Evaluate(LevelCritical, 30, th, now, "pi", NameLoss)
	if level != LevelWarn || al == nil || al.State != model.StateWarn {
		t.Fatalf("level = %s alert = %+v", level, al)
	}
}

func TestUnreachableUsesTheSameBounds(t *testing.T) {
	now := time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)
	th := Threshold{Warn: 1, Critical: 1}
	level, al := Evaluate(LevelOK, 1, th, now, "pi", NameUnreachable)
	if level != LevelCritical || al == nil || al.State != model.StateCritical || al.Message != "unreachable" {
		t.Fatalf("level = %s alert = %+v", level, al)
	}
	level, al = Evaluate(level, 0, th, now, "pi", NameUnreachable)
	if level != LevelOK || al == nil || al.State != model.StateRecovered {
		t.Fatalf("recovery = %s %+v", level, al)
	}
}

func TestNonFiniteIsIgnored(t *testing.T) {
	level, al := Evaluate(LevelWarn, math.NaN(), Threshold{Warn: 1, Critical: 2}, time.Time{}, "pi", NameLatency)
	if level != LevelWarn || al != nil {
		t.Fatalf("level = %s alert = %+v", level, al)
	}
}

func TestBelowWarn(t *testing.T) {
	now := time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)
	th := Threshold{Warn: 30, Critical: 7, Below: true}
	level, al := Evaluate(LevelOK, 7, th, now, "web", NameCertExpiry)
	if level != LevelCritical || al == nil || al.State != model.StateCritical {
		t.Fatalf("at critical = %s %+v", level, al)
	}
	if al.Message != "certificate 7.0 days remaining" {
		t.Fatalf("message = %q", al.Message)
	}
	level, al = Evaluate(LevelOK, 14, th, now, "web", NameCertExpiry)
	if level != LevelWarn || al == nil || al.State != model.StateWarn {
		t.Fatalf("warn = %s %+v", level, al)
	}
	level, quiet := Evaluate(level, 31, th, now, "web", NameCertExpiry)
	if level != LevelOK || quiet == nil || quiet.State != model.StateRecovered || quiet.Message != "certificate recovered" {
		t.Fatalf("recovered = %s %+v", level, quiet)
	}
}
