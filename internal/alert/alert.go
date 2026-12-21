// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

// Package alert evaluates warn and critical thresholds.
//
// Evaluation is a pure function of the previous level, the sample, and the
// two thresholds (requirement 8.11). Higher values are worse unless the
// threshold sets Below: a sample at or above critical is critical, a sample
// at or above warn and below critical is a warning, and a sample below warn
// is inside the bound. Below reverses the comparisons for a metric such as
// certificate days remaining.
// Recovery is emitted only when the sample is back inside the warn bound.
// A step from critical down to warn stays an alert at the warn level.
// The scheduler stores the alert and then notifies.
package alert

import (
	"fmt"
	"math"
	"time"

	"github.com/seanmcadam/barnacle/internal/model"
)

const (
	// LevelOK is inside the warn bound.
	LevelOK Level = "ok"
	// LevelWarn is at or above warn and below critical.
	LevelWarn Level = "warn"
	// LevelCritical is at or above critical.
	LevelCritical Level = "critical"

	// NameLatency is the alert name for a latency threshold.
	NameLatency = "latency"
	// NameLoss is the alert name for a packet-loss threshold.
	NameLoss = "loss"
	// NameUnreachable is the alert name for an unreachable target.
	// The sample is 0 when the target answered and 1 when it did not.
	NameUnreachable = "unreachable"
	// NameCheck is a service check that failed and is not the liveness input.
	NameCheck = "check"
	// NameSlow is an HTTP total time above its threshold.
	NameSlow = "slow"
	// NameCertExpiry is certificate life at or under its threshold.
	NameCertExpiry = "cert-expiry"
)

// Level is the current threshold state of one metric on one target.
type Level string

// Threshold is a warn and critical pair.
// The default treats a higher sample as worse: at or above Critical is
// critical, and at or above Warn is a warning. Below reverses that, for a
// metric such as certificate days remaining, where a smaller sample is worse.
// When Below is set, Warn is greater than or equal to Critical.
type Threshold struct {
	Warn     float64
	Critical float64
	Below    bool
}

// Evaluate returns the level of value and an alert when that level changes.
// prev is the level already stored. The zero Level is LevelOK.
// A non-finite value is ignored: the previous level is kept and no alert
// is returned. now, target, and name are copied onto a new alert.
// target is the canonical IP for a target-scoped alert.
func Evaluate(prev Level, value float64, th Threshold, now time.Time, target, name string) (Level, *model.Alert) {
	if prev == "" {
		prev = LevelOK
	}
	if math.IsNaN(value) || math.IsInf(value, 0) {
		return prev, nil
	}
	next := levelOf(value, th)
	if next == prev {
		return next, nil
	}
	return next, &model.Alert{
		Time:    now,
		Target:  target,
		Name:    name,
		State:   stateOf(next),
		Message: message(name, next, value),
	}
}

func levelOf(value float64, th Threshold) Level {
	if th.Below {
		if value <= th.Critical {
			return LevelCritical
		}
		if value <= th.Warn {
			return LevelWarn
		}
		return LevelOK
	}
	if value >= th.Critical {
		return LevelCritical
	}
	if value >= th.Warn {
		return LevelWarn
	}
	return LevelOK
}

func stateOf(level Level) model.State {
	switch level {
	case LevelCritical:
		return model.StateCritical
	case LevelWarn:
		return model.StateWarn
	default:
		return model.StateRecovered
	}
}

func message(name string, level Level, value float64) string {
	if level == LevelOK {
		switch name {
		case NameLoss:
			return "loss recovered"
		case NameUnreachable:
			return "reachable"
		case NameLatency:
			return "latency recovered"
		case NameCheck:
			return "check recovered"
		case NameSlow:
			return "response time recovered"
		case NameCertExpiry:
			return "certificate recovered"
		default:
			return name + " recovered"
		}
	}
	switch name {
	case NameLatency:
		return fmt.Sprintf("latency %.2f ms", value)
	case NameLoss:
		return fmt.Sprintf("loss %.2f%%", value)
	case NameUnreachable:
		return "unreachable"
	case NameCheck:
		return "check failed"
	case NameSlow:
		return fmt.Sprintf("response %.0f ms", value)
	case NameCertExpiry:
		return fmt.Sprintf("certificate %.1f days remaining", value)
	default:
		return fmt.Sprintf("%s %.2f", name, value)
	}
}
