// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

// Package alert evaluates warn and critical thresholds.
//
// Evaluation is a pure function of the previous level, the sample, and the
// two thresholds (requirement 8.11). Higher values are worse: a sample at
// or above critical is critical, a sample at or above warn and below
// critical is a warning, and a sample below warn is inside the bound.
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
)

// Level is the current threshold state of one metric on one target.
type Level string

// Threshold is a higher-is-worse pair. Warn is less than or equal to Critical.
type Threshold struct {
	Warn     float64
	Critical float64
}

// Evaluate returns the level of value and an alert when that level changes.
// prev is the level already stored. The zero Level is LevelOK.
// A non-finite value is ignored: the previous level is kept and no alert
// is returned. now, target, and name are copied onto a new alert.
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
	default:
		return fmt.Sprintf("%s %.2f", name, value)
	}
}
