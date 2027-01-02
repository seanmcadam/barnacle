// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

// Package updown is the pure up/down state machine (requirement 10).
//
// N consecutive failures mark a target down. M consecutive successes mark
// it up. One success inside a failure streak clears that streak, and one
// failure inside a recovery streak clears that streak. That is the flap
// protection. Step takes the current state, the probe result, and the time
// from the caller's clock. It does not read the clock or the store. The
// scheduler loads the state, calls Step, and writes the outage and alert.
package updown

import (
	"time"

	"github.com/seanmcadam/barnacle/internal/model"
)

const (
	// StatusUp is the state before N consecutive failures.
	StatusUp = "up"
	// StatusDown is the state after N consecutive failures, until M
	// consecutive successes.
	StatusDown = "down"

	// AlertName is the alert name for a down or recovery transition.
	AlertName = "updown"
)

// State is the machine for one target.
// The zero value is Up with an empty streak.
// Since is when Status last changed. OutageStart is the open outage's
// start while Status is Down, and zero while Up.
type State struct {
	Status      string
	Streak      int
	Since       time.Time
	OutageStart time.Time
}

// Result is the machine after one probe.
// Outage and Alert are set only on a transition. An open outage has a
// zero End. A recovery has End and a duration of End minus Start.
type Result struct {
	State  State
	Outage *model.Outage
	Alert  *model.Alert
}

// Step advances state by one probe result at now.
// success is true when the liveness probe got a reply. downAfter is N
// and upAfter is M. Values below 1 are treated as 1 so a single sample
// still moves the machine. now is the caller's clock; Step does not
// read the host clock. target is the canonical IP written on the outage
// and the alert. A skipped service on the same target is not a Step.
// The caller passes the ping result, so the outage records that gate
// and the skipped check does not move this machine. A downstream device
// skipped because an upstream device is down is not a Step either: its
// streak and any open outage stay until that upstream is up and a poll
// runs again.
func Step(state State, success bool, now time.Time, downAfter, upAfter int, target string) Result {
	if downAfter < 1 {
		downAfter = 1
	}
	if upAfter < 1 {
		upAfter = 1
	}
	if state.Status == "" {
		state.Status = StatusUp
	}
	if state.Since.IsZero() {
		state.Since = now
	}
	if state.Status == StatusDown {
		return stepDown(state, success, now, upAfter, target)
	}
	return stepUp(state, success, now, downAfter, target)
}

func stepUp(state State, success bool, now time.Time, downAfter int, target string) Result {
	if success {
		state.Streak = 0
		return Result{State: state}
	}
	state.Streak++
	if state.Streak <= downAfter {
		return Result{State: state}
	}
	state.Status = StatusDown
	state.Streak = 0
	state.Since = now
	state.OutageStart = now
	outage := &model.Outage{Target: target, Start: now}
	alert := &model.Alert{
		Time:    now,
		Target:  target,
		Name:    AlertName,
		State:   model.StateCritical,
		Message: "down",
	}
	return Result{State: state, Outage: outage, Alert: alert}
}

func stepDown(state State, success bool, now time.Time, upAfter int, target string) Result {
	if !success {
		state.Streak = 0
		return Result{State: state}
	}
	state.Streak++
	if state.Streak < upAfter {
		return Result{State: state}
	}
	start := state.OutageStart
	if start.IsZero() {
		start = now
	}
	state.Status = StatusUp
	state.Streak = 0
	state.Since = now
	state.OutageStart = time.Time{}
	outage := &model.Outage{Target: target, Start: start, End: now}
	alert := &model.Alert{
		Time:    now,
		Target:  target,
		Name:    AlertName,
		State:   model.StateRecovered,
		Message: "up",
	}
	return Result{State: state, Outage: outage, Alert: alert}
}
