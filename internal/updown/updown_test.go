// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package updown

import (
	"testing"
	"time"

	"github.com/seanmcadam/barnacle/internal/clock"
	"github.com/seanmcadam/barnacle/internal/model"
)

func TestDownAfterN(t *testing.T) {
	t.Run("N failures -> Down event with start time", func(t *testing.T) {
		clk := clock.NewFake(time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC))
		const n, m = 3, 2
		var state State
		var got Result
		for i := 0; i < n; i++ {
			got = Step(state, false, clk.Now(), n, m, "pi")
			state = got.State
			if i < n-1 {
				clk.Advance(time.Minute)
			}
		}
		if state.Status != StatusDown || state.Streak != 0 {
			t.Fatalf("state = %+v", state)
		}
		if got.Outage == nil || got.Alert == nil {
			t.Fatal("missing down event")
		}
		if !got.Outage.Start.Equal(clk.Now()) || !got.Outage.End.IsZero() {
			t.Fatalf("outage = %+v, now = %s", got.Outage, clk.Now())
		}
		if got.Outage.Duration() != 0 {
			t.Fatalf("open duration = %s", got.Outage.Duration())
		}
		if got.Alert.State != model.StateCritical || got.Alert.Name != AlertName || !got.Alert.Time.Equal(clk.Now()) {
			t.Fatalf("alert = %+v", got.Alert)
		}
		if !state.Since.Equal(clk.Now()) || !state.OutageStart.Equal(clk.Now()) {
			t.Fatalf("state times = %+v", state)
		}
	})
}

func TestOutageTargetIsCanonicalIP(t *testing.T) {
	t.Run("updown: outage target is the canonical IP", func(t *testing.T) {
		now := time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)
		got := Step(State{}, false, now, 1, 1, "192.0.2.1")
		if got.Outage == nil || got.Alert == nil {
			t.Fatal("missing down event")
		}
		if got.Outage.Target != "192.0.2.1" || got.Alert.Target != "192.0.2.1" {
			t.Fatalf("outage %+v alert %+v", got.Outage, got.Alert)
		}
	})
}

func TestShortOfDown(t *testing.T) {
	t.Run("N-1 failures stays Up and writes no outage", func(t *testing.T) {
		clk := clock.NewFake(time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC))
		const n = 3
		state := State{}
		for i := 0; i < n-1; i++ {
			got := Step(state, false, clk.Now(), n, 2, "pi")
			state = got.State
			if got.Outage != nil || got.Alert != nil {
				t.Fatalf("event at failure %d: %+v", i+1, got)
			}
			clk.Advance(time.Minute)
		}
		if state.Status != StatusUp || state.Streak != n-1 {
			t.Fatalf("state = %+v", state)
		}
	})
}

func TestSuccessResetsFailureStreak(t *testing.T) {
	t.Run("one success inside a failure streak resets the streak", func(t *testing.T) {
		clk := clock.NewFake(time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC))
		const n = 3
		state := State{}
		for i := 0; i < n-1; i++ {
			state = Step(state, false, clk.Now(), n, 2, "pi").State
			clk.Advance(time.Second)
		}
		got := Step(state, true, clk.Now(), n, 2, "pi")
		state = got.State
		if got.Outage != nil || got.Alert != nil {
			t.Fatalf("success wrote an event: %+v", got)
		}
		if state.Status != StatusUp || state.Streak != 0 {
			t.Fatalf("state = %+v", state)
		}
		for i := 0; i < n-1; i++ {
			got = Step(state, false, clk.Now(), n, 2, "pi")
			state = got.State
			if got.Outage != nil {
				t.Fatalf("streak was not reset, outage at %d", i+1)
			}
		}
		if state.Status != StatusUp || state.Streak != n-1 {
			t.Fatalf("state after a new streak = %+v", state)
		}
	})
}

func TestRecovery(t *testing.T) {
	t.Run("M successes after Down -> Up, with end time and duration", func(t *testing.T) {
		clk := clock.NewFake(time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC))
		const n, m = 2, 3
		state := State{}
		var down Result
		for i := 0; i < n; i++ {
			down = Step(state, false, clk.Now(), n, m, "pi")
			state = down.State
			if i < n-1 {
				clk.Advance(time.Minute)
			}
		}
		if down.Outage == nil {
			t.Fatal("did not go down")
		}
		start := clk.Now()
		clk.Advance(4 * time.Minute)
		for i := 0; i < m-1; i++ {
			got := Step(state, true, clk.Now(), n, m, "pi")
			state = got.State
			if got.Outage != nil || state.Status != StatusDown {
				t.Fatalf("early recovery = %+v state %+v", got, state)
			}
			clk.Advance(time.Minute)
		}
		end := clk.Now()
		got := Step(state, true, end, n, m, "pi")
		if got.State.Status != StatusUp || got.State.Streak != 0 || !got.State.OutageStart.IsZero() {
			t.Fatalf("state = %+v", got.State)
		}
		if got.Outage == nil || got.Alert == nil {
			t.Fatal("missing recovery")
		}
		if !got.Outage.Start.Equal(start) || !got.Outage.End.Equal(end) {
			t.Fatalf("outage = %+v, start %s end %s", got.Outage, start, end)
		}
		if got.Outage.Duration() != end.Sub(start) {
			t.Fatalf("duration = %s, want %s", got.Outage.Duration(), end.Sub(start))
		}
		if got.Alert.State != model.StateRecovered || !got.Alert.Time.Equal(end) {
			t.Fatalf("alert = %+v", got.Alert)
		}
	})
}

func TestTimestampsFromClock(t *testing.T) {
	t.Run("timestamps come from the fake clock", func(t *testing.T) {
		start := time.Date(2024, 1, 2, 3, 4, 5, 0, time.UTC)
		clk := clock.NewFake(start)
		const n = 1
		got := Step(State{}, false, clk.Now(), n, 1, "pi")
		if got.Outage == nil || !got.Outage.Start.Equal(start) || !got.Alert.Time.Equal(start) {
			t.Fatalf("down = %+v %+v", got.Outage, got.Alert)
		}
		clk.Advance(90 * time.Second)
		up := Step(got.State, true, clk.Now(), n, 1, "pi")
		wantEnd := start.Add(90 * time.Second)
		if up.Outage == nil || !up.Outage.End.Equal(wantEnd) || !up.Alert.Time.Equal(wantEnd) {
			t.Fatalf("up = %+v %+v", up.Outage, up.Alert)
		}
		if up.Outage.Duration() != 90*time.Second {
			t.Fatalf("duration = %s", up.Outage.Duration())
		}
	})
}

func TestFailureResetsRecoveryStreak(t *testing.T) {
	clk := clock.NewFake(time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC))
	const n, m = 1, 3
	down := Step(State{}, false, clk.Now(), n, m, "pi")
	state := down.State
	clk.Advance(time.Second)
	state = Step(state, true, clk.Now(), n, m, "pi").State
	state = Step(state, true, clk.Now(), n, m, "pi").State
	if state.Status != StatusDown || state.Streak != 2 {
		t.Fatalf("state = %+v", state)
	}
	got := Step(state, false, clk.Now(), n, m, "pi")
	if got.Outage != nil || got.State.Status != StatusDown || got.State.Streak != 0 {
		t.Fatalf("failure did not reset the recovery streak: %+v", got)
	}
	clk.Advance(time.Second)
	for i := 0; i < m-1; i++ {
		got = Step(got.State, true, clk.Now(), n, m, "pi")
		if got.Outage != nil {
			t.Fatalf("recovered early at %d", i+1)
		}
	}
}

func TestThresholdsBelowOneClampToOne(t *testing.T) {
	now := time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)
	down := Step(State{}, false, now, 0, 0, "pi")
	if down.Outage == nil || down.State.Status != StatusDown {
		t.Fatalf("downAfter 0 = %+v", down)
	}
	up := Step(down.State, true, now.Add(time.Second), -1, -1, "pi")
	if up.Outage == nil || up.State.Status != StatusUp {
		t.Fatalf("upAfter -1 = %+v", up)
	}
}
