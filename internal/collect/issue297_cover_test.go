// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package collect

import (
	"testing"

	"github.com/seanmcadam/barnacle/internal/updown"
)

func TestIssue297CanReleaseLoop(t *testing.T) {
	s := &Scheduler{states: map[string]updown.State{}}
	parents := map[string]string{"a": "b", "b": "a"}
	names := map[string]struct{}{"a": {}, "b": {}}
	if s.canRelease("a", parents, names, nil) {
		t.Fatal("cycle released")
	}
}
