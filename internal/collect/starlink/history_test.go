// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package starlink

import "testing"

func TestStitchRange(t *testing.T) {
	start, end, reset := stitchRange(0, 10, 10)
	if start != 0 || end != 10 || reset {
		t.Fatalf("first = %d %d %v", start, end, reset)
	}
	start, end, reset = stitchRange(10, 12, 10)
	if start != 8 || end != 10 || reset {
		t.Fatalf("advance = %d %d %v", start, end, reset)
	}
	start, end, reset = stitchRange(12, 12, 10)
	if start != 10 || end != 10 || reset {
		t.Fatalf("dup = %d %d %v", start, end, reset)
	}
	start, end, reset = stitchRange(12, 30, 10)
	if start != 0 || end != 10 || reset {
		t.Fatalf("gap = %d %d %v", start, end, reset)
	}
	start, end, reset = stitchRange(30, 2, 2)
	if start != 0 || end != 2 || !reset {
		t.Fatalf("reset = %d %d %v", start, end, reset)
	}
	start, end, reset = stitchRange(1, 2, 0)
	if start != 0 || end != 0 || reset {
		t.Fatalf("empty = %d %d %v", start, end, reset)
	}
}
