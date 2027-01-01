// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package hoststat

import (
	"context"
	"math"
	"testing"
)

func TestScaleOverflowAndZoneName(t *testing.T) {
	if _, err := scale(math.MaxUint64, 2); err == nil {
		t.Fatal("overflow accepted")
	}
	if got := zoneName("cpu\nthermal", "fallback"); got != "cpu" {
		t.Fatalf("zone %q", got)
	}
	if _, err := Statfs("/no/such/barnacle-statfs"); err == nil {
		t.Fatal("missing path succeeded")
	}
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	col := &Collector{statfs: func(string) (Disk, error) { return Disk{}, nil }, pending: map[string]*statCall{}}
	if _, err := col.statMount(canceled, "/"); err == nil {
		t.Fatal("canceled statMount succeeded")
	}
}
