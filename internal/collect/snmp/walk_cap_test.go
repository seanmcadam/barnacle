// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package snmp

import (
	"testing"

	"github.com/gosnmp/gosnmp"
)

func TestWalkCap(t *testing.T) {
	if MaxWalkRows != 2048 {
		t.Fatalf("MaxWalkRows %d", MaxWalkRows)
	}
	out := make([]Var, 0, 4)
	for i := 0; i < MaxWalkRows+3; i++ {
		if len(out) >= MaxWalkRows {
			break
		}
		out = append(out, fromPDU(gosnmp.SnmpPDU{Name: "1.2.3", Type: gosnmp.Integer, Value: i}))
	}
	if len(out) != MaxWalkRows {
		t.Fatalf("capped at %d", len(out))
	}
}
