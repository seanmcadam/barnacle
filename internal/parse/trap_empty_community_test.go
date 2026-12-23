// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package parse

import "testing"

func TestTrapEmptyCommunityRejected(t *testing.T) {
	raw := mustPacket(t, v2LinkDown(1))
	if _, err := ParseTrap(raw, Security{}); err == nil {
		t.Fatal("v2c trap with empty community was accepted")
	}
	if _, err := ParseTrap(raw, Security{Community: "public"}); err != nil {
		t.Fatal(err)
	}
}
