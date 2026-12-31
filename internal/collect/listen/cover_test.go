// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package listen

import "testing"

func TestSystemListenError(t *testing.T) {
	if _, err := (System{}).Listen("tcp", "256.0.0.1:0"); err == nil {
		t.Fatal("invalid listen address accepted")
	}
	if _, err := (System{}).ListenPacket("udp", "256.0.0.1:0"); err == nil {
		t.Fatal("invalid packet address accepted")
	}
}
