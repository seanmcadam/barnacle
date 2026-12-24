// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package secret

import (
	"bytes"
	"testing"
)

func TestWipe(t *testing.T) {
	got := []byte("install-secret-value")
	Wipe(got)
	if !bytes.Equal(got, make([]byte, len(got))) {
		t.Fatalf("wipe left %q", got)
	}
	Wipe(nil)
	Wipe([]byte{})
}
