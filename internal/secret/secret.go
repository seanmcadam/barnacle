// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

// Package secret clears secret bytes after use.
package secret

// Wipe overwrites b with zeros. A nil or empty slice is left unchanged.
func Wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
