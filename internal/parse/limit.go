// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package parse

import (
	"bytes"
	"fmt"
)

// maxInput caps parser input so a fuzz case cannot allocate without bound.
const maxInput = 1 << 20

func limit(b []byte) error {
	if len(b) > maxInput {
		return fmt.Errorf("parse: input is %d bytes", len(b))
	}
	return nil
}

func trim(b []byte) string {
	s := string(bytes.TrimSpace(b))
	if len(s) > 80 {
		return s[:80]
	}
	return s
}
