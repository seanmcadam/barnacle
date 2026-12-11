// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package collect

import "errors"

var (
	errStore    = errors.New("collect: store is required")
	errInterval = errors.New("collect: interval must be positive")
	errName     = errors.New("collect: collector name is empty or duplicated")
)
