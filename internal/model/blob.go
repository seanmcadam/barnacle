// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package model

import "time"

// Blob kinds stored beside samples. The web UI reads these; collectors write
// them through the scheduler.
const (
	// BlobStarlinkInfo is JSON device info, location, and firmware.
	BlobStarlinkInfo = "starlink_info"
	// BlobStarlinkMap is a JSON obstruction map (rows, cols, SNR).
	BlobStarlinkMap = "starlink_map"
	// BlobStarlinkOutages is a JSON list of dish-reported outages.
	BlobStarlinkOutages = "starlink_outages"
)

// Blob is one named payload for a target at a point in time.
type Blob struct {
	Target string
	Kind   string
	Time   time.Time
	Data   []byte
}
