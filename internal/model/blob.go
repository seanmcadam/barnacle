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
	// BlobSSHCollect is JSON with the last SSH collector error and when
	// the current failure streak started.
	BlobSSHCollect = "ssh_collect"
	// BlobSMARTCollect is JSON with the last SMART collector error and
	// when the current failure streak started.
	BlobSMARTCollect = "smart_collect"
	// BlobSSHBanner is JSON with the last SSH banner failure reason.
	BlobSSHBanner = "ssh_banner"
)

// CollectNote is the stored last collector or banner error.
// Error is empty after a success. Since is when the current failure
// streak started, and zero after a success.
type CollectNote struct {
	Error string    `json:"error"`
	Since time.Time `json:"since"`
}

// Blob is one named payload for a target at a point in time.
type Blob struct {
	Target string
	Kind   string
	Time   time.Time
	Data   []byte
}
