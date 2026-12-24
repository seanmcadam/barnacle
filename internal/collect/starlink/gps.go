// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package starlink

import "time"

const (
	// gpsEpochUnix is 1980-01-06T00:00:00Z, the GPS time origin, as a
	// Unix timestamp. Starlink dish nanosecond timestamps count from
	// this epoch, not from 1970-01-01.
	gpsEpochUnix = 315964800
	// gpsLeapSeconds is GPS minus UTC. GPS does not insert leap seconds,
	// so GPS time has been 18 seconds ahead of UTC since 2017-01-01.
	gpsLeapSeconds = 18
	nsPerSecond    = 1_000_000_000
)

// GPSTime converts nanoseconds since the GPS epoch to UTC.
// Seconds and the leftover nanoseconds are computed separately so a
// GPS timestamp is never stuffed into a time.Duration, which overflows
// past about 290 years of nanoseconds. A non-positive timestamp is
// treated as missing and returns the zero time.
func GPSTime(ns int64) time.Time {
	if ns <= 0 {
		return time.Time{}
	}
	sec := int64(gpsEpochUnix) + ns/nsPerSecond - gpsLeapSeconds
	rem := ns % nsPerSecond
	return time.Unix(sec, rem).UTC()
}
