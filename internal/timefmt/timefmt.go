// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

// Package timefmt formats the home-page clock (requirement 8.5).
//
// The shape is yyyy mm dd (Day) with a space between fields and a
// three-letter English day. Hour24 renders 17:16:05. Hour12 renders
// 5:16:05 PM. An empty zone name, or a nil location, uses the host zone.
package timefmt

import (
	_ "time/tzdata" // zone database for the Alpine image, which has none

	"fmt"
	"time"
)

const (
	// Hour24 is the 24-hour clock.
	Hour24 = "24"
	// Hour12 is the 12-hour clock with an AM/PM marker.
	Hour12 = "12"
)

// LoadZone returns the location for an IANA name.
// An empty name returns the host zone.
func LoadZone(zone string) (*time.Location, error) {
	if zone == "" {
		return time.Local, nil
	}
	loc, err := time.LoadLocation(zone)
	if err != nil {
		return nil, fmt.Errorf("timefmt: zone %q: %w", zone, err)
	}
	return loc, nil
}

// Format renders t in loc.
// A nil loc uses the host zone. hour is Hour24 or Hour12.
func Format(t time.Time, loc *time.Location, hour string) (string, error) {
	if loc == nil {
		loc = time.Local
	}
	layout := "2006 01 02 (Mon) 15:04:05"
	switch hour {
	case Hour24:
	case Hour12:
		layout = "2006 01 02 (Mon) 3:04:05 PM"
	default:
		return "", fmt.Errorf("timefmt: clock %q", hour)
	}
	return t.In(loc).Format(layout), nil
}
