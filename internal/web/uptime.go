// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package web

import (
	"fmt"
	"sort"
	"time"

	"github.com/seanmcadam/barnacle/internal/model"
)

// dayWindow is the calendar day that contains now, in loc, half-open.
func dayWindow(now time.Time, loc *time.Location) (time.Time, time.Time) {
	n := now.In(loc)
	start := time.Date(n.Year(), n.Month(), n.Day(), 0, 0, 0, 0, loc)
	return start, start.AddDate(0, 0, 1)
}

// weekWindow is the Monday-based week that contains now, in loc.
func weekWindow(now time.Time, loc *time.Location) (time.Time, time.Time) {
	n := now.In(loc)
	day := time.Date(n.Year(), n.Month(), n.Day(), 0, 0, 0, 0, loc)
	offset := (int(day.Weekday()) + 6) % 7
	start := day.AddDate(0, 0, -offset)
	return start, start.AddDate(0, 0, 7)
}

// monthWindow is the calendar month that contains now, in loc.
func monthWindow(now time.Time, loc *time.Location) (time.Time, time.Time) {
	n := now.In(loc)
	start := time.Date(n.Year(), n.Month(), 1, 0, 0, 0, 0, loc)
	return start, start.AddDate(0, 1, 0)
}

// downtime is how long outages overlap [start, end). An open outage runs
// until now. Overlapping outages are merged so an hour is not counted twice.
func downtime(outages []model.Outage, start, end, now time.Time) time.Duration {
	if !start.Before(end) {
		return 0
	}
	type span struct{ a, b time.Time }
	spans := make([]span, 0, len(outages))
	for _, outage := range outages {
		a := outage.Start
		b := outage.End
		if b.IsZero() {
			b = now
		}
		if !a.Before(end) || !b.After(start) {
			continue
		}
		if a.Before(start) {
			a = start
		}
		if b.After(end) {
			b = end
		}
		if b.After(a) {
			spans = append(spans, span{a: a, b: b})
		}
	}
	sort.Slice(spans, func(i, j int) bool { return spans[i].a.Before(spans[j].a) })
	if len(spans) == 0 {
		return 0
	}
	cur := spans[0]
	var total time.Duration
	for _, s := range spans[1:] {
		if !s.a.After(cur.b) {
			if s.b.After(cur.b) {
				cur.b = s.b
			}
			continue
		}
		total += cur.b.Sub(cur.a)
		cur = s
	}
	total += cur.b.Sub(cur.a)
	return total
}

// uptimeText reports uptime over window after down of downtime.
// A window that is a whole number of hours, with whole hours down, is a
// ratio such as 23/24. Anything else is a percent with one decimal.
func uptimeText(window, down time.Duration) string {
	if window <= 0 {
		return "0/0"
	}
	if down < 0 {
		down = 0
	}
	if down > window {
		down = window
	}
	up := window - down
	if window%time.Hour == 0 && down%time.Hour == 0 {
		total := int(window / time.Hour)
		return fmt.Sprintf("%d/%d", int(up/time.Hour), total)
	}
	pct := (float64(up) / float64(window)) * 100
	return fmt.Sprintf("%.1f%%", pct)
}
