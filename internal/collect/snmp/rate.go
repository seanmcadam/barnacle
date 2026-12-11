// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package snmp

import "time"

// CounterRate is the per-second increase from prev to curr over dt.
// width is 32 or 64. A counter that passes its modulus stays
// non-negative. A drop that would cross more than half the modulus is
// a reset: the increase is curr, as if the counter started at zero.
//
// ifHCInOctets and ifHCOutOctets are 64-bit. ifInErrors and ifOutErrors
// are 32-bit. Both call this function.
//
// Discards (ifInDiscards and ifOutDiscards) are an open decision and are
// not collected. This is the function they would call.
func CounterRate(prev, curr uint64, dt time.Duration, width int) (float64, bool) {
	if dt <= 0 || (width != 32 && width != 64) {
		return 0, false
	}
	delta, ok := counterDelta(prev, curr, width)
	if !ok {
		return 0, false
	}
	return delta / dt.Seconds(), true
}

func counterDelta(prev, curr uint64, width int) (float64, bool) {
	if width == 32 {
		prev &= 0xffffffff
		curr &= 0xffffffff
	}
	if curr >= prev {
		return float64(curr - prev), true
	}
	var wrapped uint64
	if width == 64 {
		wrapped = curr - prev
	} else {
		wrapped = uint64(uint32(curr) - uint32(prev))
	}
	half := uint64(1) << (width - 1)
	if wrapped > half {
		return float64(curr), true
	}
	return float64(wrapped), true
}
