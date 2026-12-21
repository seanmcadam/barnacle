// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package starlink

// stitchRange returns the half-open index range of new 1 Hz samples in an
// already-unwound history buffer of length n whose end counter is current.
// prev is the counter from the previous successful pull. A zero prev is the
// first pull and keeps the whole buffer. A counter that went backwards is a
// dish reboot or counter reset and also keeps the whole buffer. When the
// gap is larger than the buffer, the oldest samples have already fallen
// off the ring and the whole buffer is kept.
func stitchRange(prev, current uint64, n int) (start, end int, reset bool) {
	if n <= 0 {
		return 0, 0, false
	}
	if prev == 0 || current < prev {
		return 0, n, current < prev && prev != 0
	}
	if current == prev {
		return n, n, false
	}
	delta := current - prev
	if delta >= uint64(n) {
		return 0, n, false
	}
	return n - int(delta), n, false
}
