// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package hoststat

import (
	"fmt"
	"math"
	"syscall"
)

// Statfs reads filesystem size with the statfs system call.
// The call has no deadline. Collector bounds it with StatTimeout and will
// not start a second call for a mount that is still blocked. Tests inject
// a StatFS func instead of calling this.
func Statfs(path string) (Disk, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return Disk{}, err
	}
	if st.Bsize <= 0 {
		return Disk{}, fmt.Errorf("hoststat: %s block size %d", path, st.Bsize)
	}
	bsize := uint64(st.Bsize)
	total, err := scale(st.Blocks, bsize)
	if err != nil {
		return Disk{}, fmt.Errorf("hoststat: %s: %w", path, err)
	}
	free, err := scale(st.Bfree, bsize)
	if err != nil {
		return Disk{}, fmt.Errorf("hoststat: %s: %w", path, err)
	}
	avail, err := scale(st.Bavail, bsize)
	if err != nil {
		return Disk{}, fmt.Errorf("hoststat: %s: %w", path, err)
	}
	return Disk{Total: total, Free: free, Avail: avail}, nil
}

func scale(blocks, bsize uint64) (uint64, error) {
	if bsize != 0 && blocks > math.MaxUint64/bsize {
		return 0, fmt.Errorf("size overflow")
	}
	return blocks * bsize, nil
}
