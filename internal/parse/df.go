// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package parse

import (
	"bufio"
	"bytes"
	"fmt"
	"strconv"
	"strings"
)

// Filesystem is one df -P row. Blocks, Used, and Available are 1 KiB units.
type Filesystem struct {
	Name      string
	Blocks    uint64
	Used      uint64
	Available uint64
	Capacity  string
	Mount     string
}

// ParseDF parses POSIX df -P. The mount path is the remainder of the line,
// so a path may contain spaces. The filesystem name may not.
func ParseDF(b []byte) ([]Filesystem, error) {
	if err := limit(b); err != nil {
		return nil, err
	}
	var out []Filesystem
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 0, 64*1024), maxInput)
	first := true
	for sc.Scan() {
		line := strings.TrimRight(sc.Text(), "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		fields := strings.Fields(line)
		if first {
			first = false
			if len(fields) > 0 && (fields[0] == "Filesystem" || strings.HasPrefix(fields[0], "Filesystem")) {
				continue
			}
		}
		if len(fields) < 6 {
			return nil, fmt.Errorf("parse: df %q", trim([]byte(line)))
		}
		blocks, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil {
			return nil, fmt.Errorf("parse: df blocks %q", fields[1])
		}
		used, err := strconv.ParseUint(fields[2], 10, 64)
		if err != nil {
			return nil, fmt.Errorf("parse: df used %q", fields[2])
		}
		avail, err := strconv.ParseUint(fields[3], 10, 64)
		if err != nil {
			return nil, fmt.Errorf("parse: df available %q", fields[3])
		}
		mount := strings.Join(fields[5:], " ")
		if fields[0] == "" || mount == "" || len(mount) > 256 {
			return nil, fmt.Errorf("parse: df mount %q", trim([]byte(line)))
		}
		out = append(out, Filesystem{
			Name: fields[0], Blocks: blocks, Used: used, Available: avail,
			Capacity: fields[4], Mount: mount,
		})
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("parse: df: %w", err)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("parse: df has no filesystems")
	}
	return out, nil
}
