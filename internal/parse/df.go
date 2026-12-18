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

// Filesystem is one df -P row.
// Blocks, Used, and Available count BlockSize-byte units. BlockSize comes
// from the header: GNU df -P prints 1024-blocks and BSD df -P prints
// 512-blocks. The poll command stays df -P so an existing command=
// restriction still matches.
type Filesystem struct {
	Name      string
	Blocks    uint64
	Used      uint64
	Available uint64
	Capacity  string
	Mount     string
	BlockSize uint64
}

// ParseDF parses POSIX df -P. The mount path is the remainder of the line,
// so a path may contain spaces. The filesystem name may not.
//
// A line that starts with "df:" is a diagnostic (for example a stale
// gvfs mount) and is skipped. Any other line that is not a header and
// does not have six fields is an error, so a truncated row still fails.
func ParseDF(b []byte) ([]Filesystem, error) {
	if err := limit(b); err != nil {
		return nil, err
	}
	var out []Filesystem
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 0, 64*1024), maxInput)
	var blockSize uint64
	sawHeader := false
	first := true
	for sc.Scan() {
		line := strings.TrimRight(sc.Text(), "\r")
		if strings.TrimSpace(line) == "" || dfWarning(line) {
			continue
		}
		fields := strings.Fields(line)
		if first {
			first = false
			if len(fields) == 0 || !strings.HasPrefix(fields[0], "Filesystem") {
				return nil, fmt.Errorf("parse: df header %q", trim([]byte(line)))
			}
			size, err := dfBlockSize(line)
			if err != nil {
				return nil, err
			}
			blockSize = size
			sawHeader = true
			continue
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
			Capacity: fields[4], Mount: mount, BlockSize: blockSize,
		})
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("parse: df: %w", err)
	}
	if !sawHeader || len(out) == 0 {
		return nil, fmt.Errorf("parse: df has no filesystems")
	}
	return out, nil
}

// dfWarning reports a df diagnostic. GNU df writes these to stderr, and a
// merged poll buffer can place them before a filesystem row.
// "df:" followed by an integer is not a diagnostic: that is the shape of a
// /proc/net/dev row for an interface named df.
func dfWarning(line string) bool {
	rest, ok := strings.CutPrefix(strings.TrimSpace(line), "df:")
	if !ok {
		return false
	}
	fields := strings.Fields(rest)
	if len(fields) == 0 {
		return true
	}
	_, err := strconv.ParseUint(fields[0], 10, 64)
	return err != nil
}

// dfBlockSize reads the header's block-size field.
// "512-blocks" and "1024-blocks" are the POSIX df -P headers. "1K-blocks"
// is the GNU non-POSIX header and means 1024.
func dfBlockSize(header string) (uint64, error) {
	fields := strings.Fields(header)
	if len(fields) < 2 {
		return 0, fmt.Errorf("parse: df header %q", trim([]byte(header)))
	}
	token := fields[1]
	if strings.EqualFold(token, "1K-blocks") {
		return 1024, nil
	}
	sizeText, ok := strings.CutSuffix(token, "-blocks")
	if !ok {
		return 0, fmt.Errorf("parse: df block size %q", token)
	}
	n, err := strconv.ParseUint(sizeText, 10, 64)
	if err != nil || n == 0 {
		return 0, fmt.Errorf("parse: df block size %q", token)
	}
	return n, nil
}
