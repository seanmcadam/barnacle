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
	"regexp"
	"strconv"
	"strings"
)

// Sysctl is the output of `sysctl -n hw.ncpu hw.memsize hw.pagesize vm.loadavg`.
type Sysctl struct {
	NCPU      int
	MemBytes  uint64
	PageBytes uint64
	Load      Load
}

// VMStat is a vm_stat summary. Page counts are pages, not bytes.
type VMStat struct {
	PageBytes   uint64
	Free        uint64
	Active      uint64
	Inactive    uint64
	Speculative uint64
	Wired       uint64
	Compressed  uint64
}

// MacIface is one link-level row of netstat -ib.
type MacIface struct {
	Name      string
	RxBytes   uint64
	RxPackets uint64
	RxErrors  uint64
	TxBytes   uint64
	TxPackets uint64
	TxErrors  uint64
}

var pageSizeRE = regexp.MustCompile(`page size of ([0-9]+) bytes`)

// ParseSysctl parses four lines: ncpu, memsize, pagesize, and vm.loadavg.
func ParseSysctl(b []byte) (Sysctl, error) {
	if err := limit(b); err != nil {
		return Sysctl{}, err
	}
	lines := nonEmptyLines(b)
	if len(lines) != 4 {
		return Sysctl{}, fmt.Errorf("parse: sysctl has %d lines", len(lines))
	}
	ncpu, err := strconv.Atoi(lines[0])
	if err != nil || ncpu < 1 || ncpu > 4096 {
		return Sysctl{}, fmt.Errorf("parse: sysctl ncpu %q", lines[0])
	}
	mem, err := strconv.ParseUint(lines[1], 10, 64)
	if err != nil || mem == 0 {
		return Sysctl{}, fmt.Errorf("parse: sysctl memsize %q", lines[1])
	}
	page, err := strconv.ParseUint(lines[2], 10, 64)
	if err != nil || page == 0 {
		return Sysctl{}, fmt.Errorf("parse: sysctl pagesize %q", lines[2])
	}
	load, err := parseVMLoad(lines[3])
	if err != nil {
		return Sysctl{}, err
	}
	return Sysctl{NCPU: ncpu, MemBytes: mem, PageBytes: page, Load: load}, nil
}

func parseVMLoad(s string) (Load, error) {
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(s, "{")
	s = strings.TrimSuffix(s, "}")
	return ParseLoadavg([]byte(s))
}

// ParseVMStat parses vm_stat. The header carries the page size.
func ParseVMStat(b []byte) (VMStat, error) {
	if err := limit(b); err != nil {
		return VMStat{}, err
	}
	var st VMStat
	var sawFree bool
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 0, 64*1024), maxInput)
	for sc.Scan() {
		line := strings.TrimRight(sc.Text(), "\r")
		if m := pageSizeRE.FindStringSubmatch(line); m != nil {
			v, err := strconv.ParseUint(m[1], 10, 64)
			if err != nil || v == 0 {
				return VMStat{}, fmt.Errorf("parse: vm_stat page size %q", m[1])
			}
			st.PageBytes = v
			continue
		}
		name, rest, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		num := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(rest), "."))
		if num == "" {
			continue
		}
		v, err := strconv.ParseUint(num, 10, 64)
		if err != nil {
			return VMStat{}, fmt.Errorf("parse: vm_stat %s %q", name, num)
		}
		switch strings.TrimSpace(name) {
		case "Pages free":
			st.Free = v
			sawFree = true
		case "Pages active":
			st.Active = v
		case "Pages inactive":
			st.Inactive = v
		case "Pages speculative":
			st.Speculative = v
		case "Pages wired down":
			st.Wired = v
		case "Pages occupied by compressor":
			st.Compressed = v
		}
	}
	if err := sc.Err(); err != nil {
		return VMStat{}, fmt.Errorf("parse: vm_stat: %w", err)
	}
	if st.PageBytes == 0 || !sawFree {
		return VMStat{}, fmt.Errorf("parse: vm_stat missing page size or free pages")
	}
	return st, nil
}

// ParseNetstatIB parses link-level rows of macOS netstat -ib.
// Rows that are not a <Link#N> entry are ignored.
func ParseNetstatIB(b []byte) ([]MacIface, error) {
	if err := limit(b); err != nil {
		return nil, err
	}
	var out []MacIface
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 0, 64*1024), maxInput)
	for sc.Scan() {
		fields := strings.Fields(strings.TrimRight(sc.Text(), "\r"))
		if len(fields) < 4 {
			continue
		}
		link := -1
		for i, f := range fields {
			if strings.HasPrefix(f, "<Link") {
				link = i
				break
			}
		}
		if link < 0 || link+1 >= len(fields) {
			continue
		}
		nums := fields[link+1:]
		if len(nums) > 0 && strings.Contains(nums[0], ":") {
			nums = nums[1:]
		}
		if len(nums) < 6 {
			return nil, fmt.Errorf("parse: netstat %s", fields[0])
		}
		vals := make([]uint64, 6)
		for i := 0; i < 6; i++ {
			if nums[i] == "-" {
				continue
			}
			v, err := strconv.ParseUint(nums[i], 10, 64)
			if err != nil {
				return nil, fmt.Errorf("parse: netstat %s %q", fields[0], nums[i])
			}
			vals[i] = v
		}
		name := fields[0]
		if name == "" || len(name) > 32 {
			return nil, fmt.Errorf("parse: netstat name %q", name)
		}
		out = append(out, MacIface{
			Name:      name,
			RxPackets: vals[0], RxErrors: vals[1], RxBytes: vals[2],
			TxPackets: vals[3], TxErrors: vals[4], TxBytes: vals[5],
		})
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("parse: netstat: %w", err)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("parse: netstat has no link rows")
	}
	return out, nil
}

func nonEmptyLines(b []byte) []string {
	var lines []string
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 0, 64*1024), maxInput)
	for sc.Scan() {
		line := strings.TrimSpace(strings.TrimRight(sc.Text(), "\r"))
		if line != "" {
			lines = append(lines, line)
		}
	}
	return lines
}
