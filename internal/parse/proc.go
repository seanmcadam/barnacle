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
	"math"
	"strconv"
	"strings"
)

// Load is the first three fields of /proc/loadavg.
type Load struct {
	One     float64
	Five    float64
	Fifteen float64
}

// CPUJiffies is the aggregate "cpu" line of /proc/stat, in jiffies.
type CPUJiffies struct {
	User    uint64
	Nice    uint64
	System  uint64
	Idle    uint64
	IOWait  uint64
	IRQ     uint64
	SoftIRQ uint64
	Steal   uint64
}

// Total is every jiffy the line reported.
func (c CPUJiffies) Total() uint64 {
	return c.User + c.Nice + c.System + c.Idle + c.IOWait + c.IRQ + c.SoftIRQ + c.Steal
}

// IdleAll is idle plus iowait, the time that was not busy.
func (c CPUJiffies) IdleAll() uint64 {
	return c.Idle + c.IOWait
}

// Memory is MemTotal and MemAvailable from /proc/meminfo, in bytes.
type Memory struct {
	TotalBytes     uint64
	AvailableBytes uint64
}

// NetDev is one interface from /proc/net/dev.
type NetDev struct {
	Name      string
	RxBytes   uint64
	RxPackets uint64
	RxErrors  uint64
	RxDrops   uint64
	TxBytes   uint64
	TxPackets uint64
	TxErrors  uint64
	TxDrops   uint64
}

// ParseLoadavg parses /proc/loadavg.
func ParseLoadavg(b []byte) (Load, error) {
	if err := limit(b); err != nil {
		return Load{}, err
	}
	fields := strings.Fields(string(b))
	if len(fields) < 3 {
		return Load{}, fmt.Errorf("parse: loadavg %q", trim(b))
	}
	one, err := parseLoad(fields[0])
	if err != nil {
		return Load{}, err
	}
	five, err := parseLoad(fields[1])
	if err != nil {
		return Load{}, err
	}
	fifteen, err := parseLoad(fields[2])
	if err != nil {
		return Load{}, err
	}
	return Load{One: one, Five: five, Fifteen: fifteen}, nil
}

func parseLoad(s string) (float64, error) {
	v, err := strconv.ParseFloat(s, 64)
	if err != nil || math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
		return 0, fmt.Errorf("parse: loadavg %q", s)
	}
	return v, nil
}

// ParseProcStat parses the aggregate cpu line of /proc/stat.
func ParseProcStat(b []byte) (CPUJiffies, error) {
	if err := limit(b); err != nil {
		return CPUJiffies{}, err
	}
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 0, 64*1024), maxInput)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) == 0 || fields[0] != "cpu" {
			continue
		}
		if len(fields) < 5 {
			return CPUJiffies{}, fmt.Errorf("parse: /proc/stat cpu line")
		}
		nums := make([]uint64, 8)
		n := len(fields) - 1
		if n > 8 {
			n = 8
		}
		for i := 0; i < n; i++ {
			v, err := strconv.ParseUint(fields[i+1], 10, 64)
			if err != nil {
				return CPUJiffies{}, fmt.Errorf("parse: /proc/stat %q", fields[i+1])
			}
			nums[i] = v
		}
		return CPUJiffies{
			User: nums[0], Nice: nums[1], System: nums[2], Idle: nums[3],
			IOWait: nums[4], IRQ: nums[5], SoftIRQ: nums[6], Steal: nums[7],
		}, nil
	}
	if err := sc.Err(); err != nil {
		return CPUJiffies{}, fmt.Errorf("parse: /proc/stat: %w", err)
	}
	return CPUJiffies{}, fmt.Errorf("parse: /proc/stat has no cpu line")
}

// ParseMemInfo parses MemTotal and MemAvailable from /proc/meminfo.
// Values are kibibytes in the file and bytes in the result.
func ParseMemInfo(b []byte) (Memory, error) {
	if err := limit(b); err != nil {
		return Memory{}, err
	}
	var mem Memory
	var sawTotal, sawAvail bool
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 0, 64*1024), maxInput)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 2 {
			continue
		}
		name := strings.TrimSuffix(fields[0], ":")
		if name != "MemTotal" && name != "MemAvailable" {
			continue
		}
		v, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil {
			return Memory{}, fmt.Errorf("parse: meminfo %s %q", name, fields[1])
		}
		if len(fields) >= 3 && fields[2] != "kB" {
			return Memory{}, fmt.Errorf("parse: meminfo %s unit %q", name, fields[2])
		}
		bytes := v * 1024
		switch name {
		case "MemTotal":
			mem.TotalBytes = bytes
			sawTotal = true
		case "MemAvailable":
			mem.AvailableBytes = bytes
			sawAvail = true
		}
	}
	if err := sc.Err(); err != nil {
		return Memory{}, fmt.Errorf("parse: meminfo: %w", err)
	}
	if !sawTotal || !sawAvail {
		return Memory{}, fmt.Errorf("parse: meminfo missing MemTotal or MemAvailable")
	}
	if mem.AvailableBytes > mem.TotalBytes {
		return Memory{}, fmt.Errorf("parse: meminfo available exceeds total")
	}
	return mem, nil
}

// ParseProcNetDev parses /proc/net/dev interface counters.
func ParseProcNetDev(b []byte) ([]NetDev, error) {
	if err := limit(b); err != nil {
		return nil, err
	}
	var out []NetDev
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 0, 64*1024), maxInput)
	for sc.Scan() {
		line := sc.Text()
		name, rest, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		name = strings.TrimSpace(name)
		if name == "" || len(name) > 32 || strings.ContainsAny(name, " \t") {
			return nil, fmt.Errorf("parse: net/dev name %q", trim([]byte(name)))
		}
		fields := strings.Fields(rest)
		if len(fields) < 16 {
			return nil, fmt.Errorf("parse: net/dev %s has %d fields", name, len(fields))
		}
		nums := make([]uint64, 16)
		for i := 0; i < 16; i++ {
			v, err := strconv.ParseUint(fields[i], 10, 64)
			if err != nil {
				return nil, fmt.Errorf("parse: net/dev %s %q", name, fields[i])
			}
			nums[i] = v
		}
		out = append(out, NetDev{
			Name:    name,
			RxBytes: nums[0], RxPackets: nums[1], RxErrors: nums[2], RxDrops: nums[3],
			TxBytes: nums[8], TxPackets: nums[9], TxErrors: nums[10], TxDrops: nums[11],
		})
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("parse: net/dev: %w", err)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("parse: net/dev has no interfaces")
	}
	return out, nil
}

func trim(b []byte) string {
	s := string(bytes.TrimSpace(b))
	if len(s) > 80 {
		return s[:80]
	}
	return s
}
