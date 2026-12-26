// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package parse

import (
	"bytes"
	"fmt"
	"math"
	"strconv"
	"strings"
)

const (
	maxProcLines = 10000
	maxIfaceName = 32
)

// CPU is one CPU line from /proc/stat, in jiffies.
// Guest time is already included in User, and guest_nice in Nice, so those
// fields are not stored again.
type CPU struct {
	User    uint64
	Nice    uint64
	System  uint64
	Idle    uint64
	IOWait  uint64
	IRQ     uint64
	SoftIRQ uint64
	Steal   uint64
}

// Total is every jiffy in the line, including idle.
func (c CPU) Total() (uint64, error) {
	sum := uint64(0)
	for _, part := range []uint64{c.User, c.Nice, c.System, c.Idle, c.IOWait, c.IRQ, c.SoftIRQ, c.Steal} {
		next, err := addTicks(sum, part)
		if err != nil {
			return 0, err
		}
		sum = next
	}
	return sum, nil
}

// IdleAll is idle plus iowait. The rest of Total is busy time.
func (c CPU) IdleAll() (uint64, error) {
	return addTicks(c.Idle, c.IOWait)
}

// CPUPercent is busy time over the delta between two CPU samples.
// ok is false on overflow, a counter reset, a zero delta, or idle
// growing faster than total.
func CPUPercent(prev, next CPU) (float64, bool) {
	prevTotal, err := prev.Total()
	if err != nil {
		return 0, false
	}
	nextTotal, err := next.Total()
	if err != nil || nextTotal < prevTotal {
		return 0, false
	}
	prevIdle, err := prev.IdleAll()
	if err != nil {
		return 0, false
	}
	nextIdle, err := next.IdleAll()
	if err != nil || nextIdle < prevIdle {
		return 0, false
	}
	delta := nextTotal - prevTotal
	idle := nextIdle - prevIdle
	if delta == 0 || idle > delta {
		return 0, false
	}
	return 100 * float64(delta-idle) / float64(delta), true
}

// CPUStat is the aggregate line and any per-CPU lines.
// CPUs is empty when the file has only the aggregate.
type CPUStat struct {
	Aggregate CPU
	CPUs      []CPU
}

// MemInfo is memory from /proc/meminfo, in bytes.
// Available is MemAvailable when that key is present. Otherwise it is
// MemFree plus Buffers plus Cached, which is the older estimate.
type MemInfo struct {
	Total     uint64
	Free      uint64
	Available uint64
	Buffers   uint64
	Cached    uint64
}

// Load is the three averages from /proc/loadavg.
type Load struct {
	One     float64
	Five    float64
	Fifteen float64
}

// Iface is one row of /proc/net/dev.
// Bytes and packets are counters. Errs is the receive or transmit error
// counter. The collector turns two reads into a rate.
type Iface struct {
	Name      string
	RxBytes   uint64
	RxPackets uint64
	RxErrs    uint64
	TxBytes   uint64
	TxPackets uint64
	TxErrs    uint64
}

// ParseProcStat parses /proc/stat.
// The aggregate "cpu" line is required. "cpuN" lines are kept in order.
// Other lines are ignored. A field that is not a non-negative integer is
// an error, so a corrupt file is not stored as a sample.
func ParseProcStat(in []byte) (CPUStat, error) {
	lines, err := procLines(in, "/proc/stat")
	if err != nil {
		return CPUStat{}, err
	}
	var stat CPUStat
	seenAgg := false
	for _, line := range lines {
		fields := bytes.Fields(line)
		if len(fields) == 0 {
			continue
		}
		name := string(fields[0])
		switch {
		case name == "cpu":
			cpu, err := parseCPU(fields[1:])
			if err != nil {
				return CPUStat{}, fmt.Errorf("parse: /proc/stat cpu: %w", err)
			}
			stat.Aggregate = cpu
			seenAgg = true
		case cpuIndex(name):
			cpu, err := parseCPU(fields[1:])
			if err != nil {
				return CPUStat{}, fmt.Errorf("parse: /proc/stat %s: %w", name, err)
			}
			stat.CPUs = append(stat.CPUs, cpu)
		}
	}
	if !seenAgg {
		return CPUStat{}, fmt.Errorf("parse: /proc/stat has no cpu line")
	}
	return stat, nil
}

// ParseMemInfo parses /proc/meminfo into bytes.
// MemTotal is required. Values are kibibytes in the file. An unknown unit
// is an error.
func ParseMemInfo(in []byte) (MemInfo, error) {
	lines, err := procLines(in, "/proc/meminfo")
	if err != nil {
		return MemInfo{}, err
	}
	var info MemInfo
	var hasTotal, hasAvailable bool
	for _, line := range lines {
		if len(line) == 0 {
			continue
		}
		key, rest, ok := bytes.Cut(line, []byte(":"))
		if !ok {
			continue
		}
		kb, unit, err := memValue(rest)
		if err != nil {
			return MemInfo{}, fmt.Errorf("parse: /proc/meminfo %s: %w", bytes.TrimSpace(key), err)
		}
		if unit != "" && unit != "kB" {
			return MemInfo{}, fmt.Errorf("parse: /proc/meminfo %s unit %q", bytes.TrimSpace(key), unit)
		}
		size, err := kibToBytes(kb)
		if err != nil {
			return MemInfo{}, fmt.Errorf("parse: /proc/meminfo %s: %w", bytes.TrimSpace(key), err)
		}
		switch string(bytes.TrimSpace(key)) {
		case "MemTotal":
			info.Total = size
			hasTotal = true
		case "MemFree":
			info.Free = size
		case "MemAvailable":
			info.Available = size
			hasAvailable = true
		case "Buffers":
			info.Buffers = size
		case "Cached":
			info.Cached = size
		}
	}
	if !hasTotal {
		return MemInfo{}, fmt.Errorf("parse: /proc/meminfo has no MemTotal")
	}
	if !hasAvailable {
		avail, err := addTicks(info.Free, info.Buffers)
		if err != nil {
			return MemInfo{}, err
		}
		avail, err = addTicks(avail, info.Cached)
		if err != nil {
			return MemInfo{}, err
		}
		info.Available = avail
	}
	return info, nil
}

// ParseLoadavg parses the first three fields of /proc/loadavg.
func ParseLoadavg(in []byte) (Load, error) {
	lines, err := procLines(in, "/proc/loadavg")
	if err != nil {
		return Load{}, err
	}
	for _, line := range lines {
		if len(line) == 0 {
			continue
		}
		fields := bytes.Fields(line)
		if len(fields) < 3 {
			return Load{}, fmt.Errorf("parse: /proc/loadavg has %d fields", len(fields))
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
	return Load{}, fmt.Errorf("parse: /proc/loadavg is empty")
}

// ParseNetDev parses /proc/net/dev.
// Header lines are ignored. A data line with fewer than 16 counters, a
// repeated name, or a name that is not an interface token is an error.
func ParseNetDev(in []byte) ([]Iface, error) {
	lines, err := procLines(in, "/proc/net/dev")
	if err != nil {
		return nil, err
	}
	ifaces := make([]Iface, 0, len(lines))
	seen := make(map[string]struct{}, len(lines))
	for _, line := range lines {
		if len(line) == 0 || !bytes.Contains(line, []byte(":")) {
			continue
		}
		nameb, rest, ok := bytes.Cut(line, []byte(":"))
		if !ok {
			continue
		}
		name := string(bytes.TrimSpace(nameb))
		if err := ifaceName(name); err != nil {
			return nil, err
		}
		if _, ok := seen[name]; ok {
			return nil, fmt.Errorf("parse: /proc/net/dev duplicate %s", name)
		}
		seen[name] = struct{}{}
		fields := bytes.Fields(rest)
		if len(fields) < 16 {
			return nil, fmt.Errorf("parse: /proc/net/dev %s has %d fields", name, len(fields))
		}
		nums := make([]uint64, 16)
		for i := 0; i < 16; i++ {
			n, err := parseUint(fields[i])
			if err != nil {
				return nil, fmt.Errorf("parse: /proc/net/dev %s: %w", name, err)
			}
			nums[i] = n
		}
		ifaces = append(ifaces, Iface{
			Name:      name,
			RxBytes:   nums[0],
			RxPackets: nums[1],
			RxErrs:    nums[2],
			TxBytes:   nums[8],
			TxPackets: nums[9],
			TxErrs:    nums[10],
		})
	}
	return ifaces, nil
}

// ParseTemp parses a thermal zone temp file.
// The file is millidegrees Celsius. The result is degrees Celsius.
func ParseTemp(in []byte) (float64, error) {
	if err := limit(in); err != nil {
		return 0, err
	}
	text := strings.TrimSpace(string(in))
	if text == "" || strings.ContainsAny(text, "\n\r") {
		return 0, fmt.Errorf("parse: temp %q", trimErr(text))
	}
	milli, err := strconv.ParseInt(text, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("parse: temp %q", trimErr(text))
	}
	if milli > 1_000_000_000 || milli < -1_000_000_000 {
		return 0, fmt.Errorf("parse: temp %d", milli)
	}
	return float64(milli) / 1000, nil
}

func procLines(in []byte, what string) ([][]byte, error) {
	if err := limit(in); err != nil {
		return nil, err
	}
	lines := bytes.Split(in, []byte("\n"))
	if len(lines) > maxProcLines {
		return nil, fmt.Errorf("parse: %s has %d lines", what, len(lines))
	}
	for i, line := range lines {
		lines[i] = bytes.TrimRight(line, "\r")
	}
	return lines, nil
}

func parseCPU(fields [][]byte) (CPU, error) {
	if len(fields) < 4 {
		return CPU{}, fmt.Errorf("%d fields", len(fields))
	}
	nums := make([]uint64, 8)
	n := len(fields)
	if n > 8 {
		n = 8
	}
	for i := 0; i < n; i++ {
		v, err := parseUint(fields[i])
		if err != nil {
			return CPU{}, err
		}
		nums[i] = v
	}
	return CPU{
		User: nums[0], Nice: nums[1], System: nums[2], Idle: nums[3],
		IOWait: nums[4], IRQ: nums[5], SoftIRQ: nums[6], Steal: nums[7],
	}, nil
}

func cpuIndex(name string) bool {
	rest, ok := strings.CutPrefix(name, "cpu")
	if !ok || rest == "" {
		return false
	}
	for _, r := range rest {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

func parseUint(b []byte) (uint64, error) {
	if len(b) == 0 || len(b) > 20 {
		return 0, fmt.Errorf("integer %q", trimErr(string(b)))
	}
	n, err := strconv.ParseUint(string(b), 10, 64)
	if err != nil {
		return 0, fmt.Errorf("integer %q", trimErr(string(b)))
	}
	return n, nil
}

func addTicks(a, b uint64) (uint64, error) {
	sum := a + b
	if sum < a {
		return 0, fmt.Errorf("parse: counter overflow")
	}
	return sum, nil
}

func memValue(rest []byte) (uint64, string, error) {
	fields := bytes.Fields(rest)
	if len(fields) == 0 || len(fields) > 2 {
		return 0, "", fmt.Errorf("value %q", trimErr(string(rest)))
	}
	n, err := parseUint(fields[0])
	if err != nil {
		return 0, "", err
	}
	unit := ""
	if len(fields) == 2 {
		unit = string(fields[1])
	}
	return n, unit, nil
}

func kibToBytes(kb uint64) (uint64, error) {
	if kb > math.MaxUint64/1024 {
		return 0, fmt.Errorf("counter overflow")
	}
	return kb * 1024, nil
}

func parseLoad(b []byte) (float64, error) {
	if len(b) == 0 || len(b) > 32 {
		return 0, fmt.Errorf("parse: load %q", trimErr(string(b)))
	}
	v, err := strconv.ParseFloat(string(b), 64)
	if err != nil || math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
		return 0, fmt.Errorf("parse: load %q", trimErr(string(b)))
	}
	return v, nil
}

func ifaceName(name string) error {
	if name == "" || len(name) > maxIfaceName {
		return fmt.Errorf("parse: /proc/net/dev name %q", trimErr(name))
	}
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case r == '.' || r == '_' || r == '-' || r == '@':
		default:
			return fmt.Errorf("parse: /proc/net/dev name %q", trimErr(name))
		}
	}
	return nil
}

func trimErr(s string) string {
	if len(s) > 40 {
		return s[:40]
	}
	return s
}
