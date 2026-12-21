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

// CIM is the text Barnacle asks Get-CimInstance to print.
// CPUPercent is the average of the numeric Win32_Processor LoadPercentage
// readings. CPUKnown is false when every reading was null, so a missing
// load is not stored as zero. Memory totals are bytes. Net rates are
// octets per second from the formatted TCP/IP counters.
type CIM struct {
	CPUPercent float64
	CPUKnown   bool
	MemTotal   uint64
	MemFree    uint64
	Disks      []CIMDisk
	Nets       []CIMNet
}

// CIMDisk is one Win32_LogicalDisk.
type CIMDisk struct {
	ID   string
	Size uint64
	Free uint64
}

// CIMNet is one formatted network interface.
type CIMNet struct {
	Name     string
	RxPerSec uint64
	TxPerSec uint64
}

var (
	cimMemT = regexp.MustCompile(`^mem\.total_kb=(\d+)$`)
	cimMemF = regexp.MustCompile(`^mem\.free_kb=(\d+)$`)
	cimDisk = regexp.MustCompile(`^disk\.id=(\S+) disk\.size=([^ ]*) disk\.free=([^ ]*)$`)
	cimNet  = regexp.MustCompile(`^net\.id=(.+) net\.in=([^ ]*) net\.out=([^ ]*)$`)
)

// ParseCIM parses the labeled Get-CimInstance text.
// A cpu.load line is required. A null LoadPercentage is `cpu.load=` or
// `cpu.load=null` and does not fail the parse. Several processors, on one
// line or on several lines, are averaged. mem.total_kb and mem.free_kb are
// required. An empty or null disk or NIC counter skips that row and keeps
// the rest of the poll. A line that matches none of the labels is an
// error, so a partial or corrupt command fails.
func ParseCIM(b []byte) (CIM, error) {
	if err := limit(b); err != nil {
		return CIM{}, err
	}
	var c CIM
	var sawCPU, sawTotal, sawFree bool
	var cpuSum float64
	var cpuN int
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 0, 64*1024), maxInput)
	for sc.Scan() {
		line := strings.TrimSpace(strings.TrimRight(sc.Text(), "\r"))
		if line == "" {
			continue
		}
		switch {
		case strings.HasPrefix(line, "cpu.load="):
			sum, n, err := cimLoad(strings.TrimPrefix(line, "cpu.load="))
			if err != nil {
				return CIM{}, err
			}
			cpuSum += sum
			cpuN += n
			sawCPU = true
		case cimMemT.MatchString(line):
			v, err := cimUint(cimMemT.FindStringSubmatch(line)[1])
			if err != nil {
				return CIM{}, err
			}
			c.MemTotal = v * 1024
			sawTotal = true
		case cimMemF.MatchString(line):
			v, err := cimUint(cimMemF.FindStringSubmatch(line)[1])
			if err != nil {
				return CIM{}, err
			}
			c.MemFree = v * 1024
			sawFree = true
		case cimDisk.MatchString(line):
			m := cimDisk.FindStringSubmatch(line)
			size, sizeOK, err := cimOptionalUint(m[2])
			if err != nil {
				return CIM{}, err
			}
			free, freeOK, err := cimOptionalUint(m[3])
			if err != nil {
				return CIM{}, err
			}
			if !sizeOK || !freeOK {
				continue
			}
			if free > size {
				return CIM{}, fmt.Errorf("parse: cim disk %s free exceeds size", m[1])
			}
			c.Disks = append(c.Disks, CIMDisk{ID: m[1], Size: size, Free: free})
		case cimNet.MatchString(line):
			m := cimNet.FindStringSubmatch(line)
			name := strings.TrimSpace(m[1])
			if name == "" {
				return CIM{}, fmt.Errorf("parse: cim net name")
			}
			rx, rxOK, err := cimOptionalUint(m[2])
			if err != nil {
				return CIM{}, err
			}
			tx, txOK, err := cimOptionalUint(m[3])
			if err != nil {
				return CIM{}, err
			}
			if !rxOK || !txOK {
				continue
			}
			c.Nets = append(c.Nets, CIMNet{Name: name, RxPerSec: rx, TxPerSec: tx})
		default:
			return CIM{}, fmt.Errorf("parse: cim %q", trim([]byte(line)))
		}
	}
	if err := sc.Err(); err != nil {
		return CIM{}, fmt.Errorf("parse: cim: %w", err)
	}
	if !sawCPU || !sawTotal || !sawFree {
		return CIM{}, fmt.Errorf("parse: cim missing cpu or memory")
	}
	if cpuN > 0 {
		c.CPUPercent = cpuSum / float64(cpuN)
		c.CPUKnown = true
	}
	if c.MemFree > c.MemTotal {
		return CIM{}, fmt.Errorf("parse: cim free memory exceeds total")
	}
	return c, nil
}

// cimLoad reads the text after "cpu.load=".
// An empty value or the word null is a processor with no LoadPercentage.
// Numbers separated by spaces or commas are several processors. A value
// outside 0..100 is an error.
func cimLoad(rest string) (float64, int, error) {
	rest = strings.TrimSpace(rest)
	if rest == "" || strings.EqualFold(rest, "null") {
		return 0, 0, nil
	}
	parts := strings.FieldsFunc(rest, func(r rune) bool {
		return r == ',' || r == ';' || r == ' ' || r == '\t'
	})
	if len(parts) == 0 {
		return 0, 0, nil
	}
	var sum float64
	for _, part := range parts {
		v, err := strconv.ParseFloat(part, 64)
		if err != nil || v < 0 || v > 100 {
			return 0, 0, fmt.Errorf("parse: cim cpu %q", part)
		}
		sum += v
	}
	return sum, len(parts), nil
}

func cimUint(s string) (uint64, error) {
	v, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("parse: cim %q", s)
	}
	return v, nil
}

// cimOptionalUint reads a CIM counter. An empty field or the word null is
// a missing reading, which skips that disk or NIC and keeps the poll.
func cimOptionalUint(s string) (uint64, bool, error) {
	if s == "" || strings.EqualFold(s, "null") {
		return 0, false, nil
	}
	v, err := cimUint(s)
	if err != nil {
		return 0, false, err
	}
	return v, true, nil
}
