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
// CPUPercent is Win32_Processor.LoadPercentage. Memory totals are bytes.
// Net rates are octets per second from the formatted TCP/IP counters.
type CIM struct {
	CPUPercent float64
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
	cimCPU  = regexp.MustCompile(`^cpu\.load=(\d+(?:\.\d+)?)$`)
	cimMemT = regexp.MustCompile(`^mem\.total_kb=(\d+)$`)
	cimMemF = regexp.MustCompile(`^mem\.free_kb=(\d+)$`)
	cimDisk = regexp.MustCompile(`^disk\.id=(\S+) disk\.size=(\d+) disk\.free=(\d+)$`)
	cimNet  = regexp.MustCompile(`^net\.id=(.+) net\.in=(\d+) net\.out=(\d+)$`)
)

// ParseCIM parses the labeled Get-CimInstance text.
// cpu.load, mem.total_kb, and mem.free_kb are required. A line that matches
// none of the labels is an error, so a partial or corrupt command fails.
func ParseCIM(b []byte) (CIM, error) {
	if err := limit(b); err != nil {
		return CIM{}, err
	}
	var c CIM
	var sawCPU, sawTotal, sawFree bool
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 0, 64*1024), maxInput)
	for sc.Scan() {
		line := strings.TrimSpace(strings.TrimRight(sc.Text(), "\r"))
		if line == "" {
			continue
		}
		switch {
		case cimCPU.MatchString(line):
			m := cimCPU.FindStringSubmatch(line)
			v, err := strconv.ParseFloat(m[1], 64)
			if err != nil || v < 0 || v > 100 {
				return CIM{}, fmt.Errorf("parse: cim cpu %q", m[1])
			}
			c.CPUPercent = v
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
			size, err := cimUint(m[2])
			if err != nil {
				return CIM{}, err
			}
			free, err := cimUint(m[3])
			if err != nil {
				return CIM{}, err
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
			rx, err := cimUint(m[2])
			if err != nil {
				return CIM{}, err
			}
			tx, err := cimUint(m[3])
			if err != nil {
				return CIM{}, err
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
	if c.MemFree > c.MemTotal {
		return CIM{}, fmt.Errorf("parse: cim free memory exceeds total")
	}
	return c, nil
}

func cimUint(s string) (uint64, error) {
	v, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("parse: cim %q", s)
	}
	return v, nil
}
