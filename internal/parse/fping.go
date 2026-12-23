// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

// Package parse holds pure parsers. Collectors hand them bytes and store
// the values they return. fping is the M3 parser. /proc and thermal-zone
// text is the M6 host parser, reused by the SSH Linux collector. df,
// macOS, Windows CIM, smartctl JSON, syslog messages, and SNMP trap
// PDUs are parsed here too. SNMP counters are integers from the agent,
// not text. Device identity matches scan facts against fixed signatures.
package parse

import (
	"bytes"
	"fmt"
	"math"
	"strconv"
)

const (
	maxFpingLines  = 10000
	maxFpingTokens = 10000
	maxFpingTarget = 253
)

// Burst is one fping -C summary line.
// Loss is the percent of probes that did not answer, in [0, 100].
// Min, Avg, and Max are the reply RTTs in milliseconds. They are zero
// when Received is zero. Reachable is true when at least one reply arrived.
type Burst struct {
	Target    string
	Sent      int
	Received  int
	Loss      float64
	Min       float64
	Avg       float64
	Max       float64
	Reachable bool
}

// ParseFping parses the summary fping writes for -C.
// Each summary line is "target : rtt rtt ...", with "-" for a lost reply.
// Other lines (ICMP errors, name lookup failures) are ignored. A line that
// looks like a summary but has a bad RTT is an error, so a corrupt burst
// is not stored as a success.
func ParseFping(out []byte) ([]Burst, error) {
	if err := limit(out); err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return nil, nil
	}
	lines := bytes.Split(out, []byte("\n"))
	if len(lines) > maxFpingLines {
		return nil, fmt.Errorf("parse: fping output has %d lines", len(lines))
	}
	bursts := make([]Burst, 0, len(lines))
	for _, line := range lines {
		line = bytes.TrimRight(line, "\r")
		line = bytes.TrimLeft(line, " \t")
		if len(line) == 0 {
			continue
		}
		target, rest, ok := bytes.Cut(line, []byte(" : "))
		if !ok && bytes.HasSuffix(line, []byte(" :")) {
			target = line[:len(line)-2]
			rest = nil
			ok = true
		}
		if !ok {
			continue
		}
		burst, err := parseBurst(bytes.TrimSpace(target), rest)
		if err != nil {
			return nil, err
		}
		bursts = append(bursts, burst)
	}
	return bursts, nil
}

func parseBurst(target []byte, rest []byte) (Burst, error) {
	if len(target) == 0 || len(target) > maxFpingTarget || bytes.ContainsAny(target, " \t") {
		return Burst{}, fmt.Errorf("parse: fping target %q", target)
	}
	fields := bytes.Fields(rest)
	if len(fields) == 0 {
		return Burst{}, fmt.Errorf("parse: fping empty burst for %s", target)
	}
	if len(fields) > maxFpingTokens {
		return Burst{}, fmt.Errorf("parse: fping burst for %s has %d probes", target, len(fields))
	}
	b := Burst{Target: string(target), Sent: len(fields)}
	var sum float64
	for _, field := range fields {
		if bytes.Equal(field, []byte("-")) {
			continue
		}
		v, err := strconv.ParseFloat(string(field), 64)
		if err != nil || math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
			return Burst{}, fmt.Errorf("parse: fping rtt %q", field)
		}
		if b.Received == 0 || v < b.Min {
			b.Min = v
		}
		if v > b.Max {
			b.Max = v
		}
		sum += v
		b.Received++
	}
	if b.Received > 0 {
		b.Avg = sum / float64(b.Received)
		b.Reachable = true
	}
	b.Loss = float64(b.Sent-b.Received) / float64(b.Sent) * 100
	return b, nil
}
