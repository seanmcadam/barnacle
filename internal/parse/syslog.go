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
	"strconv"
	"time"
)

const (
	// MaxSyslog is the largest message the parser accepts.
	// RFC 5424 recommends 2048 octets. Receivers also refuse a larger frame.
	MaxSyslog = 64 * 1024
)

// Message is one parsed syslog event.
// Version is 0 for RFC 3164 and 1 for RFC 5424. Facility and Severity are
// the numeric PRI codes. Host is empty when RFC 5424 uses the NILVALUE.
// Message is the MSG field. RFC 3164 has no separate tag, so the tag stays
// in Message. RFC 5424 structured data is not stored.
type Message struct {
	Time     time.Time
	Host     string
	Facility int
	Severity int
	Message  string
	Version  int
}

// ParseSyslog parses one RFC 3164 or RFC 5424 message.
// now supplies the year and the zone for an RFC 3164 timestamp, which has
// neither, and it is the timestamp when RFC 5424 uses NILVALUE. A 3164
// timestamp more than 24 hours ahead of now is treated as the previous year.
func ParseSyslog(b []byte, now time.Time) (Message, error) {
	if len(b) == 0 {
		return Message{}, fmt.Errorf("parse: syslog: empty")
	}
	if len(b) > MaxSyslog {
		return Message{}, fmt.Errorf("parse: syslog: %d bytes", len(b))
	}
	b = bytes.TrimRight(b, "\x00\r\n")
	if len(b) == 0 {
		return Message{}, fmt.Errorf("parse: syslog: empty")
	}
	fac, sev, rest, err := parsePRI(b)
	if err != nil {
		return Message{}, err
	}
	msg := Message{Facility: fac, Severity: sev}
	if len(rest) > 0 && rest[0] >= '0' && rest[0] <= '9' {
		return parse5424(msg, rest, now)
	}
	return parse3164(msg, rest, now)
}

func parsePRI(b []byte) (facility, severity int, rest []byte, err error) {
	if len(b) < 3 || b[0] != '<' {
		return 0, 0, nil, fmt.Errorf("parse: syslog: missing PRI")
	}
	n := 0
	digits := 0
	i := 1
	for i < len(b) && b[i] >= '0' && b[i] <= '9' {
		n = n*10 + int(b[i]-'0')
		i++
		digits++
		if digits > 3 || n > 191 {
			return 0, 0, nil, fmt.Errorf("parse: syslog: PRI")
		}
	}
	if digits == 0 || i >= len(b) || b[i] != '>' {
		return 0, 0, nil, fmt.Errorf("parse: syslog: PRI")
	}
	return n / 8, n % 8, b[i+1:], nil
}

func parse3164(msg Message, rest []byte, now time.Time) (Message, error) {
	ts, n, err := parseBSDTime(rest, now)
	if err != nil {
		return Message{}, err
	}
	rest = rest[n:]
	if len(rest) == 0 || rest[0] != ' ' {
		return Message{}, fmt.Errorf("parse: syslog: 3164 header")
	}
	rest = rest[1:]
	host, rest, ok := cutToken(rest)
	if !ok || host == "" || len(host) > 255 {
		return Message{}, fmt.Errorf("parse: syslog: 3164 host")
	}
	msg.Version = 0
	msg.Time = ts
	msg.Host = host
	if len(rest) > 0 && rest[0] == ' ' {
		rest = rest[1:]
	}
	msg.Message = string(rest)
	return msg, nil
}

func parseBSDTime(b []byte, now time.Time) (time.Time, int, error) {
	if len(b) < 15 || b[3] != ' ' || b[6] != ' ' || b[9] != ':' || b[12] != ':' {
		return time.Time{}, 0, fmt.Errorf("parse: syslog: 3164 time")
	}
	month, ok := bsdMonth(string(b[0:3]))
	if !ok {
		return time.Time{}, 0, fmt.Errorf("parse: syslog: 3164 month")
	}
	day, err := strconv.Atoi(string(bytes.TrimSpace(b[4:6])))
	if err != nil || day < 1 || day > 31 {
		return time.Time{}, 0, fmt.Errorf("parse: syslog: 3164 day")
	}
	hour, err := strconv.Atoi(string(b[7:9]))
	if err != nil || hour > 23 {
		return time.Time{}, 0, fmt.Errorf("parse: syslog: 3164 hour")
	}
	min, err := strconv.Atoi(string(b[10:12]))
	if err != nil || min > 59 {
		return time.Time{}, 0, fmt.Errorf("parse: syslog: 3164 minute")
	}
	sec, err := strconv.Atoi(string(b[13:15]))
	if err != nil || sec > 60 {
		return time.Time{}, 0, fmt.Errorf("parse: syslog: 3164 second")
	}
	loc := now.Location()
	if loc == nil {
		loc = time.UTC
	}
	year := now.Year()
	ts := time.Date(year, month, day, hour, min, sec, 0, loc)
	if ts.After(now.Add(24 * time.Hour)) {
		ts = time.Date(year-1, month, day, hour, min, sec, 0, loc)
	}
	return ts, 15, nil
}

func bsdMonth(s string) (time.Month, bool) {
	switch s {
	case "Jan":
		return time.January, true
	case "Feb":
		return time.February, true
	case "Mar":
		return time.March, true
	case "Apr":
		return time.April, true
	case "May":
		return time.May, true
	case "Jun":
		return time.June, true
	case "Jul":
		return time.July, true
	case "Aug":
		return time.August, true
	case "Sep":
		return time.September, true
	case "Oct":
		return time.October, true
	case "Nov":
		return time.November, true
	case "Dec":
		return time.December, true
	default:
		return 0, false
	}
}

func parse5424(msg Message, rest []byte, now time.Time) (Message, error) {
	verText, rest, ok := cutToken(rest)
	if !ok || verText != "1" {
		return Message{}, fmt.Errorf("parse: syslog: 5424 version")
	}
	if len(rest) == 0 || rest[0] != ' ' {
		return Message{}, fmt.Errorf("parse: syslog: 5424 header")
	}
	rest = rest[1:]
	stamp, rest, ok := cutToken(rest)
	if !ok {
		return Message{}, fmt.Errorf("parse: syslog: 5424 time")
	}
	ts, err := parse5424Time(stamp, now)
	if err != nil {
		return Message{}, err
	}
	host, app, proc, id, rest, err := header5424(rest)
	if err != nil {
		return Message{}, err
	}
	_ = app
	_ = proc
	_ = id
	rest, err = skipStructuredData(rest)
	if err != nil {
		return Message{}, err
	}
	if len(rest) > 0 && rest[0] == ' ' {
		rest = rest[1:]
	}
	if bytes.HasPrefix(rest, []byte{0xEF, 0xBB, 0xBF}) {
		rest = rest[3:]
	}
	msg.Version = 1
	msg.Time = ts
	msg.Host = nilHost(host)
	msg.Message = string(rest)
	return msg, nil
}

func parse5424Time(stamp string, now time.Time) (time.Time, error) {
	if stamp == "-" {
		if now.IsZero() {
			return time.Time{}, fmt.Errorf("parse: syslog: 5424 time")
		}
		return now, nil
	}
	ts, err := time.Parse(time.RFC3339Nano, stamp)
	if err != nil {
		return time.Time{}, fmt.Errorf("parse: syslog: 5424 time")
	}
	return ts, nil
}

func header5424(rest []byte) (host, app, proc, id string, next []byte, err error) {
	fields := make([]string, 4)
	for i := range fields {
		if len(rest) == 0 || rest[0] != ' ' {
			return "", "", "", "", nil, fmt.Errorf("parse: syslog: 5424 header")
		}
		rest = rest[1:]
		var ok bool
		fields[i], rest, ok = cutToken(rest)
		if !ok || fields[i] == "" || len(fields[i]) > 255 {
			return "", "", "", "", nil, fmt.Errorf("parse: syslog: 5424 header")
		}
	}
	return fields[0], fields[1], fields[2], fields[3], rest, nil
}

func nilHost(host string) string {
	if host == "-" {
		return ""
	}
	return host
}

func skipStructuredData(b []byte) ([]byte, error) {
	if len(b) == 0 || b[0] != ' ' {
		return nil, fmt.Errorf("parse: syslog: 5424 structured data")
	}
	b = b[1:]
	if len(b) == 0 {
		return nil, fmt.Errorf("parse: syslog: 5424 structured data")
	}
	if b[0] == '-' {
		return b[1:], nil
	}
	if b[0] != '[' {
		return nil, fmt.Errorf("parse: syslog: 5424 structured data")
	}
	for len(b) > 0 && b[0] == '[' {
		var err error
		b, err = skipSDElement(b)
		if err != nil {
			return nil, err
		}
	}
	return b, nil
}

func skipSDElement(b []byte) ([]byte, error) {
	if len(b) == 0 || b[0] != '[' {
		return nil, fmt.Errorf("parse: syslog: 5424 structured data")
	}
	i := 1
	for i < len(b) && b[i] != ' ' && b[i] != ']' {
		if b[i] < 0x21 || b[i] == '=' || b[i] == '"' || b[i] == '\\' {
			return nil, fmt.Errorf("parse: syslog: 5424 structured data")
		}
		i++
	}
	if i == 1 {
		return nil, fmt.Errorf("parse: syslog: 5424 structured data")
	}
	for i < len(b) && b[i] == ' ' {
		var err error
		i, err = skipParam(b, i)
		if err != nil {
			return nil, err
		}
	}
	if i >= len(b) || b[i] != ']' {
		return nil, fmt.Errorf("parse: syslog: 5424 structured data")
	}
	return b[i+1:], nil
}

func skipParam(b []byte, i int) (int, error) {
	if i >= len(b) || b[i] != ' ' {
		return 0, fmt.Errorf("parse: syslog: 5424 param")
	}
	i++
	start := i
	for i < len(b) && b[i] != '=' {
		if b[i] < 0x21 || b[i] == ']' || b[i] == '"' || b[i] == '\\' {
			return 0, fmt.Errorf("parse: syslog: 5424 param")
		}
		i++
	}
	if i == start || i >= len(b) || b[i] != '=' {
		return 0, fmt.Errorf("parse: syslog: 5424 param")
	}
	i++
	if i >= len(b) || b[i] != '"' {
		return 0, fmt.Errorf("parse: syslog: 5424 param")
	}
	i++
	for i < len(b) {
		switch b[i] {
		case '\\':
			if i+1 >= len(b) {
				return 0, fmt.Errorf("parse: syslog: 5424 param")
			}
			i += 2
		case '"':
			return i + 1, nil
		default:
			i++
		}
	}
	return 0, fmt.Errorf("parse: syslog: 5424 param")
}

func cutToken(b []byte) (string, []byte, bool) {
	if len(b) == 0 || b[0] == ' ' {
		return "", b, false
	}
	i := 0
	for i < len(b) && b[i] != ' ' {
		i++
	}
	return string(b[:i]), b[i:], true
}
