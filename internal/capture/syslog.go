// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package capture

import (
	"fmt"
	"html"
	"strings"
	"time"
)

// SyslogFromLogsHTML rebuilds one RFC 5424 line from the newest row of
// Barnacle's logs page. That row is a message the process already stored,
// which is how a `logger` send to the running server becomes a golden file.
func SyslogFromLogsHTML(page []byte) ([]byte, error) {
	s := string(page)
	i := strings.Index(s, `id="syslog"`)
	if i < 0 {
		return nil, fmt.Errorf("capture: logs page has no syslog table")
	}
	rest := s[i:]
	if j := strings.Index(rest, "<tbody>"); j >= 0 {
		rest = rest[j:]
	}
	rowStart := strings.Index(rest, "<tr>")
	if rowStart < 0 {
		return nil, fmt.Errorf("capture: logs page has no syslog row")
	}
	row := rest[rowStart:]
	rowEnd := strings.Index(row, "</tr>")
	if rowEnd < 0 {
		return nil, fmt.Errorf("capture: logs page has a truncated syslog row")
	}
	row = row[:rowEnd]
	if strings.Contains(row, "colspan") {
		return nil, fmt.Errorf("capture: Barnacle has no syslog message yet; send one with logger")
	}
	cells := tableCells(row)
	if len(cells) < 5 {
		return nil, fmt.Errorf("capture: syslog row has %d cells", len(cells))
	}
	host := strings.TrimSpace(cells[1])
	fac, ok := facilityNumber(cells[2])
	if !ok {
		return nil, fmt.Errorf("capture: syslog facility %q", cells[2])
	}
	sev, ok := severityNumber(cells[3])
	if !ok {
		return nil, fmt.Errorf("capture: syslog severity %q", cells[3])
	}
	msg := strings.Join(strings.Fields(cells[4]), " ")
	if msg == "" {
		return nil, fmt.Errorf("capture: syslog message is empty")
	}
	if host == "" {
		host = "-"
	}
	pri := fac*8 + sev
	stamp, err := syslogStamp(cells[0])
	if err != nil {
		return nil, err
	}
	return []byte(fmt.Sprintf("<%d>1 %s %s - - - - %s", pri, stamp, host, msg)), nil
}

// syslogStamp turns the logs-page clock into an RFC 5424 timestamp.
// The page format has no zone, so the rebuilt stamp is UTC. Capture
// goldens stay stable because the stamp comes from the stored row.
func syslogStamp(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	for _, layout := range []string{
		time.RFC3339Nano,
		time.RFC3339,
		"2006 01 02 (Mon) 15:04:05",
		"2006 01 02 (Mon) 3:04:05 PM",
	} {
		when, err := time.Parse(layout, raw)
		if err == nil {
			return when.UTC().Format(time.RFC3339), nil
		}
	}
	return "", fmt.Errorf("capture: syslog time %q", raw)
}

func tableCells(row string) []string {
	var cells []string
	rest := row
	for {
		start := strings.Index(rest, "<td>")
		if start < 0 {
			return cells
		}
		rest = rest[start+len("<td>"):]
		end := strings.Index(rest, "</td>")
		if end < 0 {
			return cells
		}
		cells = append(cells, html.UnescapeString(rest[:end]))
		rest = rest[end+len("</td>"):]
	}
}

func facilityNumber(name string) (int, bool) {
	names := []string{
		"kern", "user", "mail", "daemon", "auth", "syslog", "lpr", "news",
		"uucp", "cron", "authpriv", "ftp", "ntp", "audit", "alert", "clock",
		"local0", "local1", "local2", "local3", "local4", "local5", "local6", "local7",
	}
	for i, n := range names {
		if n == name {
			return i, true
		}
	}
	return 0, false
}

func severityNumber(name string) (int, bool) {
	names := []string{"emerg", "alert", "crit", "err", "warning", "notice", "info", "debug"}
	for i, n := range names {
		if n == name {
			return i, true
		}
	}
	return 0, false
}
