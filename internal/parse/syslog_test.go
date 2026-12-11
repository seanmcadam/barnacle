// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package parse

import (
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/seanmcadam/barnacle/internal/testutil"
)

func TestSyslog3164Golden(t *testing.T) {
	t.Run("an RFC 3164 golden stores host, facility, severity, timestamp, and message", func(t *testing.T) {
		now := time.Date(2026, 12, 11, 16, 0, 0, 0, time.UTC)
		_, body, err := testutil.ReadInput(filepath.Join("testdata", "syslog-3164.input"))
		if err != nil {
			t.Fatal(err)
		}
		msg, err := ParseSyslog(body, now)
		if err != nil {
			t.Fatal(err)
		}
		if msg.Host != "mymachine" || msg.Facility != 4 || msg.Severity != 2 || msg.Version != 0 {
			t.Fatalf("header %+v", msg)
		}
		if !msg.Time.Equal(time.Date(2026, 10, 11, 22, 14, 15, 0, time.UTC)) {
			t.Fatalf("time %s", msg.Time)
		}
		if msg.Message != "su: 'su root' failed for lonvick on /dev/pts/8" {
			t.Fatalf("message %q", msg.Message)
		}
		testutil.Golden(t, filepath.Join("testdata", "syslog-3164.golden"), formatMessage(msg))
	})
}

func TestSyslog5424Golden(t *testing.T) {
	t.Run("an RFC 5424 golden stores the same fields", func(t *testing.T) {
		now := time.Date(2026, 12, 11, 16, 0, 0, 0, time.UTC)
		_, body, err := testutil.ReadInput(filepath.Join("testdata", "syslog-5424.input"))
		if err != nil {
			t.Fatal(err)
		}
		msg, err := ParseSyslog(body, now)
		if err != nil {
			t.Fatal(err)
		}
		if msg.Host != "mymachine.example.com" || msg.Facility != 4 || msg.Severity != 2 || msg.Version != 1 {
			t.Fatalf("header %+v", msg)
		}
		want := time.Date(2003, 10, 11, 22, 14, 15, 3_000_000, time.UTC)
		if !msg.Time.Equal(want) {
			t.Fatalf("time %s", msg.Time)
		}
		if msg.Message != "'su root' failed for lonvick on /dev/pts/8" {
			t.Fatalf("message %q", msg.Message)
		}
		testutil.Golden(t, filepath.Join("testdata", "syslog-5424.golden"), formatMessage(msg))
	})
}

func TestSyslogMalformed(t *testing.T) {
	now := time.Date(2026, 12, 11, 16, 0, 0, 0, time.UTC)
	cases := []string{
		"",
		"not syslog",
		"<>Oct 11 22:14:15 host msg",
		"<192>Oct 11 22:14:15 host msg",
		"<34>Oct 11 22:14:15",
		"<34>Not 11 22:14:15 host msg",
		"<34>1 not-a-time host app - - - msg",
		"<34>2 2003-10-11T22:14:15.003Z host app - - - msg",
		"<34>1 2003-10-11T22:14:15.003Z host app - - [unterminated",
	}
	for _, in := range cases {
		t.Run(in, func(t *testing.T) {
			if _, err := ParseSyslog([]byte(in), now); err == nil {
				t.Fatal("accepted malformed input")
			}
		})
	}
}

func TestSyslog5424NilAndStructuredData(t *testing.T) {
	now := time.Date(2026, 12, 11, 16, 0, 0, 0, time.UTC)
	in := `<165>1 - - evntslog - ID47 [exampleSDID@32473 iut="3" eventSource="Application" eventID="1011"] An application event`
	msg, err := ParseSyslog([]byte(in), now)
	if err != nil {
		t.Fatal(err)
	}
	if msg.Host != "" || !msg.Time.Equal(now) || msg.Facility != 20 || msg.Severity != 5 {
		t.Fatalf("%+v", msg)
	}
	if msg.Message != "An application event" {
		t.Fatalf("message %q", msg.Message)
	}
	bom := "<14>1 2003-08-24T05:14:15.000003-07:00 192.0.2.1 myproc 8710 - - \xef\xbb\xbfIt's time"
	msg, err = ParseSyslog([]byte(bom), now)
	if err != nil {
		t.Fatal(err)
	}
	if msg.Host != "192.0.2.1" || msg.Message != "It's time" || msg.Severity != 6 {
		t.Fatalf("%+v", msg)
	}
	if msg.Time.UTC().Format(time.RFC3339Nano) != "2003-08-24T12:14:15.000003Z" {
		t.Fatalf("time %s", msg.Time)
	}
}

func TestSyslog3164PreviousYear(t *testing.T) {
	now := time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)
	msg, err := ParseSyslog([]byte("<13>Dec 31 23:00:00 router hello\n"), now)
	if err != nil {
		t.Fatal(err)
	}
	if msg.Time.Year() != 2025 || msg.Host != "router" || msg.Message != "hello" {
		t.Fatalf("%+v", msg)
	}
}

func TestSyslogTooLarge(t *testing.T) {
	now := time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)
	buf := make([]byte, MaxSyslog+1)
	copy(buf, []byte("<13>Oct 11 22:14:15 host "))
	if _, err := ParseSyslog(buf, now); err == nil {
		t.Fatal("accepted an oversized message")
	}
}

func formatMessage(msg Message) []byte {
	return fmt.Appendf(nil, "version=%d\nhost=%s\nfacility=%d\nseverity=%d\ntimestamp=%s\nmessage=%s\n",
		msg.Version, msg.Host, msg.Facility, msg.Severity, msg.Time.Format(time.RFC3339Nano), msg.Message)
}
