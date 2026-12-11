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
	"strconv"
	"strings"
	"testing"

	"github.com/seanmcadam/barnacle/internal/testutil"
)

func TestFpingBurstGolden(t *testing.T) {
	t.Run("a -C burst golden yields min, avg, max, and loss", func(t *testing.T) {
		_, body, err := testutil.ReadInput(filepath.Join("testdata", "fping-burst.input"))
		if err != nil {
			t.Fatal(err)
		}
		bursts, err := ParseFping(body)
		if err != nil {
			t.Fatal(err)
		}
		if len(bursts) != 6 {
			t.Fatalf("bursts = %d", len(bursts))
		}
		testutil.Golden(t, filepath.Join("testdata", "fping-burst.golden"), formatBursts(bursts))

		full := bursts[0]
		if full.Target != "192.0.2.10" || full.Sent != 5 || full.Received != 5 || full.Loss != 0 {
			t.Fatalf("full = %+v", full)
		}
		if full.Min != 10 || full.Avg != 30 || full.Max != 50 || !full.Reachable {
			t.Fatalf("full rtt = %+v", full)
		}
		partial := bursts[1]
		if partial.Target != "192.0.2.11" || partial.Received != 3 || partial.Loss != 40 {
			t.Fatalf("partial = %+v", partial)
		}
		if partial.Min != 10 || partial.Avg != 30 || partial.Max != 50 || !partial.Reachable {
			t.Fatalf("partial rtt = %+v", partial)
		}
		lost := bursts[2]
		if lost.Received != 0 || lost.Loss != 100 || lost.Reachable || lost.Min != 0 || lost.Avg != 0 || lost.Max != 0 {
			t.Fatalf("lost = %+v", lost)
		}
		v6 := bursts[3]
		if v6.Target != "2001:db8::10" || v6.Min != 1.5 || v6.Avg != 2 || v6.Max != 2.5 || v6.Loss != 0 {
			t.Fatalf("v6 = %+v", v6)
		}
		host := bursts[4]
		if host.Target != "router.example" || host.Sent != 2 || host.Received != 1 || host.Loss != 50 {
			t.Fatalf("host = %+v", host)
		}
		one := bursts[5]
		if one.Target != "192.0.2.1" || one.Sent != 1 || one.Received != 0 || one.Loss != 100 || one.Reachable {
			t.Fatalf("one = %+v", one)
		}
	})
}

func TestParseFpingRejects(t *testing.T) {
	cases := []struct {
		name string
		in   string
	}{
		{name: "bad rtt", in: "192.0.2.10 : 1.00 nope\n"},
		{name: "negative", in: "192.0.2.10 : -1.00\n"},
		{name: "empty burst", in: "192.0.2.10 : \n"},
		{name: "nan", in: "192.0.2.10 : NaN\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseFping([]byte(tc.in)); err == nil {
				t.Fatal("expected an error")
			}
		})
	}
	bursts, err := ParseFping(nil)
	if err != nil || bursts != nil {
		t.Fatalf("empty = %v %v", bursts, err)
	}
	bursts, err = ParseFping([]byte("not a summary\n"))
	if err != nil || len(bursts) != 0 {
		t.Fatalf("ignored = %v %v", bursts, err)
	}
}

func formatBursts(bursts []Burst) []byte {
	lines := make([]string, 0, len(bursts))
	for _, b := range bursts {
		lines = append(lines, fmt.Sprintf("target=%s sent=%d received=%d loss=%s min=%s avg=%s max=%s reachable=%t",
			b.Target, b.Sent, b.Received,
			strconv.FormatFloat(b.Loss, 'f', -1, 64),
			strconv.FormatFloat(b.Min, 'f', -1, 64),
			strconv.FormatFloat(b.Avg, 'f', -1, 64),
			strconv.FormatFloat(b.Max, 'f', -1, 64),
			b.Reachable))
	}
	if len(lines) == 0 {
		return nil
	}
	return []byte(strings.Join(lines, "\n") + "\n")
}
