// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package parse

import (
	"path/filepath"
	"testing"

	"github.com/seanmcadam/barnacle/internal/testutil"
)

func FuzzParseFping(f *testing.F) {
	matches, err := filepath.Glob(filepath.Join("testdata", "fping-*.input"))
	if err != nil {
		f.Fatal(err)
	}
	if len(matches) == 0 {
		f.Fatal("no fping seeds")
	}
	for _, path := range matches {
		_, body, err := testutil.ReadInput(path)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(body)
	}
	f.Add([]byte(nil))
	f.Add([]byte("not a summary\n"))
	f.Add([]byte("192.0.2.10 : -\n"))
	f.Add([]byte("192.0.2.10 : 1.00\n"))

	f.Fuzz(func(t *testing.T, data []byte) {
		first, err1 := ParseFping(data)
		second, err2 := ParseFping(data)
		if (err1 == nil) != (err2 == nil) {
			t.Fatalf("parse is not deterministic: %v then %v", err1, err2)
		}
		if err1 != nil {
			return
		}
		if len(first) != len(second) {
			t.Fatalf("bursts %d then %d", len(first), len(second))
		}
		for i := range first {
			if first[i] != second[i] {
				t.Fatalf("burst %d is not deterministic", i)
			}
			b := first[i]
			if b.Target == "" || b.Sent < 1 || b.Received < 0 || b.Received > b.Sent {
				t.Fatalf("burst %+v", b)
			}
			if b.Loss < 0 || b.Loss > 100 {
				t.Fatalf("loss %v", b.Loss)
			}
			if b.Reachable != (b.Received > 0) {
				t.Fatalf("reachable %+v", b)
			}
			if b.Received == 0 {
				if b.Min != 0 || b.Avg != 0 || b.Max != 0 {
					t.Fatalf("empty rtt %+v", b)
				}
				continue
			}
			if b.Min > b.Avg || b.Avg > b.Max || b.Min < 0 {
				t.Fatalf("rtt order %+v", b)
			}
		}
	})
}
