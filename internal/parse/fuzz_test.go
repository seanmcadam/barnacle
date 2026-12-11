// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package parse

import (
	"path/filepath"
	"reflect"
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

func FuzzParseProcStat(f *testing.F) {
	addProcSeeds(f, "proc-stat*.input")
	f.Add([]byte("cpu  1 2 3 4\n"))
	f.Add([]byte(nil))
	f.Fuzz(func(t *testing.T, data []byte) {
		first, err1 := ParseProcStat(data)
		second, err2 := ParseProcStat(data)
		if (err1 == nil) != (err2 == nil) || !reflect.DeepEqual(first, second) {
			t.Fatalf("not deterministic: %+v %v then %+v %v", first, err1, second, err2)
		}
		if err1 != nil {
			return
		}
		if _, err := first.Aggregate.Total(); err != nil {
			t.Fatal(err)
		}
	})
}

func FuzzParseMemInfo(f *testing.F) {
	addProcSeeds(f, "meminfo*.input")
	f.Add([]byte("MemTotal: 1 kB\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		first, err1 := ParseMemInfo(data)
		second, err2 := ParseMemInfo(data)
		if (err1 == nil) != (err2 == nil) || first != second {
			t.Fatalf("not deterministic: %+v %v then %+v %v", first, err1, second, err2)
		}
		if err1 != nil {
			return
		}
		if first.Total == 0 && len(data) > 0 {
			// MemTotal of 0 is a legal file. Available may be larger when
			// the fallback sums other keys; that is still deterministic.
			return
		}
	})
}

func FuzzParseLoadavg(f *testing.F) {
	addProcSeeds(f, "loadavg*.input")
	f.Add([]byte("0 0 0 0/0 0\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		first, err1 := ParseLoadavg(data)
		second, err2 := ParseLoadavg(data)
		if (err1 == nil) != (err2 == nil) || first != second {
			t.Fatalf("not deterministic: %+v %v then %+v %v", first, err1, second, err2)
		}
		if err1 != nil {
			return
		}
		if first.One < 0 || first.Five < 0 || first.Fifteen < 0 {
			t.Fatalf("load %+v", first)
		}
	})
}

func FuzzParseNetDev(f *testing.F) {
	addProcSeeds(f, "netdev*.input")
	f.Add([]byte("lo: 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		first, err1 := ParseNetDev(data)
		second, err2 := ParseNetDev(data)
		if (err1 == nil) != (err2 == nil) || len(first) != len(second) {
			t.Fatalf("not deterministic: %v %v", err1, err2)
		}
		if err1 != nil {
			return
		}
		seen := map[string]struct{}{}
		for i, iface := range first {
			if iface != second[i] || iface.Name == "" {
				t.Fatalf("iface %+v", iface)
			}
			if _, ok := seen[iface.Name]; ok {
				t.Fatalf("duplicate %s", iface.Name)
			}
			seen[iface.Name] = struct{}{}
		}
	})
}

func FuzzParseTemp(f *testing.F) {
	addProcSeeds(f, "temp*.input")
	f.Add([]byte("0\n"))
	f.Add([]byte("-1000\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		first, err1 := ParseTemp(data)
		second, err2 := ParseTemp(data)
		if (err1 == nil) != (err2 == nil) || first != second {
			t.Fatalf("not deterministic: %v %v then %v %v", first, err1, second, err2)
		}
	})
}

func addProcSeeds(f *testing.F, pattern string) {
	matches, err := filepath.Glob(filepath.Join("testdata", pattern))
	if err != nil {
		f.Fatal(err)
	}
	if len(matches) == 0 {
		f.Fatalf("no seeds for %s", pattern)
	}
	for _, path := range matches {
		_, body, err := testutil.ReadInput(path)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(body)
	}
}
