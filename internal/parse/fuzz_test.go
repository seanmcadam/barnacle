// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package parse

import (
	"encoding/hex"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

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

func FuzzParseSyslog(f *testing.F) {
	addTextSeeds(f, "syslog-*.input")
	now := time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)
	f.Add([]byte("<34>Oct 11 22:14:15 host msg"))
	f.Add([]byte("<34>1 2003-10-11T22:14:15.003Z host app - - - msg"))
	f.Add([]byte(nil))
	f.Fuzz(func(t *testing.T, data []byte) {
		first, err1 := ParseSyslog(data, now)
		second, err2 := ParseSyslog(data, now)
		if (err1 == nil) != (err2 == nil) || first != second {
			t.Fatalf("not deterministic: %+v %v then %+v %v", first, err1, second, err2)
		}
		if err1 != nil {
			return
		}
		if first.Facility < 0 || first.Facility > 23 || first.Severity < 0 || first.Severity > 7 {
			t.Fatalf("%+v", first)
		}
		if first.Version != 0 && first.Version != 1 {
			t.Fatalf("version %d", first.Version)
		}
	})
}

func FuzzParseTrap(f *testing.F) {
	matches, err := filepath.Glob(filepath.Join("testdata", "trap-*.input"))
	if err != nil {
		f.Fatal(err)
	}
	if len(matches) == 0 {
		f.Fatal("no trap seeds")
	}
	for _, path := range matches {
		_, body, err := testutil.ReadInput(path)
		if err != nil {
			f.Fatal(err)
		}
		raw, err := hex.DecodeString(strings.TrimSpace(string(body)))
		if err != nil {
			f.Fatal(err)
		}
		f.Add(raw)
	}
	f.Add([]byte(nil))
	f.Add([]byte{0x30, 0x03, 0x02, 0x01, 0x01})
	f.Fuzz(func(t *testing.T, data []byte) {
		first, err1 := ParseTrap(data, Security{})
		second, err2 := ParseTrap(data, Security{})
		if (err1 == nil) != (err2 == nil) || !reflect.DeepEqual(first, second) {
			t.Fatalf("not deterministic: %v %v", err1, err2)
		}
		if err1 != nil {
			return
		}
		if first.OID == "" && first.Name != "" {
			t.Fatalf("name without oid %+v", first)
		}
		if _, ok := StandardName(first.OID); ok && first.Name == "" {
			t.Fatalf("unnamed standard %+v", first)
		}
	})
}

func addTextSeeds(f *testing.F, pattern string) {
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

func FuzzIdentifyDevice(f *testing.F) {
	matches, err := filepath.Glob(filepath.Join("testdata", "identity-*.input"))
	if err != nil {
		f.Fatal(err)
	}
	if len(matches) == 0 {
		f.Fatal("no identity seeds")
	}
	for _, path := range matches {
		_, body, err := testutil.ReadInput(path)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(body)
	}
	f.Add([]byte("lab device\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		facts := IdentityFacts{SysDescr: string(data), SysObjectID: string(data), SSHBanner: string(data)}
		first := IdentifyDevice(facts)
		second := IdentifyDevice(facts)
		if first != second {
			t.Fatalf("identify is not deterministic: %+v then %+v", first, second)
		}
	})
}

// goldenSeedPatterns are the testdata globs the Fuzz functions pass to
// f.Add. A new *.input file has to match one of them so `go test` runs
// that seed. Prefixes (df*.input, not df.input) keep a later real-device
// capture in the corpus.
var goldenSeedPatterns = []string{
	"fping-*.input",
	"proc-stat*.input",
	"meminfo*.input",
	"loadavg*.input",
	"netdev*.input",
	"temp*.input",
	"syslog-*.input",
	"trap-*.input",
	"df*.input",
	"sysctl*.input",
	"vmstat*.input",
	"netstat*.input",
	"cim*.input",
	"smart-*.input",
	"identity-*.input",
}

func TestGoldenInputsAreFuzzSeeds(t *testing.T) {
	matches, err := filepath.Glob(filepath.Join("testdata", "*.input"))
	if err != nil {
		t.Fatal(err)
	}
	if len(matches) == 0 {
		t.Fatal("no golden inputs")
	}
	for _, path := range matches {
		base := filepath.Base(path)
		ok := false
		for _, pattern := range goldenSeedPatterns {
			matched, err := filepath.Match(pattern, base)
			if err != nil {
				t.Fatal(err)
			}
			if matched {
				ok = true
				break
			}
		}
		if !ok {
			t.Errorf("%s is not a fuzz seed", base)
		}
	}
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
