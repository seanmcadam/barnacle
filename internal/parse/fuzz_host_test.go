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

func addSeeds(f *testing.F, pattern string) {
	f.Helper()
	matches, err := filepath.Glob(filepath.Join("testdata", pattern))
	if err != nil {
		f.Fatal(err)
	}
	if len(matches) == 0 {
		f.Fatalf("no seeds %s", pattern)
	}
	for _, path := range matches {
		_, body, err := testutil.ReadInput(path)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(body)
	}
	f.Add([]byte(nil))
	f.Add([]byte("\n"))
}

func FuzzParseDF(f *testing.F) {
	// Prefix globs so a real-device capture named df-<host>.input is a seed.
	addSeeds(f, "df*.input")
	f.Fuzz(func(t *testing.T, data []byte) {
		a, err1 := ParseDF(data)
		b, err2 := ParseDF(data)
		if (err1 == nil) != (err2 == nil) || len(a) != len(b) {
			t.Fatalf("not deterministic")
		}
		for i := range a {
			if a[i] != b[i] || a[i].Mount == "" || a[i].BlockSize == 0 {
				t.Fatalf("%+v", a[i])
			}
		}
	})
}

func FuzzParseSysctl(f *testing.F) {
	addSeeds(f, "sysctl*.input")
	f.Fuzz(func(t *testing.T, data []byte) {
		a, err1 := ParseSysctl(data)
		b, err2 := ParseSysctl(data)
		if (err1 == nil) != (err2 == nil) || a != b {
			t.Fatalf("not deterministic")
		}
		if err1 == nil && (a.NCPU < 1 || a.MemBytes == 0 || a.PageBytes == 0) {
			t.Fatalf("%+v", a)
		}
	})
}

func FuzzParseVMStat(f *testing.F) {
	addSeeds(f, "vmstat*.input")
	f.Fuzz(func(t *testing.T, data []byte) {
		a, err1 := ParseVMStat(data)
		b, err2 := ParseVMStat(data)
		if (err1 == nil) != (err2 == nil) || a != b {
			t.Fatalf("not deterministic")
		}
		if err1 == nil && a.PageBytes == 0 {
			t.Fatalf("%+v", a)
		}
	})
}

func FuzzParseNetstatIB(f *testing.F) {
	addSeeds(f, "netstat*.input")
	f.Fuzz(func(t *testing.T, data []byte) {
		a, err1 := ParseNetstatIB(data)
		b, err2 := ParseNetstatIB(data)
		if (err1 == nil) != (err2 == nil) || len(a) != len(b) {
			t.Fatalf("not deterministic")
		}
		for i := range a {
			if a[i] != b[i] || a[i].Name == "" {
				t.Fatalf("%+v", a[i])
			}
		}
	})
}

func FuzzParseCIM(f *testing.F) {
	addSeeds(f, "cim*.input")
	f.Fuzz(func(t *testing.T, data []byte) {
		a, err1 := ParseCIM(data)
		b, err2 := ParseCIM(data)
		if (err1 == nil) != (err2 == nil) {
			t.Fatalf("not deterministic")
		}
		if err1 != nil {
			return
		}
		if a.CPUPercent != b.CPUPercent || a.CPUKnown != b.CPUKnown || a.MemTotal != b.MemTotal || len(a.Disks) != len(b.Disks) {
			t.Fatalf("not deterministic")
		}
		if a.CPUPercent < 0 || a.CPUPercent > 100 || (!a.CPUKnown && a.CPUPercent != 0) || a.MemFree > a.MemTotal {
			t.Fatalf("%+v", a)
		}
	})
}

func FuzzParseSmartctl(f *testing.F) {
	addSeeds(f, "smart-*.input")
	f.Fuzz(func(t *testing.T, data []byte) {
		a, err1 := ParseSmartctl(data)
		b, err2 := ParseSmartctl(data)
		if (err1 == nil) != (err2 == nil) || a != b {
			t.Fatalf("not deterministic")
		}
		if err1 != nil {
			return
		}
		if a.Skipped != "" && a.Skipped != "standby" && a.Skipped != "sleep" {
			t.Fatalf("skipped %q", a.Skipped)
		}
		if a.Skipped != "" && a.HealthKnown {
			t.Fatalf("skipped disk has health")
		}
	})
}

func FuzzParseSmartVersion(f *testing.F) {
	addSeeds(f, "smart-version.input")
	f.Add([]byte("smartctl 7.4\n"))
	f.Add([]byte(`{"smartctl":{"version":[7,2]}}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		a1, b1, err1 := ParseSmartVersion(data)
		a2, b2, err2 := ParseSmartVersion(data)
		if (err1 == nil) != (err2 == nil) || a1 != a2 || b1 != b2 {
			t.Fatalf("not deterministic")
		}
		if err1 == nil && a1 < 0 {
			t.Fatalf("%d.%d", a1, b1)
		}
	})
}

func FuzzParseSmartScan(f *testing.F) {
	addSeeds(f, "smart-scan.input")
	f.Fuzz(func(t *testing.T, data []byte) {
		a, err1 := ParseSmartScan(data)
		b, err2 := ParseSmartScan(data)
		if (err1 == nil) != (err2 == nil) || len(a) != len(b) {
			t.Fatalf("not deterministic")
		}
		for i := range a {
			if a[i] != b[i] || a[i].Name == "" {
				t.Fatalf("%+v", a[i])
			}
		}
	})
}
