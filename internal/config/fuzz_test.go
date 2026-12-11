// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package config

import (
	"bytes"
	"path/filepath"
	"testing"

	"github.com/seanmcadam/barnacle/internal/testutil"
)

func FuzzParseMountInfo(f *testing.F) {
	matches, err := filepath.Glob(filepath.Join("testdata", "*.input"))
	if err != nil {
		f.Fatal(err)
	}
	if len(matches) == 0 {
		f.Fatal("no mountinfo seeds")
	}
	for _, path := range matches {
		_, body, err := testutil.ReadInput(path)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(body)
	}
	f.Add([]byte("not a mount\n"))
	f.Add([]byte(nil))

	f.Fuzz(func(t *testing.T, data []byte) {
		mounts, err := ParseMountInfo(data)
		if err != nil {
			return
		}
		again, err := ParseMountInfo(data)
		if err != nil {
			t.Fatalf("parse succeeded then failed: %v", err)
		}
		if len(mounts) != len(again) {
			t.Fatalf("parse is not deterministic: %d then %d", len(mounts), len(again))
		}
		lines := 0
		for _, line := range bytes.Split(data, []byte("\n")) {
			if len(bytes.TrimSpace(line)) > 0 {
				lines++
			}
		}
		if len(mounts) != lines {
			t.Fatalf("mounts %d, non-empty lines %d", len(mounts), lines)
		}
		for i := range mounts {
			if mounts[i] != again[i] {
				t.Fatalf("parse is not deterministic: %q then %q", mounts[i], again[i])
			}
		}
	})
}

func FuzzUnmarshal(f *testing.F) {
	blank, err := Marshal(Default())
	if err != nil {
		f.Fatal(err)
	}
	f.Add(blank)
	f.Add([]byte("{}\n"))
	f.Add([]byte("null\n"))
	f.Add([]byte("{\"extra\":1}\n"))
	f.Add([]byte(""))

	f.Fuzz(func(t *testing.T, data []byte) {
		cfg, err := Unmarshal(data)
		if err != nil {
			return
		}
		out, err := Marshal(cfg)
		if err != nil {
			t.Fatal(err)
		}
		again, err := Unmarshal(out)
		if err != nil {
			t.Fatal(err)
		}
		out2, err := Marshal(again)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(out, out2) {
			t.Fatalf("marshal not stable\n%s\n%s", out, out2)
		}
	})
}
