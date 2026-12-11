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
	"strings"
	"testing"

	"github.com/seanmcadam/barnacle/internal/testutil"
)

type staticMount struct {
	data []byte
	err  error
}

func (s staticMount) ReadMountInfo() ([]byte, error) {
	if s.err != nil {
		return nil, s.err
	}
	return s.data, nil
}

func TestPersistent(t *testing.T) {
	t.Run("fake mountinfo that is not a mount reports /config not persistent", func(t *testing.T) {
		_, body, err := testutil.ReadInput(filepath.Join("testdata", "not-mounted.input"))
		if err != nil {
			t.Fatal(err)
		}
		ok, err := Persistent(staticMount{data: body}, "/config")
		if err != nil {
			t.Fatal(err)
		}
		if ok {
			t.Fatal("/config reported persistent")
		}
		root, err := Persistent(staticMount{data: body}, "/config/")
		if err != nil {
			t.Fatal(err)
		}
		if root {
			t.Fatal("cleaned /config/ reported persistent")
		}
	})
}

func TestPersistentWhenMounted(t *testing.T) {
	_, body, err := testutil.ReadInput(filepath.Join("testdata", "mounted.input"))
	if err != nil {
		t.Fatal(err)
	}
	ok, err := Persistent(staticMount{data: body}, "/config")
	if err != nil {
		t.Fatal(err)
	}
	if !ok {
		t.Fatal("/config was a mount and was reported not persistent")
	}
}

func TestParseMountInfoGolden(t *testing.T) {
	matches, err := filepath.Glob(filepath.Join("testdata", "*.input"))
	if err != nil {
		t.Fatal(err)
	}
	if len(matches) == 0 {
		t.Fatal("no mountinfo fixtures")
	}
	for _, input := range matches {
		t.Run(filepath.Base(input), func(t *testing.T) {
			source, body, err := testutil.ReadInput(input)
			if err != nil {
				t.Fatal(err)
			}
			if source == "" || strings.Contains(source, "secret") {
				t.Fatalf("source = %q", source)
			}
			if bytes.Contains(body, []byte("# source:")) {
				t.Fatal("source header was left in the parser input")
			}
			mounts, err := ParseMountInfo(body)
			if err != nil {
				t.Fatal(err)
			}
			var b strings.Builder
			for _, mount := range mounts {
				b.WriteString(mount.MountPoint)
				b.WriteByte('\n')
			}
			golden := strings.TrimSuffix(input, ".input") + ".golden"
			testutil.Golden(t, golden, []byte(b.String()))
		})
	}
}

func TestParseMountInfoRejects(t *testing.T) {
	cases := []struct {
		name string
		body string
	}{
		{name: "short", body: "not a mount\n"},
		{name: "no separator", body: "1 2 8:1 / /config rw,relatime ext4 /dev/sdb1 rw\n"},
		{name: "bad escape", body: "1 2 8:1 / /config\\04 rw - ext4 /dev/sdb1 rw\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseMountInfo([]byte(tc.body)); err == nil {
				t.Fatal("expected an error")
			}
		})
	}
	mounts, err := ParseMountInfo(nil)
	if err != nil || len(mounts) != 0 {
		t.Fatalf("empty: mounts=%v err=%v", mounts, err)
	}
}

func TestProcMountInfoRoot(t *testing.T) {
	ok, err := Persistent(ProcMountInfo{}, "/")
	if err != nil {
		t.Fatal(err)
	}
	if !ok {
		t.Fatal("expected / to be a mount")
	}
}
