// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package syslog

import (
	"bytes"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/seanmcadam/barnacle/internal/testutil"
)

// FuzzFrame seeds the RFC 6587 and newline framing parser with the syslog
// golden files. go test runs those seeds; the nightly job is the time box.
func FuzzFrame(f *testing.F) {
	matches, err := filepath.Glob(filepath.Join("..", "..", "parse", "testdata", "syslog-*.input"))
	if err != nil {
		f.Fatal(err)
	}
	if len(matches) == 0 {
		f.Fatal("no syslog seeds")
	}
	for _, path := range matches {
		_, body, err := testutil.ReadInput(path)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(append(append([]byte{}, body...), '\n'))
		counted := append([]byte(strconv.Itoa(len(body))+" "), body...)
		f.Add(counted)
	}
	f.Add([]byte("<34>hi\n"))
	f.Add([]byte(nil))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 256*1024 {
			data = data[:256*1024]
		}
		a, ra, _, err1 := nextFrame(data)
		b, rb, _, err2 := nextFrame(data)
		if (err1 == nil) != (err2 == nil) || !bytes.Equal(a, b) || !bytes.Equal(ra, rb) {
			t.Fatalf("not deterministic: %v %v", err1, err2)
		}
		fa, ferr1 := flushFrame(data)
		fb, ferr2 := flushFrame(data)
		if (ferr1 == nil) != (ferr2 == nil) || !bytes.Equal(fa, fb) {
			t.Fatalf("flush not deterministic: %v %v", ferr1, ferr2)
		}
	})
}
