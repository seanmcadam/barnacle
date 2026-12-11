// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package recording_test

import (
	"sync"
	"testing"

	"github.com/seanmcadam/barnacle/internal/example"
	"github.com/seanmcadam/barnacle/internal/example/recording"
)

func TestRecordingFake(t *testing.T) {
	t.Run("fake lives in the package that owns the interface and retains values", func(t *testing.T) {
		var rec example.Recorder = &recording.Recording{}
		rec.Record("one")

		var wg sync.WaitGroup
		for range 8 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				rec.Record("x")
			}()
		}
		wg.Wait()

		got := rec.Values()
		if len(got) != 9 || got[0] != "one" {
			t.Fatalf("Values() = %v", got)
		}
		for _, v := range got[1:] {
			if v != "x" {
				t.Fatalf("Values() = %v", got)
			}
		}
	})
}
