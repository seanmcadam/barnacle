// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package version_test

import (
	"runtime"
	"strings"
	"testing"

	"github.com/seanmcadam/barnacle/internal/version"
)

func TestSummary(t *testing.T) {
	got := version.Summary()
	for _, part := range []string{
		"version=" + version.Version,
		"commit=" + version.Commit,
		"built=" + version.Date,
		"os=" + runtime.GOOS,
		"arch=" + runtime.GOARCH,
	} {
		if !strings.Contains(got, part) {
			t.Fatalf("Summary() = %q, missing %q", got, part)
		}
	}
}
