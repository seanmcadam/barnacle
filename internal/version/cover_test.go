// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package version_test

import (
	"testing"

	"github.com/seanmcadam/barnacle/internal/version"
)

func TestLabelRejectsNonRelease(t *testing.T) {
	oldV, oldC := version.Version, version.Commit
	t.Cleanup(func() {
		version.Version = oldV
		version.Commit = oldC
	})
	version.Commit = "995e0d0dcd3229cfa904baae391687325ed3f4b5"

	cases := []struct {
		version string
		want    string
	}{
		{version: "1..0", want: "1..0 (995e0d0)"},
		{version: "1.2.", want: "1.2. (995e0d0)"},
		{version: ".1.2", want: ".1.2 (995e0d0)"},
		{version: "1.2.3-rc1", want: "1.2.3-rc1 (995e0d0)"},
		{version: "v1.2.x", want: "v1.2.x (995e0d0)"},
		{version: "1.2.3.4", want: "1.2.3.4 (995e0d0)"},
	}
	for _, tc := range cases {
		t.Run(tc.version, func(t *testing.T) {
			version.Version = tc.version
			if got := version.Label(); got != tc.want {
				t.Fatalf("Label() = %q, want %q", got, tc.want)
			}
		})
	}
}
