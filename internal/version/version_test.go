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

func TestLabel(t *testing.T) {
	oldV, oldC := version.Version, version.Commit
	t.Cleanup(func() {
		version.Version = oldV
		version.Commit = oldC
	})
	version.Version = "v0.1.0"
	version.Commit = "995e0d0dcd3229cfa904baae391687325ed3f4b5"
	if got := version.Label(); got != "v0.1.0" {
		t.Fatalf("release label %q", got)
	}
	version.Version = "0.1.0"
	if got := version.Label(); got != "v0.1.0" {
		t.Fatalf("bare semver label %q", got)
	}
	version.Version = "dev"
	if got := version.Label(); got != "dev (995e0d0)" {
		t.Fatalf("dev label %q", got)
	}
	version.Version = ""
	if got := version.Label(); got != "dev (995e0d0)" {
		t.Fatalf("empty version label %q", got)
	}
	version.Version = "1.2"
	if got := version.Label(); got != "1.2 (995e0d0)" {
		t.Fatalf("two-part version label %q", got)
	}
	version.Version = "v1.2.3-rc.1"
	if got := version.Label(); got != "v1.2.3-rc.1 (995e0d0)" {
		t.Fatalf("prerelease label %q", got)
	}
	version.Version = "dev"
	version.Commit = "branch-name"
	if got := version.Label(); got != "dev (branch-name)" {
		t.Fatalf("non-hex commit label %q", got)
	}
	version.Commit = "abc"
	if got := version.Label(); got != "dev (abc)" {
		t.Fatalf("short commit label %q", got)
	}
	version.Commit = ""
	if got := version.Label(); got != "dev (none)" {
		t.Fatalf("empty commit label %q", got)
	}
}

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
