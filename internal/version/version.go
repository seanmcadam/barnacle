// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

// Package version is the build identity of this binary.
//
// Version, Commit, and Date are string variables so a build can set them
// with -ldflags -X. A build that does not set them keeps the defaults.
package version

import (
	"fmt"
	"runtime"
	"strings"
	"unicode"
)

var (
	Version = "dev"
	Commit  = "none"
	Date    = "unknown"
)

// Summary is the version, commit, build time, OS, and architecture.
func Summary() string {
	return fmt.Sprintf("version=%s commit=%s built=%s os=%s arch=%s",
		Version, Commit, Date, runtime.GOOS, runtime.GOARCH)
}

// Label is the short identity shown beside the clock.
// A semver from the build ldflags is shown as v1.2.3. dev and any other
// untagged build also show the short commit, for example dev (995e0d0).
func Label() string {
	v := Version
	if v == "" {
		v = "dev"
	}
	if release(v) {
		if !strings.HasPrefix(v, "v") {
			return "v" + v
		}
		return v
	}
	return v + " (" + shortCommit(Commit) + ")"
}

func release(v string) bool {
	v = strings.TrimPrefix(v, "v")
	parts := strings.Split(v, ".")
	if len(parts) != 3 {
		return false
	}
	for _, part := range parts {
		if part == "" {
			return false
		}
		for _, r := range part {
			if r < '0' || r > '9' {
				return false
			}
		}
	}
	return true
}

func shortCommit(commit string) string {
	if commit == "" {
		return "none"
	}
	if len(commit) >= 7 && hexPrefix(commit) {
		return commit[:7]
	}
	return commit
}

func hexPrefix(s string) bool {
	for _, r := range s {
		if !unicode.Is(unicode.ASCII_Hex_Digit, r) {
			return false
		}
	}
	return true
}
