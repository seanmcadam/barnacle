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
