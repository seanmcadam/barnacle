// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

// Package example is the M0 sample of the fake convention.
//
// The package that owns an interface also owns its fakes, in a subpackage
// named for the fake (mem, recording). This package is not wired into the
// process. Later fakes follow the same shape: internal/keystore/mem and
// internal/notify/recording.
package example

// Recorder is the sample interface. Its test fake is package recording.
type Recorder interface {
	Record(msg string)
	Values() []string
}
