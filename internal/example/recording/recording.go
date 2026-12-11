// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

// Package recording is the test fake for example.Recorder.
// It lives in the package that owns the interface.
package recording

import (
	"sync"

	"github.com/seanmcadam/barnacle/internal/example"
)

// Recording retains every value passed to Record.
type Recording struct {
	mu     sync.Mutex
	values []string
}

var _ example.Recorder = (*Recording)(nil)

// Record appends msg.
func (r *Recording) Record(msg string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.values = append(r.values, msg)
}

// Values returns a copy of the recorded messages, in the order they were
// recorded.
func (r *Recording) Values() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]string, len(r.values))
	copy(out, r.values)
	return out
}
