// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

// Package canned is the test fake for ping.Pinger.
// It returns a fixed fping summary and records each Spec.
package canned

import (
	"context"
	"sync"

	"github.com/seanmcadam/barnacle/internal/collect/ping"
)

// Pinger returns Output, or Err when Err is set.
type Pinger struct {
	mu     sync.Mutex
	Output []byte
	Err    error
	Specs  []ping.Spec
}

var _ ping.Pinger = (*Pinger)(nil)

// Ping records spec and returns the canned output.
func (p *Pinger) Ping(ctx context.Context, spec ping.Spec) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.Specs = append(p.Specs, spec)
	if p.Err != nil {
		return nil, p.Err
	}
	out := make([]byte, len(p.Output))
	copy(out, p.Output)
	return out, nil
}
