// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

// Package fake is a Resolver that returns a scripted answer.
// It is the DNS test double. It is not a config option.
package fake

import (
	"context"
	"sync"

	"github.com/seanmcadam/barnacle/internal/collect/dns"
)

// Resolver records queries and returns Answer or Err.
type Resolver struct {
	mu      sync.Mutex
	Answer  dns.Answer
	Err     error
	Queries []dns.Query
}

var _ dns.Resolver = (*Resolver)(nil)

// Resolve stores the query and returns the scripted result.
func (r *Resolver) Resolve(ctx context.Context, query dns.Query) (dns.Answer, error) {
	if err := ctx.Err(); err != nil {
		return dns.Answer{}, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.Queries = append(r.Queries, query)
	if r.Err != nil {
		return dns.Answer{}, r.Err
	}
	return r.Answer, nil
}
