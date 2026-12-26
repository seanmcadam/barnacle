// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package fake

import (
	"context"
	"errors"
	"testing"

	"github.com/seanmcadam/barnacle/internal/collect/dns"
)

func TestResolverRecordsQueries(t *testing.T) {
	r := &Resolver{Answer: dns.Answer{Values: []string{"192.0.2.10"}}}
	got, err := r.Resolve(context.Background(), dns.Query{Server: "192.0.2.53", Name: "example.test", Type: dns.TypeA})
	if err != nil || len(got.Values) != 1 || got.Values[0] != "192.0.2.10" {
		t.Fatalf("%+v %v", got, err)
	}
	if len(r.Queries) != 1 || r.Queries[0].Name != "example.test" {
		t.Fatalf("queries %+v", r.Queries)
	}
	r.Err = errors.New("timeout")
	if _, err := r.Resolve(context.Background(), dns.Query{Name: "example.test"}); err == nil {
		t.Fatal("scripted error ignored")
	}
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := r.Resolve(canceled, dns.Query{Name: "example.test"}); err == nil {
		t.Fatal("canceled resolve succeeded")
	}
}
