// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package dns_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/seanmcadam/barnacle/internal/clock"
	"github.com/seanmcadam/barnacle/internal/collect/dns"
	"github.com/seanmcadam/barnacle/internal/collect/dns/fake"
	"github.com/seanmcadam/barnacle/internal/model"
)

func TestNewRejectsAndDefaults(t *testing.T) {
	if _, err := dns.New(dns.Options{Server: "192.0.2.53", Query: "example.test", Timeout: time.Second}); err == nil {
		t.Fatal("missing name accepted")
	}
	if _, err := dns.New(dns.Options{Name: "resolver", Query: "example.test", Timeout: time.Second}); err == nil {
		t.Fatal("missing server accepted")
	}
	if _, err := dns.New(dns.Options{Name: "resolver", Server: "192.0.2.53", Timeout: time.Second}); err == nil {
		t.Fatal("missing query accepted")
	}
	if _, err := dns.New(dns.Options{Name: "resolver", Server: "192.0.2.53", Query: "example.test", Type: "SOA", Timeout: time.Second}); err == nil {
		t.Fatal("unsupported type accepted")
	}
	if _, err := dns.New(dns.Options{Name: "resolver", Server: "192.0.2.53", Query: "example.test"}); err == nil {
		t.Fatal("non-positive timeout accepted")
	}
	col, err := dns.New(dns.Options{
		Name: "resolver", Server: "192.0.2.53", Query: "example.test", Timeout: time.Second,
		Resolver: &fake.Resolver{Answer: dns.Answer{Values: []string{"192.0.2.10"}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	got, err := col.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !got.Success || sampleMap(t, got)[model.MetricDNSOK] != 1 {
		t.Fatalf("default clock collect = %+v", got)
	}
}

func TestCollectCancelDuringLookup(t *testing.T) {
	when := time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)
	entered := make(chan struct{})
	col, err := dns.New(dns.Options{
		Name: "wan", Server: "192.0.2.53", Query: "example.test", Timeout: time.Second,
		Resolver: &blockResolver{entered: entered},
		Clock:    clock.NewFake(when),
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		_, err := col.Collect(ctx)
		errCh <- err
	}()
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("lookup did not start")
	}
	cancel()
	select {
	case err := <-errCh:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("collect error %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("cancel during lookup did not return")
	}
}

func TestMatchesExpectedForms(t *testing.T) {
	when := time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)
	fk := &fake.Resolver{Answer: dns.Answer{Values: []string{"192.0.2.10", "Alias.Example."}}}
	ip, err := dns.New(dns.Options{
		Name: "resolver", Server: "192.0.2.53", Query: "example.test",
		Expected: "192.0.2.10", Timeout: time.Second, Resolver: fk, Clock: clock.NewFake(when),
	})
	if err != nil {
		t.Fatal(err)
	}
	got, err := ip.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if sampleMap(t, got)[model.MetricDNSOK] != 1 {
		t.Fatalf("ip match = %+v", got)
	}
	name, err := dns.New(dns.Options{
		Name: "resolver", Server: "192.0.2.53", Query: "example.test",
		Expected: "alias.example", Timeout: time.Second, Resolver: fk, Clock: clock.NewFake(when),
	})
	if err != nil {
		t.Fatal(err)
	}
	got, err = name.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if sampleMap(t, got)[model.MetricDNSOK] != 1 {
		t.Fatalf("name match = %+v", got)
	}
	empty, err := dns.New(dns.Options{
		Name: "resolver", Server: "192.0.2.53", Query: "example.test",
		Timeout: time.Second, Resolver: &fake.Resolver{}, Clock: clock.NewFake(when),
	})
	if err != nil {
		t.Fatal(err)
	}
	got, err = empty.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if sampleMap(t, got)[model.MetricDNSOK] != 0 {
		t.Fatalf("empty answer = %+v", got)
	}
}

func TestStoreKeyWithoutIdentity(t *testing.T) {
	col, err := dns.New(dns.Options{
		Name: "resolver", Server: "dns.example", Query: "example.test", Timeout: time.Second,
		Resolver: &fake.Resolver{},
	})
	if err != nil {
		t.Fatal(err)
	}
	if col.Identity() != "" {
		t.Fatalf("hostname identity %q", col.Identity())
	}
	if col.StoreKey() != "" {
		t.Fatalf("store key %q", col.StoreKey())
	}
}

type blockResolver struct {
	entered chan struct{}
}

func (b *blockResolver) Resolve(ctx context.Context, query dns.Query) (dns.Answer, error) {
	close(b.entered)
	<-ctx.Done()
	return dns.Answer{}, ctx.Err()
}
