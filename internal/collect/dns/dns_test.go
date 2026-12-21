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
	"github.com/seanmcadam/barnacle/internal/collect"
	"github.com/seanmcadam/barnacle/internal/collect/dns"
	"github.com/seanmcadam/barnacle/internal/collect/dns/fake"
	"github.com/seanmcadam/barnacle/internal/model"
)

func TestFakeResolver(t *testing.T) {
	t.Run("dns: a fake resolver NXDOMAIN fails the check; an A answer passes", func(t *testing.T) {
		when := time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)
		fk := &fake.Resolver{Answer: dns.Answer{NXDOMAIN: true}}
		col, err := dns.New(dns.Options{
			Name:     "resolver",
			Server:   "192.0.2.53",
			Query:    "example.test",
			Type:     dns.TypeA,
			Timeout:  time.Second,
			Liveness: true,
			Resolver: fk,
			Clock:    clock.NewFake(when),
		})
		if err != nil {
			t.Fatal(err)
		}
		miss, err := col.Collect(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if miss.Success || miss.Problem != nil {
			t.Fatalf("nxdomain = %+v", miss)
		}
		got := sampleMap(t, miss)
		if got[model.MetricDNSOK] != 0 || got[model.MetricProbeFail] != 1 {
			t.Fatalf("nxdomain samples = %+v", got)
		}
		if _, ok := got[model.MetricDNSLookup]; !ok || got[model.MetricDNSLookup] < 0 {
			t.Fatalf("lookup time = %+v", got)
		}
		if miss.Samples[0].Time != when {
			t.Fatalf("time = %s", miss.Samples[0].Time)
		}

		fk.Answer = dns.Answer{Values: []string{"192.0.2.10"}}
		hit, err := col.Collect(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if !hit.Success || hit.Problem != nil {
			t.Fatalf("A answer = %+v", hit)
		}
		got = sampleMap(t, hit)
		if got[model.MetricDNSOK] != 1 || got[model.MetricProbeFail] != 0 {
			t.Fatalf("A samples = %+v", got)
		}
		if len(fk.Queries) != 2 || fk.Queries[1].Server != "192.0.2.53" || fk.Queries[1].Name != "example.test" || fk.Queries[1].Type != dns.TypeA {
			t.Fatalf("queries = %+v", fk.Queries)
		}

		expect, err := dns.New(dns.Options{
			Name: "resolver", Server: "192.0.2.53", Query: "example.test", Type: dns.TypeA,
			Expected: "192.0.2.11", Timeout: time.Second, Liveness: true, Resolver: fk, Clock: clock.NewFake(when),
		})
		if err != nil {
			t.Fatal(err)
		}
		wrong, err := expect.Collect(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if wrong.Success || sampleMap(t, wrong)[model.MetricDNSOK] != 0 {
			t.Fatalf("mismatched answer = %+v", wrong)
		}
		expect, err = dns.New(dns.Options{
			Name: "resolver", Server: "192.0.2.53", Query: "example.test", Type: dns.TypeA,
			Expected: "192.0.2.10", Timeout: time.Second, Liveness: true, Resolver: fk, Clock: clock.NewFake(when),
		})
		if err != nil {
			t.Fatal(err)
		}
		match, err := expect.Collect(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if !match.Success || sampleMap(t, match)[model.MetricDNSOK] != 1 {
			t.Fatalf("expected answer = %+v", match)
		}
	})
}

func TestResolverErrorIsAFailure(t *testing.T) {
	fk := &fake.Resolver{Err: errors.New("timeout")}
	col, err := dns.New(dns.Options{
		Name: "resolver", Server: "192.0.2.53", Query: "example.test",
		Timeout: time.Second, Resolver: fk, Clock: clock.NewFake(time.Unix(0, 0).UTC()),
	})
	if err != nil {
		t.Fatal(err)
	}
	got, err := col.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !got.Success || got.Problem == nil || sampleMap(t, got)[model.MetricProbeFail] != 1 {
		t.Fatalf("transport error = %+v", got)
	}
}

func TestCancelledContext(t *testing.T) {
	fk := &fake.Resolver{Err: context.Canceled}
	col, err := dns.New(dns.Options{
		Name: "resolver", Server: "192.0.2.53", Query: "example.test",
		Timeout: time.Second, Liveness: true, Resolver: fk,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := col.Collect(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
}

func sampleMap(t *testing.T, res collect.Result) map[string]float64 {
	t.Helper()
	got := make(map[string]float64, len(res.Samples))
	for _, sample := range res.Samples {
		got[sample.Series.Name] = sample.Value
		if len(sample.Series.Labels) != 1 || sample.Series.Labels[0].Name != model.LabelTarget || sample.Series.Labels[0].Value != "192.0.2.53" {
			t.Fatalf("labels = %+v", sample.Series.Labels)
		}
	}
	return got
}
