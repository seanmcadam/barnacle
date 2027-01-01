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
	"net"
	"testing"
	"time"

	"github.com/seanmcadam/barnacle/internal/clock"
	"github.com/seanmcadam/barnacle/internal/collect"
	"github.com/seanmcadam/barnacle/internal/collect/dns"
	"github.com/seanmcadam/barnacle/internal/collect/dns/fake"
	"github.com/seanmcadam/barnacle/internal/model"
	"github.com/seanmcadam/barnacle/internal/storage/mem"
)

func TestResolveFailureKeepsStableTargetLabel(t *testing.T) {
	when := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	nxdomain := func(context.Context, string, string) ([]net.IP, error) {
		return nil, &net.DNSError{Err: "no such host", Name: "dns.example", IsNotFound: true}
	}
	timeout := func(context.Context, string, string) ([]net.IP, error) {
		return nil, context.DeadlineExceeded
	}

	t.Run("dns: NXDOMAIN of the server writes the check name, not an empty target", func(t *testing.T) {
		col := mustDNS(t, dns.Options{
			Name: "wan-dns", Check: "wan", Server: "dns.example", Query: "example.test",
			Timeout: time.Second, Resolver: &fake.Resolver{}, Lookup: nxdomain, Clock: clock.NewFake(when),
		})
		got, err := col.Collect(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		assertDNSLabels(t, got, "wan-dns", "wan")
		if col.Identity() != "" {
			t.Fatalf("identity %q", col.Identity())
		}
		assertStoredTargets(t, col, "wan-dns")
	})

	t.Run("dns: a server lookup timeout writes the same check name label", func(t *testing.T) {
		col := mustDNS(t, dns.Options{
			Name: "wan-dns", Check: "wan", Server: "dns.example", Query: "example.test",
			Timeout: time.Second, Resolver: &fake.Resolver{}, Lookup: timeout, Clock: clock.NewFake(when),
		})
		got, err := col.Collect(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if got.Problem == nil || !errors.Is(got.Problem, context.DeadlineExceeded) {
			t.Fatalf("timeout problem %v", got.Problem)
		}
		assertDNSLabels(t, got, "wan-dns", "wan")
	})

	t.Run("dns: fail then success stay on one series after the server resolves", func(t *testing.T) {
		var fail bool
		fail = true
		lookup := func(context.Context, string, string) ([]net.IP, error) {
			if fail {
				return nil, &net.DNSError{Err: "no such host", Name: "dns.example", IsNotFound: true}
			}
			return []net.IP{net.ParseIP("192.0.2.53")}, nil
		}
		fk := &fake.Resolver{Answer: dns.Answer{Values: []string{"192.0.2.10"}}}
		col := mustDNS(t, dns.Options{
			Name: "wan-dns", Check: "wan", Server: "dns.example", Query: "example.test",
			Timeout: time.Second, Resolver: fk, Lookup: lookup, Clock: clock.NewFake(when),
		})
		store, err := mem.Open()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = store.Close() })
		sched, err := collect.New(collect.Options{
			Store: store, Clock: clock.NewFake(when), Interval: time.Second,
			Collectors: []collect.Collector{col},
			Policies:   map[string]collect.Policy{col.Name(): {DownAfter: 1, UpAfter: 1}},
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := sched.Poll(context.Background()); err != nil {
			t.Fatal(err)
		}
		fail = false
		if err := sched.Poll(context.Background()); err != nil {
			t.Fatal(err)
		}
		if err := sched.Poll(context.Background()); err != nil {
			t.Fatal(err)
		}
		series, err := store.ListSeries(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		var ipSeries, nameSeries int
		for _, item := range series {
			if item.Name != model.MetricProbeFail {
				continue
			}
			switch labelValue(item.Labels, model.LabelTarget) {
			case "":
				t.Fatalf("empty target %+v", item.Labels)
			case "192.0.2.53":
				ipSeries++
			case "wan-dns":
				nameSeries++
			}
		}
		if ipSeries != 1 {
			t.Fatalf("success series = %d name series = %d all=%+v", ipSeries, nameSeries, series)
		}
		sample, found, err := store.LatestSample(context.Background(), model.Series{
			Name: model.MetricProbeFail,
			Labels: []model.Label{
				{Name: model.LabelTarget, Value: "192.0.2.53"},
				{Name: model.LabelCheck, Value: "wan"},
			},
		}, time.Time{})
		if err != nil || !found || sample.Value != 0 {
			t.Fatalf("success sample %+v found=%v err=%v", sample, found, err)
		}

		fail = true
		if err := sched.Poll(context.Background()); err != nil {
			t.Fatal(err)
		}
		sample, found, err = store.LatestSample(context.Background(), model.Series{
			Name: model.MetricProbeFail,
			Labels: []model.Label{
				{Name: model.LabelTarget, Value: "192.0.2.53"},
				{Name: model.LabelCheck, Value: "wan"},
			},
		}, time.Time{})
		if err != nil || !found || sample.Value != 1 {
			t.Fatalf("fail after success %+v found=%v err=%v", sample, found, err)
		}
	})

	t.Run("dns: an IPv6-only server name uses the IPv6 identity", func(t *testing.T) {
		col := mustDNS(t, dns.Options{
			Name: "wan-dns", Check: "wan", Server: "dns6.example", Query: "example.test",
			Timeout: time.Second, Resolver: &fake.Resolver{Answer: dns.Answer{Values: []string{"2001:db8::10"}}},
			Lookup: func(context.Context, string, string) ([]net.IP, error) {
				return []net.IP{net.ParseIP("2001:db8::53")}, nil
			},
			Clock: clock.NewFake(when),
		})
		got, err := col.Collect(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		assertDNSLabels(t, got, "2001:db8::53", "wan")
		if col.Identity() != "2001:db8::53" {
			t.Fatalf("identity %q", col.Identity())
		}
	})

	t.Run("dns: query NXDOMAIN keeps the resolved server identity", func(t *testing.T) {
		col := mustDNS(t, dns.Options{
			Name: "wan-dns", Check: "wan", Server: "192.0.2.53", Query: "missing.test",
			Timeout: time.Second, Resolver: &fake.Resolver{Answer: dns.Answer{NXDOMAIN: true}},
			Clock: clock.NewFake(when),
		})
		got, err := col.Collect(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		assertDNSLabels(t, got, "192.0.2.53", "wan")
	})
}

func mustDNS(t *testing.T, opt dns.Options) *dns.Collector {
	t.Helper()
	col, err := dns.New(opt)
	if err != nil {
		t.Fatal(err)
	}
	return col
}

func assertDNSLabels(t *testing.T, res collect.Result, target, check string) {
	t.Helper()
	if len(res.Samples) == 0 {
		t.Fatal("no samples")
	}
	for _, sample := range res.Samples {
		if labelValue(sample.Series.Labels, model.LabelTarget) != target {
			t.Fatalf("target labels %+v", sample.Series.Labels)
		}
		if labelValue(sample.Series.Labels, model.LabelCheck) != check {
			t.Fatalf("check labels %+v", sample.Series.Labels)
		}
	}
}

func assertStoredTargets(t *testing.T, col collect.Collector, want string) {
	t.Helper()
	store, err := mem.Open()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	sched, err := collect.New(collect.Options{
		Store: store, Clock: clock.NewFake(time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)), Interval: time.Second,
		Collectors: []collect.Collector{col},
		Policies:   map[string]collect.Policy{col.Name(): {DownAfter: 1, UpAfter: 1}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := sched.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	series, err := store.ListSeries(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(series) == 0 {
		t.Fatal("no stored series")
	}
	for _, item := range series {
		got := labelValue(item.Labels, model.LabelTarget)
		if got == "" {
			t.Fatalf("empty target %+v", item.Labels)
		}
		if got != want {
			t.Fatalf("stored target %q want %q", got, want)
		}
	}
}
