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

	"github.com/seanmcadam/barnacle/internal/alert"
	"github.com/seanmcadam/barnacle/internal/clock"
	"github.com/seanmcadam/barnacle/internal/collect"
	"github.com/seanmcadam/barnacle/internal/collect/dns"
	"github.com/seanmcadam/barnacle/internal/collect/dns/fake"
	"github.com/seanmcadam/barnacle/internal/model"
	"github.com/seanmcadam/barnacle/internal/storage/mem"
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

func TestResolveFailureStoresProbeFail(t *testing.T) {
	t.Run("dns: a hostname that does not resolve stores probe_fail and a check alert", func(t *testing.T) {
		when := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
		col, err := dns.New(dns.Options{
			Name: "wan-dns", Check: "wan", Server: "invalid host", Query: "example.test",
			Timeout: time.Second, Liveness: false, Resolver: &fake.Resolver{},
			Clock: clock.NewFake(when),
		})
		if err != nil {
			t.Fatal(err)
		}
		got, err := col.Collect(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if !got.Success || got.Problem == nil {
			t.Fatalf("resolve miss = %+v", got)
		}
		fail := -1.0
		for _, sample := range got.Samples {
			if sample.Series.Name == model.MetricProbeFail {
				fail = sample.Value
			}
		}
		if fail != 1 {
			t.Fatalf("probe_fail = %v samples=%+v", fail, got.Samples)
		}

		live, err := dns.New(dns.Options{
			Name: "live-dns", Server: "invalid host", Query: "example.test",
			Timeout: time.Second, Liveness: true, Resolver: &fake.Resolver{},
			Clock: clock.NewFake(when),
		})
		if err != nil {
			t.Fatal(err)
		}
		miss, err := live.Collect(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if miss.Success || miss.Problem == nil {
			t.Fatalf("liveness resolve miss = %+v", miss)
		}
		liveFail := -1.0
		for _, sample := range miss.Samples {
			if sample.Series.Name == model.MetricProbeFail {
				liveFail = sample.Value
			}
		}
		if liveFail != 1 {
			t.Fatalf("liveness probe_fail = %v samples=%+v", liveFail, miss.Samples)
		}

		store, err := mem.Open()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = store.Close() })
		sched, err := collect.New(collect.Options{
			Store: store, Clock: clock.NewFake(when), Interval: time.Second,
			Collectors: []collect.Collector{col},
			Policies: map[string]collect.Policy{
				col.Name(): {DownAfter: 1, UpAfter: 1, Metrics: []collect.Metric{{
					Series:    model.MetricProbeFail,
					Labels:    []model.Label{{Name: model.LabelCheck, Value: "wan"}},
					Name:      alert.NameCheck,
					Threshold: alert.Threshold{Warn: 1, Critical: 1},
				}}},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := sched.Poll(context.Background()); err != nil {
			t.Fatal(err)
		}
		alerts, err := store.QueryAlerts(context.Background(), time.Time{}, time.Time{})
		if err != nil {
			t.Fatal(err)
		}
		if len(alerts) != 1 || alerts[0].Name != alert.NameCheck || alerts[0].State != model.StateCritical {
			t.Fatalf("alerts = %+v", alerts)
		}
	})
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

func TestTwoDNSChecksOnOneIPKeepSeparateSeries(t *testing.T) {
	t.Run("dns: two checks on one IP write separate series so a pass cannot hide a fail", func(t *testing.T) {
		when := time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)
		okCol, err := dns.New(dns.Options{
			Name: "ok", Server: "192.0.2.53", Query: "ok.example", Timeout: time.Second,
			Resolver: &fake.Resolver{Answer: dns.Answer{Values: []string{"192.0.2.10"}}},
			Clock:    clock.NewFake(when),
		})
		if err != nil {
			t.Fatal(err)
		}
		badCol, err := dns.New(dns.Options{
			Name: "bad", Server: "192.0.2.53", Query: "bad.example", Timeout: time.Second,
			Resolver: &fake.Resolver{Answer: dns.Answer{NXDOMAIN: true}},
			Clock:    clock.NewFake(when),
		})
		if err != nil {
			t.Fatal(err)
		}
		store, err := mem.Open()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = store.Close() })
		sched, err := collect.New(collect.Options{
			Store: store, Clock: clock.NewFake(when), Interval: time.Second,
			Collectors: []collect.Collector{okCol, badCol},
			Policies: map[string]collect.Policy{
				okCol.Name():  {DownAfter: 1, UpAfter: 1},
				badCol.Name(): {DownAfter: 1, UpAfter: 1},
			},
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
		got := map[string]float64{}
		for _, item := range series {
			if item.Name != model.MetricDNSOK {
				continue
			}
			sample, found, err := store.LatestSample(context.Background(), item, time.Time{})
			if err != nil || !found {
				t.Fatalf("latest %v: ok=%v err=%v", item, found, err)
			}
			got[labelValue(item.Labels, model.LabelCheck)] = sample.Value
		}
		if got["ok"] != 1 || got["bad"] != 0 {
			t.Fatalf("dns_ok by check = %+v", got)
		}

		rev, err := collect.New(collect.Options{
			Store: store, Clock: clock.NewFake(when), Interval: time.Second,
			Collectors: []collect.Collector{badCol, okCol},
			Policies: map[string]collect.Policy{
				okCol.Name():  {DownAfter: 1, UpAfter: 1},
				badCol.Name(): {DownAfter: 1, UpAfter: 1},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := rev.Poll(context.Background()); err != nil {
			t.Fatal(err)
		}
		sample, found, err := store.LatestSample(context.Background(), model.Series{
			Name: model.MetricDNSOK,
			Labels: []model.Label{
				{Name: model.LabelTarget, Value: "192.0.2.53"},
				{Name: model.LabelCheck, Value: "bad"},
			},
		}, time.Time{})
		if err != nil || !found || sample.Value != 0 {
			t.Fatalf("bad after reverse order = %+v ok=%v err=%v", sample, found, err)
		}
	})
}

func TestCollectorIdentity(t *testing.T) {
	col, err := dns.New(dns.Options{
		Name: "resolver", Check: "wan", Server: "192.0.2.53", Query: "example.test",
		Timeout: time.Second, Resolver: &fake.Resolver{},
	})
	if err != nil {
		t.Fatal(err)
	}
	if col.Name() != "resolver" || col.Check() != "wan" || col.Identity() != "192.0.2.53" {
		t.Fatalf("name %q check %q identity %q", col.Name(), col.Check(), col.Identity())
	}
	if col.StoreKey() != model.CheckTarget("192.0.2.53", "wan") {
		t.Fatalf("StoreKey = %q", col.StoreKey())
	}
	plain, err := dns.New(dns.Options{
		Name: "resolver", Server: "192.0.2.53", Query: "example.test",
		Timeout: time.Second, Resolver: &fake.Resolver{},
	})
	if err != nil {
		t.Fatal(err)
	}
	if plain.Check() != "resolver" {
		t.Fatalf("default check %q", plain.Check())
	}
}

func labelValue(labels []model.Label, name string) string {
	for _, label := range labels {
		if label.Name == name {
			return label.Value
		}
	}
	return ""
}

func sampleMap(t *testing.T, res collect.Result) map[string]float64 {
	t.Helper()
	got := make(map[string]float64, len(res.Samples))
	for _, sample := range res.Samples {
		got[sample.Series.Name] = sample.Value
		if labelValue(sample.Series.Labels, model.LabelTarget) != "192.0.2.53" || labelValue(sample.Series.Labels, model.LabelCheck) == "" {
			t.Fatalf("labels = %+v", sample.Series.Labels)
		}
	}
	return got
}
