// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package httpcheck_test

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/seanmcadam/barnacle/internal/clock"
	"github.com/seanmcadam/barnacle/internal/collect"
	httpcheck "github.com/seanmcadam/barnacle/internal/collect/http"
	"github.com/seanmcadam/barnacle/internal/model"
	"github.com/seanmcadam/barnacle/internal/storage/mem"
)

func TestResolveFailureKeepsStableTargetLabel(t *testing.T) {
	when := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	nxdomain := func(context.Context, string, string) ([]net.IP, error) {
		return nil, &net.DNSError{Err: "no such host", Name: "web.example", IsNotFound: true}
	}
	timeout := func(context.Context, string, string) ([]net.IP, error) {
		return nil, context.DeadlineExceeded
	}

	t.Run("http: NXDOMAIN of the URL host writes the check name, not an empty target", func(t *testing.T) {
		col := mustCollector(t, httpcheck.Options{
			Name: "page", Check: "page", URL: "http://web.example/", Timeout: time.Second,
			Lookup: nxdomain, Clock: clock.NewFake(when),
		})
		got := mustCollect(t, col)
		assertHTTPLabels(t, got, "page", "page")
		if col.Identity() != "" {
			t.Fatalf("identity %q", col.Identity())
		}
		assertHTTPStored(t, col, "page")
	})

	t.Run("http: a URL host lookup timeout writes the same check name label", func(t *testing.T) {
		col := mustCollector(t, httpcheck.Options{
			Name: "page", Check: "page", URL: "http://web.example/", Timeout: time.Second,
			Lookup: timeout, Clock: clock.NewFake(when),
		})
		got := mustCollect(t, col)
		if got.Problem == nil || !errors.Is(got.Problem, context.DeadlineExceeded) {
			t.Fatalf("timeout problem %v", got.Problem)
		}
		assertHTTPLabels(t, got, "page", "page")
	})

	t.Run("http: fail then success stay on one series after the host resolves", func(t *testing.T) {
		fail := true
		lookup := func(context.Context, string, string) ([]net.IP, error) {
			if fail {
				return nil, &net.DNSError{Err: "no such host", Name: "web.example", IsNotFound: true}
			}
			return []net.IP{net.ParseIP("192.0.2.80")}, nil
		}
		col := mustCollector(t, httpcheck.Options{
			Name: "page", Check: "wiki", URL: "http://web.example/", Timeout: time.Second,
			Lookup: lookup, Clock: clock.NewFake(when),
			Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode: http.StatusOK,
					Body:       io.NopCloser(strings.NewReader("ok")),
					Header:     make(http.Header),
				}, nil
			}),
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
		sample, found, err := store.LatestSample(context.Background(), model.Series{
			Name: model.MetricProbeFail,
			Labels: []model.Label{
				{Name: model.LabelTarget, Value: "192.0.2.80"},
				{Name: model.LabelCheck, Value: "wiki"},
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
				{Name: model.LabelTarget, Value: "192.0.2.80"},
				{Name: model.LabelCheck, Value: "wiki"},
			},
		}, time.Time{})
		if err != nil || !found || sample.Value != 1 {
			t.Fatalf("fail after success %+v found=%v err=%v", sample, found, err)
		}
		series, err := store.ListSeries(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		for _, item := range series {
			if labelValue(item.Labels, model.LabelTarget) == "" {
				t.Fatalf("empty target %+v", item.Labels)
			}
		}
	})

	t.Run("http: an IPv6-only URL host uses the IPv6 identity", func(t *testing.T) {
		col := mustCollector(t, httpcheck.Options{
			Name: "page", Check: "wiki", URL: "http://web6.example/", Timeout: time.Second,
			Lookup: func(context.Context, string, string) ([]net.IP, error) {
				return []net.IP{net.ParseIP("2001:db8::80")}, nil
			},
			Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode: http.StatusOK,
					Body:       io.NopCloser(strings.NewReader("ok")),
					Header:     make(http.Header),
				}, nil
			}),
			Clock: clock.NewFake(when),
		})
		got := mustCollect(t, col)
		assertHTTPLabels(t, got, "2001:db8::80", "wiki")
		if col.Identity() != "2001:db8::80" {
			t.Fatalf("identity %q", col.Identity())
		}
	})
}

func assertHTTPLabels(t *testing.T, res collect.Result, target, check string) {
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

func assertHTTPStored(t *testing.T, col collect.Collector, want string) {
	t.Helper()
	store, err := mem.Open()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	sched, err := collect.New(collect.Options{
		Store: store, Interval: time.Second,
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
		if got != want {
			t.Fatalf("stored target %q want %q labels=%+v", got, want, item.Labels)
		}
	}
}
