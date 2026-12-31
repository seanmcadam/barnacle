// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package ping_test

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/seanmcadam/barnacle/internal/clock"
	"github.com/seanmcadam/barnacle/internal/collect"
	"github.com/seanmcadam/barnacle/internal/collect/ping"
	"github.com/seanmcadam/barnacle/internal/collect/ping/canned"
)

func TestNewRejectsPeriodTimeoutAndClock(t *testing.T) {
	if _, err := ping.New(ping.Options{Name: "pi", Address: "192.0.2.10", Count: 1, Timeout: time.Millisecond}); err == nil {
		t.Fatal("short period accepted")
	}
	col, err := ping.New(ping.Options{
		Name: "pi", Address: "192.0.2.10", Count: 1, Period: time.Millisecond, Timeout: time.Millisecond,
		Pinger: &canned.Pinger{Output: []byte("192.0.2.10 : 1.00\n")},
	})
	if err != nil {
		t.Fatal(err)
	}
	got, err := col.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !got.Success {
		t.Fatalf("default clock = %+v", got)
	}
}

func TestCollectMissingPingerParseAndSummary(t *testing.T) {
	when := time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)
	none, err := ping.New(ping.Options{
		Name: "pi", Address: "192.0.2.10", Count: 1, Period: time.Millisecond, Timeout: time.Millisecond,
		Clock: clock.NewFake(when),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := none.Collect(context.Background()); err == nil {
		t.Fatal("missing pinger accepted")
	}

	bad, err := ping.New(ping.Options{
		Name: "pi", Address: "192.0.2.10", Count: 1, Period: time.Millisecond, Timeout: time.Millisecond,
		Pinger: &canned.Pinger{Output: []byte("not a summary\n")}, Clock: clock.NewFake(when),
	})
	if err != nil {
		t.Fatal(err)
	}
	got, err := bad.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got.Success || got.Problem == nil {
		t.Fatalf("parse error = %+v", got)
	}

	miss, err := ping.New(ping.Options{
		Name: "pi", Address: "192.0.2.10", Count: 1, Period: time.Millisecond, Timeout: time.Millisecond,
		Pinger: &canned.Pinger{Output: []byte("192.0.2.11 : 1.00\n")}, Clock: clock.NewFake(when),
	})
	if err != nil {
		t.Fatal(err)
	}
	got, err = miss.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got.Success || got.Problem == nil || !strings.Contains(got.Problem.Error(), "no summary") {
		t.Fatalf("missing summary = %+v", got)
	}
}

func TestResolveEmptyListAndBadAddress(t *testing.T) {
	empty := hostnameCollector(t, time.Second, func(context.Context, string, string) ([]net.IP, error) {
		return nil, nil
	})
	got, err := empty.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got.Problem == nil || !strings.Contains(got.Problem.Error(), "no addresses") {
		t.Fatalf("empty list = %+v", got)
	}

	bad := hostnameCollector(t, time.Second, func(context.Context, string, string) ([]net.IP, error) {
		return []net.IP{nil}, nil
	})
	got, err = bad.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got.Problem == nil {
		t.Fatalf("bad address = %+v", got)
	}
}

func TestResolveLookupErrorAndIPv6Only(t *testing.T) {
	fail := hostnameCollector(t, time.Second, func(context.Context, string, string) ([]net.IP, error) {
		return nil, errors.New("lookup failed")
	})
	got, err := fail.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got.Problem == nil || !strings.Contains(got.Problem.Error(), "lookup failed") {
		t.Fatalf("lookup error = %+v", got)
	}

	v6 := hostnameCollector(t, time.Second, func(context.Context, string, string) ([]net.IP, error) {
		return []net.IP{net.ParseIP("2001:db8::10")}, nil
	})
	got, err = v6.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got.Problem != nil || len(got.Samples) == 0 || got.Samples[0].Series.Labels[0].Value != "2001:db8::10" {
		t.Fatalf("ipv6 = %+v", got)
	}
}

func TestFailedBurstKeepsIdentityError(t *testing.T) {
	col := hostnameCollector(t, time.Second, func(context.Context, string, string) ([]net.IP, error) {
		return nil, errors.New("lookup failed")
	})
	colPing, err := ping.New(ping.Options{
		Name: "dns", Address: "dns.example", Count: 1, Period: time.Millisecond, Timeout: time.Second,
		Pinger:  &canned.Pinger{Err: errors.New("fping missing")},
		Clock:   clock.NewFake(time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)),
		Resolve: func(context.Context, string, string) ([]net.IP, error) { return nil, errors.New("lookup failed") },
	})
	if err != nil {
		t.Fatal(err)
	}
	got, err := colPing.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got.Success || got.Problem == nil || len(got.Samples) != 0 {
		t.Fatalf("failed hostname = %+v", got)
	}
	_ = col
}

func TestPingerCancelDuringBurst(t *testing.T) {
	entered := make(chan struct{})
	col, err := ping.New(ping.Options{
		Name: "pi", Address: "192.0.2.10", Count: 1, Period: time.Millisecond, Timeout: time.Second,
		Pinger: pingFunc(func(ctx context.Context, spec ping.Spec) ([]byte, error) {
			close(entered)
			<-ctx.Done()
			return nil, ctx.Err()
		}),
		Clock: clock.NewFake(time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)),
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
		t.Fatal("ping did not start")
	}
	cancel()
	select {
	case err := <-errCh:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("collect error %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("cancel during ping did not return")
	}
}

func TestDefaultResolverLookup(t *testing.T) {
	col, err := ping.New(ping.Options{
		Name: "local", Address: "localhost", Count: 1, Period: time.Millisecond, Timeout: 2 * time.Second,
		Pinger: &canned.Pinger{Output: []byte("localhost : 1.00\n")},
		Clock:  clock.NewFake(time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)),
	})
	if err != nil {
		t.Fatal(err)
	}
	got, err := col.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got.Problem != nil || col.Identity() == "" {
		t.Fatalf("localhost = %+v identity %q", got, col.Identity())
	}
}

type pingFunc func(context.Context, ping.Spec) ([]byte, error)

func (f pingFunc) Ping(ctx context.Context, spec ping.Spec) ([]byte, error) { return f(ctx, spec) }

var _ collect.Collector = (*ping.Collector)(nil)
