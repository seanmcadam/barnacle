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
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/seanmcadam/barnacle/internal/clock"
	"github.com/seanmcadam/barnacle/internal/collect"
	"github.com/seanmcadam/barnacle/internal/collect/ping"
	"github.com/seanmcadam/barnacle/internal/collect/ping/canned"
	"github.com/seanmcadam/barnacle/internal/model"
	"github.com/seanmcadam/barnacle/internal/notify/null"
	"github.com/seanmcadam/barnacle/internal/storage/mem"
)

func TestCollectBurst(t *testing.T) {
	when := time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)
	fake := &canned.Pinger{Output: []byte("192.0.2.10 : 10.00 20.00 30.00 40.00 50.00\n")}
	col, err := ping.New(ping.Options{
		Name:    "router",
		Address: "192.0.2.10",
		Count:   5,
		Period:  200 * time.Millisecond,
		Timeout: 500 * time.Millisecond,
		Pinger:  fake,
		Clock:   clock.NewFake(when),
	})
	if err != nil {
		t.Fatal(err)
	}
	got, err := col.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !got.Success || got.Problem != nil {
		t.Fatalf("result = %+v", got)
	}
	want := map[string]float64{
		ping.SeriesLoss:        0,
		ping.SeriesUnreachable: 0,
		ping.SeriesRTTMin:      10,
		ping.SeriesRTTAvg:      30,
		ping.SeriesRTTMax:      50,
	}
	if len(got.Samples) != len(want) {
		t.Fatalf("samples = %+v", got.Samples)
	}
	for _, sample := range got.Samples {
		value, ok := want[sample.Series.Name]
		if !ok || sample.Value != value || !sample.Time.Equal(when) {
			t.Fatalf("sample = %+v", sample)
		}
		if len(sample.Series.Labels) != 1 || sample.Series.Labels[0].Value != "router" {
			t.Fatalf("labels = %+v", sample.Series.Labels)
		}
	}
	if len(fake.Specs) != 1 || fake.Specs[0].Count != 5 || fake.Specs[0].Address != "192.0.2.10" {
		t.Fatalf("specs = %+v", fake.Specs)
	}
}

func TestCollectLoss(t *testing.T) {
	when := time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)
	fake := &canned.Pinger{Output: []byte("192.0.2.12 : - - - - -\n")}
	col, err := ping.New(ping.Options{
		Name:    "blackhole",
		Address: "192.0.2.12",
		Count:   5,
		Period:  time.Millisecond,
		Timeout: time.Millisecond,
		Pinger:  fake,
		Clock:   clock.NewFake(when),
	})
	if err != nil {
		t.Fatal(err)
	}
	got, err := col.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got.Success || got.Problem != nil {
		t.Fatalf("result = %+v", got)
	}
	seen := map[string]float64{}
	for _, sample := range got.Samples {
		seen[sample.Series.Name] = sample.Value
	}
	if seen[ping.SeriesLoss] != 100 || seen[ping.SeriesUnreachable] != 1 {
		t.Fatalf("samples = %+v", got.Samples)
	}
	if _, ok := seen[ping.SeriesRTTAvg]; ok {
		t.Fatal("lost burst stored an RTT")
	}
}

func TestCollectPingerError(t *testing.T) {
	fake := &canned.Pinger{Err: errors.New("fping missing")}
	col, err := ping.New(ping.Options{
		Name:    "pi",
		Address: "192.0.2.10",
		Count:   1,
		Period:  time.Millisecond,
		Timeout: time.Millisecond,
		Pinger:  fake,
		Clock:   clock.NewFake(time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)),
	})
	if err != nil {
		t.Fatal(err)
	}
	got, err := col.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got.Success || got.Problem == nil {
		t.Fatalf("result = %+v", got)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := col.Collect(ctx); err == nil {
		t.Fatal("cancelled collect returned nil")
	}
}

func TestResolveTimeout(t *testing.T) {
	t.Run("ping: a DNS lookup that hits the timeout is stored with the burst", func(t *testing.T) {
		col := hostnameCollector(t, 40*time.Millisecond, func(ctx context.Context, network, host string) ([]net.IP, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		})
		started := time.Now()
		got, err := col.Collect(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if time.Since(started) > time.Second {
			t.Fatalf("collect waited %s", time.Since(started))
		}
		if got.Problem == nil || !strings.Contains(got.Problem.Error(), "resolve") {
			t.Fatalf("problem %v", got.Problem)
		}
		if !got.Success {
			t.Fatal("lookup failure changed liveness")
		}
		seen := sampleValues(got)
		if seen[ping.SeriesLoss] != 0 || seen[ping.SeriesRTTAvg] != 10 {
			t.Fatalf("samples %+v", got.Samples)
		}
		if _, ok := seen[model.MetricTargetIP]; ok {
			t.Fatal("timed out lookup stored an address")
		}
	})
}

func TestResolveStuckLookupIsNotRestarted(t *testing.T) {
	t.Run("ping: a lookup that ignores cancellation is not started twice", func(t *testing.T) {
		release := make(chan struct{})
		var once sync.Once
		unlatch := func() { once.Do(func() { close(release) }) }
		t.Cleanup(unlatch)
		var calls atomic.Int32
		col := hostnameCollector(t, 40*time.Millisecond, func(ctx context.Context, network, host string) ([]net.IP, error) {
			calls.Add(1)
			<-release
			return []net.IP{net.ParseIP("192.0.2.10")}, nil
		})
		started := time.Now()
		first, err := col.Collect(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if time.Since(started) > time.Second {
			t.Fatalf("collect waited %s", time.Since(started))
		}
		if first.Problem == nil || !strings.Contains(first.Problem.Error(), "timed out") {
			t.Fatalf("problem %v", first.Problem)
		}
		waitLookupCalls(t, &calls, 1)
		second, err := col.Collect(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if calls.Load() != 1 {
			t.Fatalf("lookups %d", calls.Load())
		}
		if second.Problem == nil || !strings.Contains(second.Problem.Error(), "still running") {
			t.Fatalf("problem %v", second.Problem)
		}
		if sampleValues(second)[ping.SeriesLoss] != 0 {
			t.Fatalf("samples %+v", second.Samples)
		}
		unlatch()
		deadline := time.Now().Add(time.Second)
		var third collect.Result
		for time.Now().Before(deadline) {
			third, err = col.Collect(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if third.Problem == nil {
				break
			}
			time.Sleep(5 * time.Millisecond)
		}
		if third.Problem != nil {
			t.Fatalf("lookup did not recover: %v", third.Problem)
		}
		if !hasIP(third, "192.0.2.10") {
			t.Fatalf("samples %+v", third.Samples)
		}
		if calls.Load() < 2 {
			t.Fatalf("lookups %d", calls.Load())
		}
	})
}

func TestResolvePrefersIPv4(t *testing.T) {
	t.Run("ping: a hostname stores the IPv4 address", func(t *testing.T) {
		col := hostnameCollector(t, time.Second, func(ctx context.Context, network, host string) ([]net.IP, error) {
			if network != "ip" || host != "dns.example" {
				return nil, errors.New("unexpected lookup")
			}
			return []net.IP{net.ParseIP("2001:db8::1"), net.ParseIP("192.0.2.10")}, nil
		})
		got, err := col.Collect(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if got.Problem != nil {
			t.Fatal(got.Problem)
		}
		if !hasIP(got, "192.0.2.10") {
			t.Fatalf("samples %+v", got.Samples)
		}
	})
}

func TestResolveSkipsLiteral(t *testing.T) {
	t.Run("ping: an IP target does not look up DNS", func(t *testing.T) {
		col, err := ping.New(ping.Options{
			Name:    "router",
			Address: "192.0.2.10",
			Count:   1,
			Period:  time.Millisecond,
			Timeout: time.Millisecond,
			Pinger:  &canned.Pinger{Output: []byte("192.0.2.10 : 10.00\n")},
			Clock:   clock.NewFake(time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)),
			Resolve: func(context.Context, string, string) ([]net.IP, error) {
				return nil, errors.New("literal target looked up DNS")
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		got, err := col.Collect(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if got.Problem != nil || hasIP(got, "192.0.2.10") {
			t.Fatalf("result %+v", got)
		}
	})
}

func TestResolveParentCancel(t *testing.T) {
	t.Run("ping: cancelling the parent during lookup stores nothing", func(t *testing.T) {
		entered := make(chan struct{})
		col := hostnameCollector(t, 5*time.Second, func(ctx context.Context, network, host string) ([]net.IP, error) {
			close(entered)
			<-ctx.Done()
			return nil, ctx.Err()
		})
		ctx, cancel := context.WithCancel(context.Background())
		errCh := make(chan error, 1)
		go func() {
			_, err := col.Collect(ctx)
			errCh <- err
		}()
		select {
		case <-entered:
		case <-time.After(time.Second):
			t.Fatal("lookup did not start")
		}
		cancel()
		select {
		case err := <-errCh:
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("collect error %v", err)
			}
		case <-time.After(time.Second):
			t.Fatal("cancel during lookup did not return")
		}
	})
}

func TestBlockedDNSDoesNotStallOtherCollector(t *testing.T) {
	t.Run("ping: a blocked DNS lookup does not stall the next collector", func(t *testing.T) {
		release := make(chan struct{})
		var once sync.Once
		unlatch := func() { once.Do(func() { close(release) }) }
		var lookupReturned atomic.Bool
		entered := make(chan struct{})
		col := hostnameCollector(t, 5*time.Second, func(ctx context.Context, network, host string) ([]net.IP, error) {
			close(entered)
			select {
			case <-ctx.Done():
				lookupReturned.Store(true)
				return nil, ctx.Err()
			case <-release:
				lookupReturned.Store(true)
				return []net.IP{net.ParseIP("192.0.2.20")}, nil
			}
		})
		otherStarted := make(chan struct{})
		other := &markCollector{name: "other", started: otherStarted, when: time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)}
		store, err := mem.Open()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := store.Close(); err != nil {
				t.Error(err)
			}
		})
		sched, err := collect.New(collect.Options{
			Store:      store,
			Notifier:   null.Notifier{},
			Clock:      clock.NewFake(other.when),
			Interval:   time.Minute,
			Collectors: []collect.Collector{col, other},
		})
		if err != nil {
			t.Fatal(err)
		}
		errCh := make(chan error, 1)
		done := make(chan struct{})
		go func() {
			errCh <- sched.Poll(context.Background())
			close(done)
		}()
		t.Cleanup(func() {
			unlatch()
			<-done
		})
		select {
		case <-entered:
		case <-time.After(time.Second):
			t.Fatal("lookup did not start")
		}
		select {
		case <-otherStarted:
		case <-time.After(300 * time.Millisecond):
			t.Fatal("second collector waited for DNS")
		}
		if lookupReturned.Load() {
			t.Fatal("DNS returned before the second collector ran")
		}
		unlatch()
		select {
		case err := <-errCh:
			if err != nil {
				t.Fatal(err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("poll did not finish after DNS returned")
		}
		ctx := context.Background()
		loss, err := store.QuerySamples(ctx, ping.Series(ping.SeriesLoss, "dns"), time.Time{}, time.Time{})
		if err != nil {
			t.Fatal(err)
		}
		if len(loss) != 1 || loss[0].Value != 0 {
			t.Fatalf("loss %+v", loss)
		}
		ip, err := store.QuerySamples(ctx, model.Series{
			Name: model.MetricTargetIP,
			Labels: []model.Label{
				{Name: model.LabelTarget, Value: "dns"},
				{Name: model.LabelIP, Value: "192.0.2.20"},
			},
		}, time.Time{}, time.Time{})
		if err != nil {
			t.Fatal(err)
		}
		if len(ip) != 1 {
			t.Fatalf("ip %+v", ip)
		}
		got, err := store.QuerySamples(ctx, other.series(), time.Time{}, time.Time{})
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != 1 {
			t.Fatalf("other %+v", got)
		}
	})
}

func hostnameCollector(t *testing.T, timeout time.Duration, resolve func(context.Context, string, string) ([]net.IP, error)) *ping.Collector {
	t.Helper()
	col, err := ping.New(ping.Options{
		Name:    "dns",
		Address: "dns.example",
		Count:   1,
		Period:  time.Millisecond,
		Timeout: timeout,
		Pinger:  &canned.Pinger{Output: []byte("dns.example : 10.00\n")},
		Clock:   clock.NewFake(time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)),
		Resolve: resolve,
	})
	if err != nil {
		t.Fatal(err)
	}
	return col
}

func sampleValues(res collect.Result) map[string]float64 {
	out := make(map[string]float64, len(res.Samples))
	for _, sample := range res.Samples {
		out[sample.Series.Name] = sample.Value
	}
	return out
}

func hasIP(res collect.Result, ip string) bool {
	for _, sample := range res.Samples {
		if sample.Series.Name != model.MetricTargetIP {
			continue
		}
		for _, label := range sample.Series.Labels {
			if label.Name == model.LabelIP && label.Value == ip {
				return true
			}
		}
	}
	return false
}

func waitLookupCalls(t *testing.T, calls *atomic.Int32, n int32) {
	t.Helper()
	deadline := time.Now().Add(time.Second)
	for calls.Load() < n {
		if time.Now().After(deadline) {
			t.Fatalf("lookups = %d, want %d", calls.Load(), n)
		}
		time.Sleep(time.Millisecond)
	}
}

type markCollector struct {
	name    string
	started chan struct{}
	when    time.Time
	calls   atomic.Int32
}

func (m *markCollector) Name() string { return m.name }

func (m *markCollector) series() model.Series {
	return model.Series{Name: "other", Labels: []model.Label{{Name: "target", Value: m.name}}}
}

func (m *markCollector) Collect(ctx context.Context) (collect.Result, error) {
	if err := ctx.Err(); err != nil {
		return collect.Result{}, err
	}
	m.calls.Add(1)
	close(m.started)
	return collect.Result{Success: true, Samples: []model.Sample{{
		Series: m.series(),
		Time:   m.when,
		Value:  1,
	}}}, nil
}

func TestNewRejects(t *testing.T) {
	if _, err := ping.New(ping.Options{Address: "192.0.2.10", Count: 1, Period: time.Millisecond, Timeout: time.Millisecond}); err == nil {
		t.Fatal("missing name")
	}
	if _, err := ping.New(ping.Options{Name: "pi", Address: "192.0.2.10", Period: time.Millisecond, Timeout: time.Millisecond}); err == nil {
		t.Fatal("missing count")
	}
}
