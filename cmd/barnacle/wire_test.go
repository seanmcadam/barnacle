// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package main

import (
	"bytes"
	"context"
	"errors"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/seanmcadam/barnacle/internal/clock"
	"github.com/seanmcadam/barnacle/internal/collect"
	"github.com/seanmcadam/barnacle/internal/collect/ping"
	"github.com/seanmcadam/barnacle/internal/collect/ping/canned"
	"github.com/seanmcadam/barnacle/internal/collect/snmp"
	"github.com/seanmcadam/barnacle/internal/collect/snmp/fake"
	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/model"
	"github.com/seanmcadam/barnacle/internal/storage"
	"github.com/seanmcadam/barnacle/internal/storage/mem"
)

type partCollector struct {
	name    string
	result  collect.Result
	err     error
	collect func(context.Context) (collect.Result, error)
}

func (p partCollector) Name() string { return p.name }

func (p partCollector) Identity() string { return p.name }

func (p partCollector) Collect(ctx context.Context) (collect.Result, error) {
	if p.collect != nil {
		return p.collect(ctx)
	}
	if err := ctx.Err(); err != nil {
		return collect.Result{}, err
	}
	return p.result, p.err
}

func sample(series string, value float64) model.Sample {
	return model.Sample{
		Series: model.Series{Name: series, Labels: []model.Label{{Name: model.LabelTarget, Value: "pc"}}},
		Time:   time.Date(2026, 12, 21, 1, 0, 0, 0, time.UTC),
		Value:  value,
	}
}

func TestJoinedCollectNoProblems(t *testing.T) {
	pingSample := sample("ping_loss_percent", 0)
	sshSample := sample("ssh_load1", 0.4)
	smartAlert := model.Alert{Target: "pc", Name: "smart", Message: "realloc"}
	col := joinCollectors("pc",
		partCollector{name: "ping", result: collect.Result{Success: true, Samples: []model.Sample{pingSample}}},
		partCollector{name: "ssh", result: collect.Result{Success: true, Samples: []model.Sample{sshSample}, Alerts: []model.Alert{smartAlert}}},
	)
	got, err := col.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !got.Success {
		t.Fatal("success from ping was lost")
	}
	if got.Problem != nil {
		t.Fatalf("problem %v", got.Problem)
	}
	if len(got.Samples) != 2 || got.Samples[0].Series.Name != pingSample.Series.Name || got.Samples[1].Series.Name != sshSample.Series.Name {
		t.Fatalf("samples %+v", got.Samples)
	}
	if len(got.Alerts) != 1 || got.Alerts[0].Message != smartAlert.Message {
		t.Fatalf("alerts %+v", got.Alerts)
	}
}

func TestJoinedCollectSingleProblem(t *testing.T) {
	pingProblem := errors.New("ping: no summary")
	snmpProblem := errors.New("snmp: timeout")
	sshProblem := errors.New("ssh: permission denied")
	cases := []struct {
		name  string
		parts []collect.Collector
		want  error
	}{
		{
			name: "first collector",
			parts: []collect.Collector{
				partCollector{name: "ping", result: collect.Result{Success: false, Problem: pingProblem, Samples: []model.Sample{sample("ping_loss_percent", 100)}}},
				partCollector{name: "ssh", collect: func(context.Context) (collect.Result, error) {
					t.Error("ssh ran after a failed ping")
					return collect.Result{}, nil
				}},
			},
			want: pingProblem,
		},
		{
			name: "later collector",
			parts: []collect.Collector{
				partCollector{name: "ping", result: collect.Result{Success: true, Samples: []model.Sample{sample("ping_loss_percent", 0)}}},
				partCollector{name: "ssh", result: collect.Result{Success: true, Problem: sshProblem}},
			},
			want: sshProblem,
		},
		{
			name: "middle collector",
			parts: []collect.Collector{
				partCollector{name: "ping", result: collect.Result{Success: true}},
				partCollector{name: "snmp", result: collect.Result{Success: true, Problem: snmpProblem}},
				partCollector{name: "ssh", result: collect.Result{Success: true}},
			},
			want: snmpProblem,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := joinCollectors("pc", tc.parts...).Collect(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if got.Problem == nil {
				t.Fatal("missing problem")
			}
			if !errors.Is(got.Problem, tc.want) {
				t.Fatalf("problem %v, want %v", got.Problem, tc.want)
			}
			if got.Problem.Error() != tc.want.Error() {
				t.Fatalf("problem %q, want %q", got.Problem, tc.want)
			}
		})
	}
}

func TestJoinedCollectKeepsEveryProblem(t *testing.T) {
	pingProblem := errors.New("ping: no summary")
	snmpProblem := errors.New("snmp: timeout")
	sshProblem := errors.New("ssh: permission denied")
	smartProblem := errors.New("smart: no scan output")
	col := joinCollectors("pc",
		partCollector{name: "ping", result: collect.Result{
			Success: true,
			Problem: pingProblem,
			Samples: []model.Sample{sample("ping_unreachable", 0)},
		}},
		partCollector{name: "snmp", result: collect.Result{Success: true, Problem: snmpProblem}},
		partCollector{name: "ssh", result: collect.Result{Success: true, Problem: sshProblem}},
		partCollector{name: "smart", result: collect.Result{
			Success: true,
			Problem: smartProblem,
			Alerts:  []model.Alert{{Target: "pc", Name: "smart", Message: "realloc"}},
		}},
	)
	got, err := col.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !got.Success {
		t.Fatal("later problem cleared ping liveness")
	}
	if got.Problem == nil {
		t.Fatal("missing joined problem")
	}
	text := got.Problem.Error()
	for _, problem := range []error{pingProblem, snmpProblem, sshProblem, smartProblem} {
		if !errors.Is(got.Problem, problem) {
			t.Fatalf("problem %q missing %q", text, problem)
		}
		if !strings.Contains(text, problem.Error()) {
			t.Fatalf("problem %q missing text %q", text, problem)
		}
	}
	if len(got.Samples) != 1 || got.Samples[0].Series.Name != "ping_unreachable" {
		t.Fatalf("samples %+v", got.Samples)
	}
	if len(got.Alerts) != 1 || got.Alerts[0].Name != "smart" {
		t.Fatalf("alerts %+v", got.Alerts)
	}
}

func TestJoinedCollectUpPingKeepsSSHProblem(t *testing.T) {
	col := joinCollectors("pc",
		partCollector{name: "ping", result: collect.Result{Success: true, Problem: errors.New("ping: no summary")}},
		partCollector{name: "ssh", result: collect.Result{Success: true, Problem: errors.New("ssh: permission denied")}},
	)
	got, err := col.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got.Problem == nil {
		t.Fatal("missing problem")
	}
	text := got.Problem.Error()
	if !strings.Contains(text, "ping: no summary") {
		t.Fatalf("problem %q missing ping", text)
	}
	if !strings.Contains(text, "ssh: permission denied") {
		t.Fatalf("problem %q missing ssh permission denied", text)
	}
}

func TestJoinedCollectReturnsHardError(t *testing.T) {
	want := errors.New("context canceled")
	col := joinCollectors("pc",
		partCollector{name: "ping", result: collect.Result{Success: true, Samples: []model.Sample{sample("ping_loss_percent", 0)}}},
		partCollector{name: "ssh", err: want},
	)
	got, err := col.Collect(context.Background())
	if !errors.Is(err, want) {
		t.Fatalf("err %v", err)
	}
	if got.Problem != nil || len(got.Samples) != 0 {
		t.Fatalf("stored partial result %+v", got)
	}
}

func TestJoinCollectorsSinglePart(t *testing.T) {
	part := partCollector{name: "ping", result: collect.Result{Success: true}}
	col := joinCollectors("pc", part)
	if _, ok := col.(partCollector); !ok {
		t.Fatalf("single part wrapped as %T", col)
	}
}

func TestRecheckRunsPreflightOnSSHPermission(t *testing.T) {
	var buf bytes.Buffer
	ran := 0
	inner := joinCollectors("pc",
		partCollector{name: "ping", result: collect.Result{Success: true}},
		partCollector{name: "ssh", result: collect.Result{Success: true, Problem: errors.New("ssh: permission denied")}},
	)
	col := &recheck{
		name:  "pc",
		inner: inner,
		log:   log.New(&buf, "", 0),
		run:   func(context.Context) { ran++ },
	}
	got, err := col.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got.Problem == nil || !strings.Contains(got.Problem.Error(), "permission denied") {
		t.Fatalf("problem %v", got.Problem)
	}
	if ran != 1 {
		t.Fatalf("preflight runs %d", ran)
	}
	if !strings.Contains(buf.String(), "running preflight") {
		t.Fatalf("log %q", buf.String())
	}

	if _, err := col.Collect(context.Background()); err != nil {
		t.Fatal(err)
	}
	if ran != 1 {
		t.Fatalf("preflight ran again: %d", ran)
	}
}

func TestRecheckSkipsPreflightWithoutPermissionDenied(t *testing.T) {
	ran := 0
	inner := joinCollectors("pc",
		partCollector{name: "ping", result: collect.Result{Success: true}},
		partCollector{name: "ssh", result: collect.Result{Success: true, Problem: errors.New("ssh: connection refused")}},
	)
	col := &recheck{name: "pc", inner: inner, run: func(context.Context) { ran++ }}
	if _, err := col.Collect(context.Background()); err != nil {
		t.Fatal(err)
	}
	if ran != 0 {
		t.Fatalf("preflight runs %d", ran)
	}
}

func TestRecheckSkipsPreflightWhenPingFails(t *testing.T) {
	ran := 0
	var sshCalls atomic.Int32
	inner := joinCollectors("pc",
		partCollector{name: "ping", result: collect.Result{Success: false, Problem: errors.New("ping: no reply")}},
		partCollector{name: "ssh", collect: func(context.Context) (collect.Result, error) {
			sshCalls.Add(1)
			return collect.Result{Success: true, Problem: errors.New("ssh: permission denied")}, nil
		}},
	)
	col := &recheck{name: "pc", inner: inner, run: func(context.Context) { ran++ }}
	got, err := col.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if sshCalls.Load() != 0 || ran != 0 {
		t.Fatalf("ssh calls %d preflight %d", sshCalls.Load(), ran)
	}
	if got.Success || got.Problem == nil || strings.Contains(got.Problem.Error(), "permission denied") {
		t.Fatalf("result %+v", got)
	}
}

func TestJoinedServiceHierarchy(t *testing.T) {
	pingSample := sample("ping_unreachable", 1)
	snmpSample := sample("if_in_octets_per_second", 10)
	sshSample := sample("ssh_load1", 0.4)
	httpSample := sample("http_total_ms", 20)
	snmpAlert := model.Alert{Target: "pc", Name: "bandwidth-in/eth0", Message: "high"}

	t.Run("joined: a failed ping skips SNMP, SSH, and HTTP on that target", func(t *testing.T) {
		var snmpCalls, sshCalls, httpCalls atomic.Int32
		col := joinCollectors("pc",
			partCollector{name: "ping", result: collect.Result{Success: false, Samples: []model.Sample{pingSample}}},
			countingPart("snmp", &snmpCalls, collect.Result{Success: true, Samples: []model.Sample{snmpSample}, Alerts: []model.Alert{snmpAlert}}),
			countingPart("ssh", &sshCalls, collect.Result{Success: true, Samples: []model.Sample{sshSample}, Problem: errors.New("ssh: permission denied")}),
			countingPart("http", &httpCalls, collect.Result{Success: false, Samples: []model.Sample{httpSample}, Problem: errors.New("http: timeout")}),
		)
		got, err := col.Collect(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if snmpCalls.Load() != 0 || sshCalls.Load() != 0 || httpCalls.Load() != 0 {
			t.Fatalf("calls snmp %d ssh %d http %d", snmpCalls.Load(), sshCalls.Load(), httpCalls.Load())
		}
		if got.Success || len(got.Samples) != 1 || got.Samples[0].Series.Name != pingSample.Series.Name {
			t.Fatalf("result %+v", got)
		}
	})

	t.Run("joined: a failed ping finishes without waiting on the SNMP or SSH timeout", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		var started atomic.Int32
		col := joinCollectors("pc",
			partCollector{name: "ping", result: collect.Result{Success: false, Samples: []model.Sample{pingSample}}},
			blockingPart("snmp", &started),
			blockingPart("ssh", &started),
		)
		done := make(chan collect.Result, 1)
		errCh := make(chan error, 1)
		go func() {
			got, err := col.Collect(ctx)
			if err != nil {
				errCh <- err
				return
			}
			done <- got
		}()
		select {
		case err := <-errCh:
			t.Fatal(err)
		case got := <-done:
			if started.Load() != 0 {
				t.Fatalf("downstream started %d times", started.Load())
			}
			if got.Success || len(got.Samples) != 1 {
				t.Fatalf("result %+v", got)
			}
		case <-time.After(500 * time.Millisecond):
			cancel()
			t.Fatal("joined waited on SNMP or SSH")
		}
	})

	t.Run("joined: a successful ping still runs the configured downstream checks", func(t *testing.T) {
		var order []string
		part := func(name string, res collect.Result) collect.Collector {
			return partCollector{name: name, collect: func(context.Context) (collect.Result, error) {
				order = append(order, name)
				return res, nil
			}}
		}
		// A reachable burst with partial loss is still a successful gate.
		col := joinCollectors("pc",
			part("ping", collect.Result{Success: true, Samples: []model.Sample{sample("ping_loss_percent", 40)}}),
			part("snmp", collect.Result{Success: true, Samples: []model.Sample{snmpSample}}),
			part("ssh", collect.Result{Success: true, Samples: []model.Sample{sshSample}}),
			part("http", collect.Result{Success: true, Samples: []model.Sample{httpSample}}),
		)
		got, err := col.Collect(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if !got.Success {
			t.Fatal("ping success was lost")
		}
		if strings.Join(order, ",") != "ping,snmp,ssh,http" {
			t.Fatalf("order %q", order)
		}
		if len(got.Samples) != 4 {
			t.Fatalf("samples %+v", got.Samples)
		}
	})

	t.Run("joined: a skipped check follows the accepted skipped-state rule", func(t *testing.T) {
		pingProblem := errors.New("ping: no reply")
		col := joinCollectors("pc",
			partCollector{name: "ping", result: collect.Result{
				Success: false,
				Problem: pingProblem,
				Samples: []model.Sample{pingSample},
			}},
			partCollector{name: "snmp", result: collect.Result{
				Success: true,
				Problem: errors.New("snmp: timeout"),
				Samples: []model.Sample{snmpSample},
				Alerts:  []model.Alert{snmpAlert},
			}},
			partCollector{name: "ssh", result: collect.Result{
				Problem: errors.New("ssh: timeout"),
				Samples: []model.Sample{sshSample},
			}},
		)
		got, err := col.Collect(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if got.Success {
			t.Fatal("gate success")
		}
		if len(got.Samples) != 1 || got.Samples[0].Series.Name != "ping_unreachable" || got.Samples[0].Value != 1 {
			t.Fatalf("samples %+v", got.Samples)
		}
		if len(got.Alerts) != 0 {
			t.Fatalf("alerts %+v", got.Alerts)
		}
		if got.Problem == nil || !errors.Is(got.Problem, pingProblem) || strings.Contains(got.Problem.Error(), "timeout") {
			t.Fatalf("problem %v", got.Problem)
		}
	})
}

func countingPart(name string, calls *atomic.Int32, res collect.Result) collect.Collector {
	return partCollector{name: name, collect: func(context.Context) (collect.Result, error) {
		calls.Add(1)
		return res, nil
	}}
}

func blockingPart(name string, started *atomic.Int32) collect.Collector {
	return partCollector{name: name, collect: func(ctx context.Context) (collect.Result, error) {
		started.Add(1)
		timer := time.NewTimer(5 * time.Second)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return collect.Result{}, ctx.Err()
		case <-timer.C:
			return collect.Result{Problem: errors.New(name + ": timed out")}, nil
		}
	}}
}

func TestPollSkipsSNMPWhenPingUnavailable(t *testing.T) {
	t.Run("joined: a failed ping finishes without waiting on the SNMP or SSH timeout", func(t *testing.T) {
		ctx := context.Background()
		store := openGateStore(t)
		dialer := &gateDialer{delay: 5 * time.Second}
		sched := gateScheduler(t, store, "192.0.2.1", []byte("192.0.2.1 : -\n"), dialer)
		start := time.Now()
		if err := sched.Poll(ctx); err != nil {
			t.Fatal(err)
		}
		if elapsed := time.Since(start); elapsed >= time.Second {
			t.Fatalf("poll took %s", elapsed)
		}
		if dialer.calls.Load() != 0 {
			t.Fatalf("snmp dials %d", dialer.calls.Load())
		}
		outages, err := store.ListOutages(ctx, "192.0.2.1")
		if err != nil {
			t.Fatal(err)
		}
		if len(outages) != 1 || outages[0].Target != "192.0.2.1" || !outages[0].End.IsZero() {
			t.Fatalf("outages %+v", outages)
		}
		samples, err := store.QuerySamples(ctx, ping.Series(ping.SeriesUnreachable, "192.0.2.1"), time.Time{}, time.Time{})
		if err != nil {
			t.Fatal(err)
		}
		if len(samples) != 1 || samples[0].Value != 1 {
			t.Fatalf("ping samples %+v", samples)
		}
		rates, err := store.QuerySamples(ctx, snmp.Series(model.MetricIfInOctets, "192.0.2.1", "eth0"), time.Time{}, time.Time{})
		if err != nil {
			t.Fatal(err)
		}
		if len(rates) != 0 {
			t.Fatalf("snmp samples %+v", rates)
		}
		alerts, err := store.QueryAlerts(ctx, time.Time{}, time.Time{})
		if err != nil {
			t.Fatal(err)
		}
		if len(alerts) != 1 || alerts[0].Target != "192.0.2.1" || alerts[0].Name != "updown" {
			t.Fatalf("alerts %+v", alerts)
		}
	})

	t.Run("joined: a successful ping still runs the configured downstream checks", func(t *testing.T) {
		ctx := context.Background()
		store := openGateStore(t)
		dialer := fake.New(fake.Snapshot{
			InOctets:  map[int]uint64{1: 0},
			OutOctets: map[int]uint64{1: 0},
			InErrors:  map[int]uint64{1: 0},
			OutErrors: map[int]uint64{1: 0},
		})
		sched := gateScheduler(t, store, "192.0.2.10", []byte("192.0.2.10 : 1.00\n"), dialer)
		if err := sched.Poll(ctx); err != nil {
			t.Fatal(err)
		}
		if len(dialer.Gets) == 0 && len(dialer.Walks) == 0 {
			t.Fatal("snmp was not polled")
		}
		outages, err := store.ListOutages(ctx, "192.0.2.10")
		if err != nil {
			t.Fatal(err)
		}
		if len(outages) != 0 {
			t.Fatalf("outages %+v", outages)
		}
	})
}

func openGateStore(t *testing.T) storage.Store {
	t.Helper()
	store, err := mem.Open()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return store
}

func gateScheduler(t *testing.T, store storage.Store, address string, output []byte, dialer snmp.Dialer) *collect.Scheduler {
	t.Helper()
	cfg := config.Default()
	cfg.Interval = "30s"
	cfg.Ping.Count = 1
	cfg.Ping.Period = "50ms"
	cfg.Ping.Timeout = "200ms"
	cfg.Targets = []config.Target{{
		Name:      "device",
		Address:   address,
		Display:   config.DisplayStatus,
		DownAfter: 1,
		UpAfter:   1,
		SNMP: &config.SNMP{
			Port: 161, Version: "2c", Community: "public", Timeout: "5s", Retries: 1,
			Interfaces: []config.Interface{{Name: "eth0", Index: 1}},
		},
	}}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	sched, err := buildSchedulerWith(cfg, store, clock.NewFake(time.Date(2026, 12, 21, 1, 0, 0, 0, time.UTC)), nil, &canned.Pinger{Output: output}, dialer, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	return sched
}

type gateDialer struct {
	calls atomic.Int32
	delay time.Duration
}

type addressPing struct {
	mu  sync.Mutex
	out map[string][]byte
	got []string
}

func (p *addressPing) Ping(ctx context.Context, spec ping.Spec) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.got = append(p.got, spec.Address)
	line := p.out[spec.Address]
	if line == nil {
		return nil, errors.New("ping: no script for " + spec.Address)
	}
	return append([]byte(nil), line...), nil
}

func (p *addressPing) count(address string) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	n := 0
	for _, got := range p.got {
		if got == address {
			n++
		}
	}
	return n
}

func hierarchyScheduler(t *testing.T, store storage.Store, pinger ping.Pinger, dialer snmp.Dialer) *collect.Scheduler {
	t.Helper()
	cfg := config.Default()
	cfg.Interval = "30s"
	cfg.Ping.Count = 1
	cfg.Ping.Period = "50ms"
	cfg.Ping.Timeout = "200ms"
	cfg.Targets = []config.Target{
		{Name: "gateway", Address: "192.0.2.1", Display: config.DisplayStatus, DownAfter: 1, UpAfter: 1},
		{Name: "switch", Address: "192.0.2.2", Display: config.DisplayStatus, DownAfter: 1, UpAfter: 1, DependsOn: "192.0.2.1"},
		{Name: "camera", Address: "192.0.2.3", Display: config.DisplayStatus, DownAfter: 1, UpAfter: 1, DependsOn: "192.0.2.2", SNMP: &config.SNMP{
			Port: 161, Version: "2c", Community: "public", Timeout: "5s", Retries: 1,
			Interfaces: []config.Interface{{Name: "eth0", Index: 1}},
		}},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	sched, err := buildSchedulerWith(cfg, store, clock.NewFake(time.Date(2026, 12, 21, 1, 0, 0, 0, time.UTC)), nil, pinger, dialer, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	return sched
}

func pingLine(address string, up bool) []byte {
	if up {
		return []byte(address + " : 1.00\n")
	}
	return []byte(address + " : -\n")
}

func TestDeviceReachability(t *testing.T) {
	when := time.Date(2026, 12, 21, 1, 0, 0, 0, time.UTC)
	ctx := context.Background()

	script := func(gatewayUp bool) *addressPing {
		return &addressPing{out: map[string][]byte{
			"192.0.2.1": pingLine("192.0.2.1", gatewayUp),
			"192.0.2.2": pingLine("192.0.2.2", true),
			"192.0.2.3": pingLine("192.0.2.3", true),
		}}
	}

	t.Run("scheduler: a down gateway skips ping and later checks on devices that depend on it", func(t *testing.T) {
		store := openGateStore(t)
		if err := store.PutOutage(ctx, model.Outage{Target: "192.0.2.1", Start: when.Add(-time.Minute)}); err != nil {
			t.Fatal(err)
		}
		pinger := script(false)
		dialer := fake.New(fake.Snapshot{})
		sched := hierarchyScheduler(t, store, pinger, dialer)
		started := time.Now()
		if err := sched.Poll(ctx); err != nil {
			t.Fatal(err)
		}
		if time.Since(started) >= time.Second {
			t.Fatalf("poll took %s", time.Since(started))
		}
		if pinger.count("192.0.2.1") != 1 || pinger.count("192.0.2.2") != 0 || pinger.count("192.0.2.3") != 0 {
			t.Fatalf("pings %v", pinger.got)
		}
		if len(dialer.Gets) != 0 || len(dialer.Walks) != 0 {
			t.Fatalf("snmp gets %d walks %d", len(dialer.Gets), len(dialer.Walks))
		}
		for _, id := range []string{"192.0.2.2", "192.0.2.3"} {
			outages, err := store.ListOutages(ctx, id)
			if err != nil {
				t.Fatal(err)
			}
			if len(outages) != 0 {
				t.Fatalf("%s outages %+v", id, outages)
			}
			samples, err := store.QuerySamples(ctx, ping.Series(ping.SeriesUnreachable, id), time.Time{}, time.Time{})
			if err != nil {
				t.Fatal(err)
			}
			if len(samples) != 0 {
				t.Fatalf("%s samples %+v", id, samples)
			}
		}
		rates, err := store.QuerySamples(ctx, snmp.Series(model.MetricIfInOctets, "192.0.2.3", "eth0"), time.Time{}, time.Time{})
		if err != nil {
			t.Fatal(err)
		}
		if len(rates) != 0 {
			t.Fatalf("snmp samples %+v", rates)
		}
	})

	t.Run("scheduler: an up gateway still polls the downstream devices", func(t *testing.T) {
		store := openGateStore(t)
		pinger := script(true)
		dialer := fake.New(fake.Snapshot{
			InOctets:  map[int]uint64{1: 0},
			OutOctets: map[int]uint64{1: 0},
			InErrors:  map[int]uint64{1: 0},
			OutErrors: map[int]uint64{1: 0},
		})
		sched := hierarchyScheduler(t, store, pinger, dialer)
		if err := sched.Poll(ctx); err != nil {
			t.Fatal(err)
		}
		if pinger.count("192.0.2.1") != 1 || pinger.count("192.0.2.2") != 1 || pinger.count("192.0.2.3") != 1 {
			t.Fatalf("pings %v", pinger.got)
		}
		if len(dialer.Gets) == 0 && len(dialer.Walks) == 0 {
			t.Fatal("snmp was not polled")
		}
		for _, id := range []string{"192.0.2.1", "192.0.2.2", "192.0.2.3"} {
			outages, err := store.ListOutages(ctx, id)
			if err != nil {
				t.Fatal(err)
			}
			if len(outages) != 0 {
				t.Fatalf("%s outages %+v", id, outages)
			}
		}
	})

	t.Run("scheduler: an upstream that comes back up checks the downstream devices again", func(t *testing.T) {
		store := openGateStore(t)
		if err := store.PutOutage(ctx, model.Outage{Target: "192.0.2.1", Start: when.Add(-time.Minute)}); err != nil {
			t.Fatal(err)
		}
		pinger := script(true)
		dialer := fake.New(fake.Snapshot{
			InOctets:  map[int]uint64{1: 0},
			OutOctets: map[int]uint64{1: 0},
			InErrors:  map[int]uint64{1: 0},
			OutErrors: map[int]uint64{1: 0},
		})
		sched := hierarchyScheduler(t, store, pinger, dialer)
		if err := sched.Poll(ctx); err != nil {
			t.Fatal(err)
		}
		if pinger.count("192.0.2.2") != 1 || pinger.count("192.0.2.3") != 1 {
			t.Fatalf("pings %v", pinger.got)
		}
		if len(dialer.Gets) == 0 && len(dialer.Walks) == 0 {
			t.Fatal("snmp was not polled after recovery")
		}
		outages, err := store.ListOutages(ctx, "192.0.2.1")
		if err != nil {
			t.Fatal(err)
		}
		if len(outages) != 1 || outages[0].End.IsZero() {
			t.Fatalf("gateway outage %+v", outages)
		}
		for _, id := range []string{"192.0.2.2", "192.0.2.3"} {
			rows, err := store.ListOutages(ctx, id)
			if err != nil {
				t.Fatal(err)
			}
			if len(rows) != 0 {
				t.Fatalf("%s outages %+v", id, rows)
			}
		}
	})
}

func TestDisabledCollectors(t *testing.T) {
	when := time.Date(2026, 12, 21, 1, 0, 0, 0, time.UTC)
	ctx := context.Background()

	t.Run("scheduler: a disabled target is not pinged and writes no outage", func(t *testing.T) {
		store := openGateStore(t)
		cfg := config.Default()
		cfg.Interval = "30s"
		cfg.Ping.Count = 1
		cfg.Ping.Period = "50ms"
		cfg.Ping.Timeout = "200ms"
		cfg.Targets = []config.Target{
			{Name: "pi", Address: "192.0.2.11", Display: config.DisplayStatus, DownAfter: 1, UpAfter: 1},
			{Name: "nas", Address: "192.0.2.12", Display: config.DisplayStatus, DownAfter: 1, UpAfter: 1, Disabled: true, SNMP: &config.SNMP{
				Port: 161, Version: "2c", Community: "public", Timeout: "5s", Retries: 1,
				Interfaces: []config.Interface{{Name: "eth0", Index: 1}},
			}},
		}
		cfg.SetCheck(config.Check{Name: "nas-http", Kind: config.KindHTTP, URL: "http://192.0.2.12/"})
		if err := cfg.Validate(); err != nil {
			t.Fatal(err)
		}
		pinger := &addressPing{out: map[string][]byte{
			"192.0.2.11": pingLine("192.0.2.11", true),
			"192.0.2.12": pingLine("192.0.2.12", false),
		}}
		dialer := fake.New(fake.Snapshot{})
		sched, err := buildSchedulerWith(cfg, store, clock.NewFake(when), nil, pinger, dialer, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := sched.Poll(ctx); err != nil {
			t.Fatal(err)
		}
		if pinger.count("192.0.2.11") != 1 {
			t.Fatalf("enabled target pings %v", pinger.got)
		}
		if pinger.count("192.0.2.12") != 0 {
			t.Fatalf("disabled target was pinged: %v", pinger.got)
		}
		if len(dialer.Gets) != 0 || len(dialer.Walks) != 0 {
			t.Fatalf("disabled snmp gets %d walks %d", len(dialer.Gets), len(dialer.Walks))
		}
		outages, err := store.ListOutages(ctx, "192.0.2.12")
		if err != nil {
			t.Fatal(err)
		}
		if len(outages) != 0 {
			t.Fatalf("disabled outages %+v", outages)
		}
		alerts, err := store.QueryAlerts(ctx, time.Time{}, time.Time{})
		if err != nil {
			t.Fatal(err)
		}
		for _, alert := range alerts {
			if alert.Target == "192.0.2.12" || alert.Target == "nas" || alert.Target == "nas-http" {
				t.Fatalf("disabled alert %+v", alert)
			}
		}
	})

	t.Run("scheduler: a child of a disabled parent is still pinged", func(t *testing.T) {
		store := openGateStore(t)
		if err := store.PutOutage(ctx, model.Outage{Target: "192.0.2.1", Start: when.Add(-time.Minute)}); err != nil {
			t.Fatal(err)
		}
		cfg := config.Default()
		cfg.Interval = "30s"
		cfg.Ping.Count = 1
		cfg.Ping.Period = "50ms"
		cfg.Ping.Timeout = "200ms"
		cfg.Targets = []config.Target{
			{Name: "gateway", Address: "192.0.2.1", Display: config.DisplayStatus, DownAfter: 1, UpAfter: 1, Disabled: true},
			{Name: "camera", Address: "192.0.2.10", Display: config.DisplayStatus, DownAfter: 1, UpAfter: 1, DependsOn: "192.0.2.1"},
		}
		if err := cfg.Validate(); err != nil {
			t.Fatal(err)
		}
		pinger := &addressPing{out: map[string][]byte{
			"192.0.2.1":  pingLine("192.0.2.1", false),
			"192.0.2.10": pingLine("192.0.2.10", true),
		}}
		sched, err := buildSchedulerWith(cfg, store, clock.NewFake(when), nil, pinger, nil, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := sched.Poll(ctx); err != nil {
			t.Fatal(err)
		}
		if pinger.count("192.0.2.1") != 0 {
			t.Fatalf("disabled gateway pinged: %v", pinger.got)
		}
		if pinger.count("192.0.2.10") != 1 {
			t.Fatalf("child skipped behind disabled parent: %v", pinger.got)
		}
	})
}

func TestSchedulerDependsOnPingOnly(t *testing.T) {
	ctx := context.Background()
	when := time.Date(2026, 12, 21, 1, 0, 0, 0, time.UTC)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "down", http.StatusInternalServerError)
	}))
	t.Cleanup(srv.Close)

	cfg := func() config.Config {
		out := config.Default()
		out.Interval = "30s"
		out.Ping.Count = 1
		out.Ping.Period = "50ms"
		out.Ping.Timeout = "200ms"
		out.Targets = []config.Target{
			{
				Name: "gateway", Address: "192.0.2.1", DownAfter: 1, UpAfter: 1,
				Checks: []config.Check{{
					Name: "admin", Kind: config.KindHTTP, URL: srv.URL + "/admin",
					Liveness: true, DownAfter: 1, UpAfter: 1, Timeout: "200ms",
				}},
			},
			{Name: "camera", Address: "192.0.2.10", DependsOn: "192.0.2.1", DownAfter: 1, UpAfter: 1},
		}
		return out
	}

	t.Run("scheduler: a dependent is polled when the pinged gateway answers and a liveness check is down", func(t *testing.T) {
		store := openGateStore(t)
		if err := store.PutOutage(ctx, model.Outage{Target: model.CheckTarget("127.0.0.1", "admin"), Start: when.Add(-time.Minute)}); err != nil {
			t.Fatal(err)
		}
		loaded := cfg()
		if err := loaded.Validate(); err != nil {
			t.Fatal(err)
		}
		pinger := &addressPing{out: map[string][]byte{
			"192.0.2.1":  pingLine("192.0.2.1", true),
			"192.0.2.10": pingLine("192.0.2.10", true),
		}}
		sched, err := buildSchedulerWith(loaded, store, clock.NewFake(when), nil, pinger, nil, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := sched.Poll(ctx); err != nil {
			t.Fatal(err)
		}
		if pinger.count("192.0.2.10") != 1 {
			t.Fatalf("dependent skipped while gateway ping was up: %v", pinger.got)
		}
	})

	t.Run("scheduler: a ping-down gateway still skips the dependent", func(t *testing.T) {
		store := openGateStore(t)
		if err := store.PutOutage(ctx, model.Outage{Target: "192.0.2.1", Start: when.Add(-time.Minute)}); err != nil {
			t.Fatal(err)
		}
		loaded := cfg()
		if err := loaded.Validate(); err != nil {
			t.Fatal(err)
		}
		pinger := &addressPing{out: map[string][]byte{
			"192.0.2.1":  pingLine("192.0.2.1", false),
			"192.0.2.10": pingLine("192.0.2.10", true),
		}}
		sched, err := buildSchedulerWith(loaded, store, clock.NewFake(when), nil, pinger, nil, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := sched.Poll(ctx); err != nil {
			t.Fatal(err)
		}
		if pinger.count("192.0.2.10") != 0 {
			t.Fatalf("dependent pinged while gateway was ping-down: %v", pinger.got)
		}
	})
}

func (d *gateDialer) Dial(ctx context.Context, target snmp.Target) (snmp.Client, error) {
	d.calls.Add(1)
	timer := time.NewTimer(d.delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-timer.C:
		return nil, errors.New("snmp: dial " + target.Address + ": timed out")
	}
}
