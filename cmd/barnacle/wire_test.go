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
	"strings"
	"testing"
	"time"

	"github.com/seanmcadam/barnacle/internal/collect"
	"github.com/seanmcadam/barnacle/internal/model"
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
				partCollector{name: "ssh", result: collect.Result{Success: true, Samples: []model.Sample{sample("ssh_load1", 0.2)}}},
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
			Success: false,
			Problem: pingProblem,
			Samples: []model.Sample{sample("ping_unreachable", 1)},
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
	if got.Success {
		t.Fatal("later success overwrote ping liveness")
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

func TestJoinedCollectPingProblemDoesNotHideSSH(t *testing.T) {
	col := joinCollectors("pc",
		partCollector{name: "ping", result: collect.Result{Success: false, Problem: errors.New("ping: no summary")}},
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

func TestRecheckRunsPreflightWhenPingHidesSSHPermission(t *testing.T) {
	var buf bytes.Buffer
	ran := 0
	inner := joinCollectors("pc",
		partCollector{name: "ping", result: collect.Result{Success: false, Problem: errors.New("ping: no summary")}},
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
		partCollector{name: "ping", result: collect.Result{Success: false, Problem: errors.New("ping: no summary")}},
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
