// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package web

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/seanmcadam/barnacle/internal/collect/snmp"
	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/model"
	"github.com/seanmcadam/barnacle/internal/probe"
	"github.com/seanmcadam/barnacle/internal/probe/fake"
	"github.com/seanmcadam/barnacle/internal/storage"
)

func TestRecordScanSamples(t *testing.T) {
	now := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	counters := []snmp.IfaceCounters{{
		Name: "eth0", Index: 1, InOctets: 1000, OutOctets: 2000, InWidth: 64, OutWidth: 64,
		InErrors: 1, OutErrors: 2, HasIn: true, HasOut: true, HasInErr: true, HasOutErr: true,
	}}
	later := []snmp.IfaceCounters{{
		Name: "eth0", Index: 1, InOctets: 3000, OutOctets: 5000, InWidth: 64, OutWidth: 64,
		InErrors: 3, OutErrors: 6, HasIn: true, HasOut: true, HasInErr: true, HasOutErr: true,
	}}

	t.Run("scan: a missing SNMP walk leaves samples unrecorded", func(t *testing.T) {
		s := scanSampleServer(t, now, nil)
		s.recordScanSamples(context.Background(), "192.0.2.1", "192.0.2.1", nil)
		report := &probe.Report{}
		s.recordScanSamples(context.Background(), "192.0.2.1", "192.0.2.1", report)
		if len(report.Steps) != 0 {
			t.Fatalf("steps %+v", report.Steps)
		}
	})

	t.Run("scan: a non-IP key is ignored", func(t *testing.T) {
		s := scanSampleServer(t, now, &fake.Transport{CounterSnaps: [][]snmp.IfaceCounters{counters}})
		report := scanReport(161, []string{"eth0"})
		s.recordScanSamples(context.Background(), "gateway", "192.0.2.1", report)
		if len(report.Steps) != 0 {
			t.Fatalf("steps %+v", report.Steps)
		}
	})

	t.Run("scan: names that are not interfaces skip the counter read", func(t *testing.T) {
		s := scanSampleServer(t, now, &fake.Transport{CounterSnaps: [][]snmp.IfaceCounters{counters}})
		report := scanReport(161, []string{"???"})
		s.recordScanSamples(context.Background(), "192.0.2.1", "192.0.2.1", report)
		if !stepNamed(report, "snmp-rates") {
			t.Fatalf("steps %+v", report.Steps)
		}
	})

	t.Run("scan: a counter read error is recorded on the report", func(t *testing.T) {
		s := scanSampleServer(t, now, &fake.Transport{CounterErr: errors.New("snmp timeout")})
		report := scanReport(0, []string{"eth0"})
		s.recordScanSamples(context.Background(), "192.0.2.1", "192.0.2.1", report)
		if !stepNamed(report, "snmp-rates") {
			t.Fatalf("steps %+v", report.Steps)
		}
	})

	t.Run("scan: an empty counter read writes nothing", func(t *testing.T) {
		s := scanSampleServer(t, now, &fake.Transport{})
		report := scanReport(161, []string{"eth0"})
		s.recordScanSamples(context.Background(), "192.0.2.1", "192.0.2.1", report)
		if len(report.Interfaces) != 0 {
			t.Fatalf("interfaces %+v", report.Interfaces)
		}
	})

	t.Run("scan: a cancelled wait keeps the first counters", func(t *testing.T) {
		s := scanSampleServer(t, now, &fake.Transport{CounterSnaps: [][]snmp.IfaceCounters{counters}})
		s.sampleWait = func(context.Context, time.Duration) error { return context.Canceled }
		report := scanReport(161, []string{"eth0"})
		s.recordScanSamples(context.Background(), "192.0.2.1", "192.0.2.1", report)
		if len(report.Interfaces) != 1 || report.Interfaces[0].Name != "eth0" {
			t.Fatalf("interfaces %+v", report.Interfaces)
		}
	})

	t.Run("scan: a failed second read keeps the first counters", func(t *testing.T) {
		tr := &seqCounters{snaps: [][]snmp.IfaceCounters{counters}, errAt: 2, err: errors.New("second read")}
		s := scanSampleServer(t, now, tr)
		report := scanReport(161, []string{"eth0"})
		s.recordScanSamples(context.Background(), "192.0.2.1", "192.0.2.1", report)
		if !stepNamed(report, "snmp-rates") {
			t.Fatalf("steps %+v", report.Steps)
		}
	})

	t.Run("scan: an empty second read keeps the first counters", func(t *testing.T) {
		tr := &seqCounters{snaps: [][]snmp.IfaceCounters{counters, {}}}
		s := scanSampleServer(t, now, tr)
		report := scanReport(161, []string{"eth0"})
		s.recordScanSamples(context.Background(), "192.0.2.1", "192.0.2.1", report)
		if !stepNamed(report, "snmp-rates") {
			t.Fatalf("steps %+v", report.Steps)
		}
	})

	t.Run("scan: two counter reads write interface rates", func(t *testing.T) {
		s := scanSampleServer(t, now, &fake.Transport{CounterSnaps: [][]snmp.IfaceCounters{counters, later}})
		report := scanReport(161, []string{"eth0"})
		s.recordScanSamples(context.Background(), "192.0.2.1", "192.0.2.1", report)
		if len(report.Interfaces) != 1 || !report.Interfaces[0].OK {
			t.Fatalf("interfaces %+v steps %+v", report.Interfaces, report.Steps)
		}
		samples, err := s.store.QuerySamples(context.Background(), snmp.Series(model.MetricIfInOctets, "192.0.2.1", "eth0"), time.Time{}, time.Time{})
		if err != nil {
			t.Fatal(err)
		}
		if len(samples) == 0 {
			t.Fatal("scan wrote no rate samples")
		}
	})

	t.Run("scan: a later scan uses the held counters", func(t *testing.T) {
		s := scanSampleServer(t, now, &fake.Transport{CounterSnaps: [][]snmp.IfaceCounters{later}})
		s.counters.Put("192.0.2.1", now.Add(-time.Second), counters)
		report := scanReport(161, []string{"eth0"})
		s.recordScanSamples(context.Background(), "192.0.2.1", "192.0.2.1", report)
		if len(report.Interfaces) != 1 || !report.Interfaces[0].OK {
			t.Fatalf("interfaces %+v", report.Interfaces)
		}
	})

	t.Run("scan: a store write error is recorded", func(t *testing.T) {
		s := scanSampleServer(t, now, &fake.Transport{CounterSnaps: [][]snmp.IfaceCounters{counters, later}})
		s.store = failAppendStore{Store: s.store, err: errors.New("disk full")}
		report := scanReport(161, []string{"eth0"})
		s.recordScanSamples(context.Background(), "192.0.2.1", "192.0.2.1", report)
		if !stepNamed(report, "snmp-rates") {
			t.Fatalf("steps %+v", report.Steps)
		}
	})
}

func TestWaitSampleHonorsContext(t *testing.T) {
	s := scanSampleServer(t, time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC), nil)
	s.sampleWait = nil
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := s.waitSample(ctx, time.Second); !errors.Is(err, context.Canceled) {
		t.Fatalf("err %v", err)
	}
	if err := s.waitSample(context.Background(), 0); err != nil {
		t.Fatal(err)
	}
}

func scanSampleServer(t *testing.T, now time.Time, tr probe.Transport) *Server {
	t.Helper()
	f := newFixture(t, now)
	srv, err := New(Options{
		Store: f.store, Config: f.cfg, Clock: f.clk, Auth: f.authn,
		Transport: tr,
		SampleWait: func(ctx context.Context, d time.Duration) error {
			f.clk.Advance(d)
			return ctx.Err()
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return srv
}

func scanReport(port int, ifaces []string) *probe.Report {
	return &probe.Report{SNMP: &probe.SNMPFacts{Interfaces: ifaces, Port: port, Version: config.SNMPV2c, Community: "public"}}
}

func stepNamed(report *probe.Report, name string) bool {
	for _, step := range report.Steps {
		if step.Name == name {
			return true
		}
	}
	return false
}

type seqCounters struct {
	fake.Transport
	snaps [][]snmp.IfaceCounters
	n     int
	errAt int
	err   error
}

func (s *seqCounters) SNMPCounters(ctx context.Context, host string, port int, facts probe.SNMPFacts, ifaces []snmp.Iface) ([]snmp.IfaceCounters, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.n++
	if s.errAt > 0 && s.n == s.errAt {
		return nil, s.err
	}
	if len(s.snaps) == 0 {
		return nil, nil
	}
	i := s.n - 1
	if i >= len(s.snaps) {
		i = len(s.snaps) - 1
	}
	return append([]snmp.IfaceCounters(nil), s.snaps[i]...), nil
}

type failAppendStore struct {
	storage.Store
	err error
}

func (s failAppendStore) AppendSamples(context.Context, []model.Sample) error {
	return s.err
}
