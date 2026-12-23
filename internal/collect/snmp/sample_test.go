// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package snmp_test

import (
	"context"
	"math"
	"testing"
	"time"

	"github.com/seanmcadam/barnacle/internal/collect/snmp"
	"github.com/seanmcadam/barnacle/internal/collect/snmp/fake"
	"github.com/seanmcadam/barnacle/internal/model"
	"github.com/seanmcadam/barnacle/internal/storage/mem"
)

func TestOnDemandCounterRates(t *testing.T) {
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)

	t.Run("snmp: an on-demand walk stores ifHC octet rates and error rates for each discovered interface", func(t *testing.T) {
		d := fake.New(
			fake.Snapshot{
				IfName:    map[int]string{1: "eth0", 2: "GigabitEthernet1/0/1"},
				InOctets:  map[int]uint64{1: 1000, 2: 4000},
				OutOctets: map[int]uint64{1: 2000, 2: 8000},
				InErrors:  map[int]uint64{1: 1, 2: 4},
				OutErrors: map[int]uint64{1: 2, 2: 6},
			},
			fake.Snapshot{
				IfName:    map[int]string{1: "eth0", 2: "GigabitEthernet1/0/1"},
				InOctets:  map[int]uint64{1: 2500, 2: 7000},
				OutOctets: map[int]uint64{1: 4000, 2: 10000},
				InErrors:  map[int]uint64{1: 3, 2: 8},
				OutErrors: map[int]uint64{1: 4, 2: 10},
			},
		)
		ifaces := []snmp.Iface{{Name: "eth0", Index: 1}, {Name: "GigabitEthernet1/0/1", Index: 2}}
		first := readSnap(t, d, ifaces)
		second := readSnap(t, d, ifaces)
		samples, rates := snmp.RatesFromCounters("192.0.2.1", first, second, 2*time.Second, now)
		if len(samples) != 8 {
			t.Fatalf("samples = %+v", samples)
		}
		got := map[string]float64{}
		for _, sample := range samples {
			if sample.Series.Labels[0].Value != "192.0.2.1" {
				t.Fatalf("target label %+v", sample.Series.Labels)
			}
			got[sample.Series.Name+"/"+sample.Series.Labels[1].Value] = sample.Value
		}
		if got[model.MetricIfInOctets+"/eth0"] != 750 || got[model.MetricIfOutOctets+"/eth0"] != 1000 {
			t.Fatalf("eth0 bandwidth %+v", got)
		}
		if got[model.MetricIfInErrors+"/eth0"] != 1 || got[model.MetricIfOutErrors+"/eth0"] != 1 {
			t.Fatalf("eth0 errors %+v", got)
		}
		if got[model.MetricIfInOctets+"/GigabitEthernet1/0/1"] != 1500 {
			t.Fatalf("gi bandwidth %+v", got)
		}
		if len(rates) != 2 || !rates[0].OK || !rates[1].OK {
			t.Fatalf("rates %+v", rates)
		}
	})

	t.Run("snmp: a 64-bit counter that wraps from MaxUint64 to a small value stays a non-negative rate", func(t *testing.T) {
		prev := []snmp.IfaceCounters{{
			Name: "eth0", Index: 1, InOctets: math.MaxUint64, OutOctets: math.MaxUint64 - 1,
			InWidth: 64, OutWidth: 64, HasIn: true, HasOut: true, HasInErr: true, HasOutErr: true,
		}}
		curr := []snmp.IfaceCounters{{
			Name: "eth0", Index: 1, InOctets: 5, OutOctets: 7,
			InWidth: 64, OutWidth: 64, HasIn: true, HasOut: true, HasInErr: true, HasOutErr: true,
		}}
		samples, _ := snmp.RatesFromCounters("192.0.2.1", prev, curr, time.Second, now)
		in := sampleNamed(t, samples, model.MetricIfInOctets, "eth0")
		out := sampleNamed(t, samples, model.MetricIfOutOctets, "eth0")
		if in.Value != 6 || out.Value != 9 || in.Value < 0 || out.Value < 0 {
			t.Fatalf("wrap in=%v out=%v", in.Value, out.Value)
		}
	})

	t.Run("snmp: 32-bit octet fallback, wrap, and reset stay non-negative", func(t *testing.T) {
		d := fake.New(fake.Snapshot{
			MissingHC:   true,
			InOctets32:  map[int]uint64{1: math.MaxUint32},
			OutOctets32: map[int]uint64{1: 100},
			InErrors:    map[int]uint64{1: math.MaxUint32},
			OutErrors:   map[int]uint64{1: 10},
		})
		got := readSnap(t, d, []snmp.Iface{{Name: "eth0", Index: 1}})
		if len(got) != 1 || got[0].InWidth != 32 || got[0].OutWidth != 32 || got[0].InOctets != math.MaxUint32 {
			t.Fatalf("fallback %+v", got)
		}

		prev := []snmp.IfaceCounters{{
			Name: "eth0", Index: 1,
			InOctets: math.MaxUint32, OutOctets: 100, InWidth: 32, OutWidth: 32,
			InErrors: math.MaxUint32, OutErrors: 10,
			HasIn: true, HasOut: true, HasInErr: true, HasOutErr: true,
		}}
		curr := []snmp.IfaceCounters{{
			Name: "eth0", Index: 1,
			InOctets: 5, OutOctets: 140, InWidth: 32, OutWidth: 32,
			InErrors: 4, OutErrors: 14,
			HasIn: true, HasOut: true, HasInErr: true, HasOutErr: true,
		}}
		samples, _ := snmp.RatesFromCounters("192.0.2.1", prev, curr, time.Second, now)
		in := sampleNamed(t, samples, model.MetricIfInOctets, "eth0")
		out := sampleNamed(t, samples, model.MetricIfOutOctets, "eth0")
		inErr := sampleNamed(t, samples, model.MetricIfInErrors, "eth0")
		outErr := sampleNamed(t, samples, model.MetricIfOutErrors, "eth0")
		if in.Value != 6 || out.Value != 40 || inErr.Value != 5 || outErr.Value != 4 {
			t.Fatalf("32-bit wrap in=%v out=%v inErr=%v outErr=%v", in.Value, out.Value, inErr.Value, outErr.Value)
		}

		resetPrev := []snmp.IfaceCounters{{
			Name: "eth0", Index: 1,
			InOctets: 1000, OutOctets: 2000, InWidth: 32, OutWidth: 32,
			InErrors: 50, OutErrors: 80,
			HasIn: true, HasOut: true, HasInErr: true, HasOutErr: true,
		}}
		resetCurr := []snmp.IfaceCounters{{
			Name: "eth0", Index: 1,
			InOctets: 10, OutOctets: 20, InWidth: 32, OutWidth: 32,
			InErrors: 1, OutErrors: 2,
			HasIn: true, HasOut: true, HasInErr: true, HasOutErr: true,
		}}
		resetSamples, resetRates := snmp.RatesFromCounters("192.0.2.1", resetPrev, resetCurr, time.Second, now)
		if len(resetSamples) != 0 {
			t.Fatalf("reset wrote samples %+v", resetSamples)
		}
		if len(resetRates) != 1 || resetRates[0].OK {
			t.Fatalf("reset rates %+v", resetRates)
		}
		for _, sample := range resetSamples {
			if sample.Value < 0 {
				t.Fatalf("negative reset rate %+v", sample)
			}
		}
	})

	t.Run("snmp: the series labels are the canonical IP and the interface name", func(t *testing.T) {
		store, err := mem.Open()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = store.Close() })
		prev := []snmp.IfaceCounters{{
			Name: "GigabitEthernet1/0/1", Index: 7,
			InOctets: 1000, OutOctets: 2000, InWidth: 64, OutWidth: 64,
			InErrors: 1, OutErrors: 2,
			HasIn: true, HasOut: true, HasInErr: true, HasOutErr: true,
		}}
		curr := []snmp.IfaceCounters{{
			Name: "GigabitEthernet1/0/1", Index: 7,
			InOctets: 3000, OutOctets: 5000, InWidth: 64, OutWidth: 64,
			InErrors: 3, OutErrors: 6,
			HasIn: true, HasOut: true, HasInErr: true, HasOutErr: true,
		}}
		samples, _ := snmp.RatesFromCounters("192.0.2.20", prev, curr, 2*time.Second, now)
		if err := store.AppendSamples(context.Background(), samples); err != nil {
			t.Fatal(err)
		}
		series := snmp.Series(model.MetricIfInOctets, "192.0.2.20", "GigabitEthernet1/0/1")
		got, err := store.QuerySamples(context.Background(), series, now.Add(-time.Second), now.Add(time.Second))
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != 1 || got[0].Value != 1000 {
			t.Fatalf("stored %+v", got)
		}
		if got[0].Series.Labels[0].Value != "192.0.2.20" || got[0].Series.Labels[1].Value != "GigabitEthernet1/0/1" {
			t.Fatalf("labels %+v", got[0].Series.Labels)
		}
		errSeries := snmp.Series(model.MetricIfInErrors, "192.0.2.20", "GigabitEthernet1/0/1")
		errs, err := store.QuerySamples(context.Background(), errSeries, now.Add(-time.Second), now.Add(time.Second))
		if err != nil || len(errs) != 1 || errs[0].Value != 1 {
			t.Fatalf("errors %+v err=%v", errs, err)
		}
		marker, err := store.SchemaVersion(context.Background())
		if err != nil || marker != "v0.3.0-checks" {
			t.Fatalf("schema %q err=%v", marker, err)
		}
	})
}

func readSnap(t *testing.T, d *fake.Dialer, ifaces []snmp.Iface) []snmp.IfaceCounters {
	t.Helper()
	client, err := d.Dial(context.Background(), snmp.Target{Address: "192.0.2.1"})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = client.Close() }()
	got, err := snmp.ReadCounters(context.Background(), client, ifaces)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func sampleNamed(t *testing.T, samples []model.Sample, name, iface string) model.Sample {
	t.Helper()
	for _, sample := range samples {
		if sample.Series.Name == name && len(sample.Series.Labels) > 1 && sample.Series.Labels[1].Value == iface {
			return sample
		}
	}
	t.Fatalf("missing %s %s in %+v", name, iface, samples)
	return model.Sample{}
}
