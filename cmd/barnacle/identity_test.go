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
	"net"
	"testing"
	"time"

	"github.com/seanmcadam/barnacle/internal/collect"
	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/model"
	"github.com/seanmcadam/barnacle/internal/storage/mem"
)

func TestMonitorIdentityHostname(t *testing.T) {
	prev := identityLookup
	t.Cleanup(func() { identityLookup = prev })

	t.Run("a successful lookup returns the canonical IP", func(t *testing.T) {
		identityLookup = func(ctx context.Context, network, host string) ([]net.IP, error) {
			if host != "gw.example" {
				return nil, errors.New("unexpected host")
			}
			return []net.IP{net.ParseIP("192.0.2.10")}, nil
		}
		if got := monitorIdentity("gw.example"); got != "192.0.2.10" {
			t.Fatalf("got %q", got)
		}
	})

	t.Run("a failed lookup does not fall back to the hostname", func(t *testing.T) {
		identityLookup = func(context.Context, string, string) ([]net.IP, error) {
			return nil, errors.New("dns down")
		}
		if got := monitorIdentity("gw.example"); got != "" {
			t.Fatalf("got %q", got)
		}
	})
}

func TestPolicyMatchesIPSamplesWithoutPlanIdentity(t *testing.T) {
	prev := identityLookup
	t.Cleanup(func() { identityLookup = prev })
	identityLookup = func(context.Context, string, string) ([]net.IP, error) {
		return nil, errors.New("dns down")
	}

	t.Run("snmp: interface metrics match IP-labelled samples after a failed plan lookup", func(t *testing.T) {
		policy := policyFor(config.Target{
			Name:    "switch",
			Address: "switch.example",
			SNMP: &config.SNMP{Interfaces: []config.Interface{{
				Name:      "eth0",
				Bandwidth: &config.Threshold{Warn: 1, Critical: 2},
			}}},
		})
		if len(policy.Metrics) == 0 {
			t.Fatal("no snmp metrics")
		}
		sample := model.Sample{Series: model.Series{
			Name: model.MetricIfInOctets,
			Labels: []model.Label{
				{Name: model.LabelTarget, Value: "192.0.2.10"},
				{Name: model.LabelInterface, Value: "eth0"},
			},
		}}
		if !metricMatches(sample, policy.Metrics[0]) {
			t.Fatalf("metric %+v missed sample %+v", policy.Metrics[0], sample)
		}
		for _, label := range policy.Metrics[0].Labels {
			if label.Name == model.LabelTarget {
				t.Fatalf("plan-time target label %q", label.Value)
			}
		}
	})

	t.Run("dns: check metrics match IP-labelled samples after a failed plan lookup", func(t *testing.T) {
		policy := policyForCheck(config.Check{
			Name:   "wan",
			Kind:   config.KindDNS,
			Server: "dns.example",
		})
		if len(policy.Metrics) == 0 {
			t.Fatal("no check metrics")
		}
		sample := model.Sample{Series: model.Series{
			Name: model.MetricProbeFail,
			Labels: []model.Label{
				{Name: model.LabelTarget, Value: "192.0.2.53"},
				{Name: model.LabelCheck, Value: "wan"},
			},
		}}
		if !metricMatches(sample, policy.Metrics[0]) {
			t.Fatalf("metric %+v missed sample %+v", policy.Metrics[0], sample)
		}
	})
}

func metricMatches(sample model.Sample, metric collect.Metric) bool {
	if sample.Series.Name != metric.Series {
		return false
	}
	for _, want := range metric.Labels {
		matched := false
		for _, have := range sample.Series.Labels {
			if have.Name == want.Name && have.Value == want.Value {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	return true
}

func TestDumpHostnameReadsIPKeyedRows(t *testing.T) {
	prev := identityLookup
	t.Cleanup(func() { identityLookup = prev })
	identityLookup = func(context.Context, string, string) ([]net.IP, error) {
		return nil, errors.New("dns down")
	}

	store, err := mem.Open()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	ctx := context.Background()
	when := time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)
	if err := store.AppendSamples(ctx, []model.Sample{{
		Series: model.Series{Name: "ping_unreachable", Labels: []model.Label{{Name: model.LabelTarget, Value: "192.0.2.10"}}},
		Time:   when,
		Value:  1,
	}}); err != nil {
		t.Fatal(err)
	}
	if err := store.PutTargetMeta(ctx, model.TargetMeta{IP: "192.0.2.10", Name: "gateway"}); err != nil {
		t.Fatal(err)
	}
	if err := store.PutOutage(ctx, model.Outage{Target: "192.0.2.10", Start: when}); err != nil {
		t.Fatal(err)
	}
	if err := store.PutOutage(ctx, model.Outage{Target: "gateway", Start: when}); err != nil {
		t.Fatal(err)
	}

	cfg := config.Default()
	cfg.Targets = []config.Target{{Name: "gateway", Address: "gw.example"}}
	var out bytes.Buffer
	if err := writeDump(&out, store, cfg); err != nil {
		t.Fatal(err)
	}
	got := out.String()
	if !bytes.Contains(out.Bytes(), []byte("device target=192.0.2.10 state=down")) {
		t.Fatalf("dump missed IP key:\n%s", got)
	}
	if !bytes.Contains(out.Bytes(), []byte("outage target=192.0.2.10 ")) {
		t.Fatalf("dump missed IP outage:\n%s", got)
	}
	if !bytes.Contains(out.Bytes(), []byte("outage target=gateway ")) {
		t.Fatalf("dump missed leftover name outage:\n%s", got)
	}
}
