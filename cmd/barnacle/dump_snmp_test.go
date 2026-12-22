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
	"strings"
	"testing"
	"time"

	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/model"
	"github.com/seanmcadam/barnacle/internal/storage/mem"
)

func TestDumpSNMPOK(t *testing.T) {
	when := time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)
	cfg := config.Default()
	cfg.Interval = "30s"
	cfg.Targets = []config.Target{{
		Name: "gateway", Address: "192.0.2.1",
		SNMP: &config.SNMP{Interfaces: []config.Interface{{Name: "eth0"}}},
	}}

	t.Run("dump: fresh snmp_ok 1 is up", func(t *testing.T) {
		got := dumpSNMPStore(t, cfg, []model.Sample{
			snmpOKSample("192.0.2.1", "eth0", when, 1),
			octetSample("192.0.2.1", "eth0", when, 10),
		}, nil)
		if !strings.Contains(got, "interface device=192.0.2.1 name=eth0 state=up") {
			t.Fatalf("dump\n%s", got)
		}
	})

	t.Run("dump: fresh snmp_ok 0 is not answering", func(t *testing.T) {
		got := dumpSNMPStore(t, cfg, []model.Sample{
			snmpOKSample("192.0.2.1", "eth0", when, 0),
			octetSample("192.0.2.1", "eth0", when, 10),
		}, nil)
		if !strings.Contains(got, "interface device=192.0.2.1 name=eth0 state=not answering") {
			t.Fatalf("dump\n%s", got)
		}
	})

	t.Run("dump: old octets without snmp_ok are no data", func(t *testing.T) {
		got := dumpSNMPStore(t, cfg, []model.Sample{
			octetSample("192.0.2.1", "eth0", when, 10),
		}, nil)
		if !strings.Contains(got, "interface device=192.0.2.1 name=eth0 state=no data") {
			t.Fatalf("dump\n%s", got)
		}
	})

	t.Run("dump: stale snmp_ok is no data", func(t *testing.T) {
		got := dumpSNMPStore(t, cfg, []model.Sample{
			snmpOKSample("192.0.2.1", "eth0", when, 1),
			{Series: model.Series{Name: model.MetricPingRTTAvg, Labels: []model.Label{{Name: model.LabelTarget, Value: "192.0.2.1"}}}, Time: when.Add(10 * time.Minute), Value: 1},
		}, nil)
		if !strings.Contains(got, "interface device=192.0.2.1 name=eth0 state=no data") {
			t.Fatalf("dump\n%s", got)
		}
	})

	t.Run("dump: a stopped store still treats the last poll as current", func(t *testing.T) {
		got := dumpSNMPStore(t, cfg, []model.Sample{
			snmpOKSample("192.0.2.1", "eth0", when, 1),
		}, nil)
		if !strings.Contains(got, "interface device=192.0.2.1 name=eth0 state=up") {
			t.Fatalf("dump\n%s", got)
		}
	})

	t.Run("dump: an open outage is not answering when snmp_ok is 0", func(t *testing.T) {
		got := dumpSNMPStore(t, cfg, []model.Sample{
			snmpOKSample("192.0.2.1", "eth0", when, 0),
		}, &model.Outage{Target: "192.0.2.1/eth0", Start: when})
		if !strings.Contains(got, "interface device=192.0.2.1 name=eth0 state=not answering") {
			t.Fatalf("dump\n%s", got)
		}
	})

	t.Run("dump: GigabitEthernet1/0/1 stays one token", func(t *testing.T) {
		slash := config.Default()
		slash.Interval = "30s"
		slash.Targets = []config.Target{{
			Name: "gateway", Address: "192.0.2.1",
			SNMP: &config.SNMP{
				Version: config.SNMPV2c, Community: "public",
				Interfaces: []config.Interface{{Name: "GigabitEthernet1/0/1"}},
			},
		}}
		if err := slash.Validate(); err != nil {
			t.Fatal(err)
		}
		got := dumpSNMPStore(t, slash, []model.Sample{
			snmpOKSample("192.0.2.1", "GigabitEthernet1/0/1", when, 1),
			octetSample("192.0.2.1", "GigabitEthernet1/0/1", when, 10),
		}, &model.Outage{Target: model.LinkTarget("192.0.2.1", "GigabitEthernet1/0/1"), Start: when})
		if !strings.Contains(got, "interface device=192.0.2.1 name=GigabitEthernet1/0/1 state=down") {
			t.Fatalf("dump\n%s", got)
		}
		if !strings.Contains(got, "outage target=192.0.2.1/GigabitEthernet1/0/1 ") {
			t.Fatalf("outage\n%s", got)
		}
		if !strings.Contains(got, "interface=GigabitEthernet1/0/1") {
			t.Fatalf("series label\n%s", got)
		}
	})
}

func dumpSNMPStore(t *testing.T, cfg config.Config, samples []model.Sample, outage *model.Outage) string {
	t.Helper()
	store, err := mem.Open()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	ctx := context.Background()
	if err := store.AppendSamples(ctx, samples); err != nil {
		t.Fatal(err)
	}
	if outage != nil {
		if err := store.PutOutage(ctx, *outage); err != nil {
			t.Fatal(err)
		}
	}
	var out bytes.Buffer
	if err := writeDump(&out, store, cfg); err != nil {
		t.Fatal(err)
	}
	return out.String()
}

func snmpOKSample(key, iface string, at time.Time, value float64) model.Sample {
	return model.Sample{
		Series: model.Series{Name: model.MetricSNMPOK, Labels: []model.Label{
			{Name: model.LabelTarget, Value: key},
			{Name: model.LabelInterface, Value: iface},
		}},
		Time: at, Value: value,
	}
}

func octetSample(key, iface string, at time.Time, value float64) model.Sample {
	return model.Sample{
		Series: model.Series{Name: model.MetricIfInOctets, Labels: []model.Label{
			{Name: model.LabelTarget, Value: key},
			{Name: model.LabelInterface, Value: iface},
		}},
		Time: at, Value: value,
	}
}
