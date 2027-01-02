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
	"strings"
	"testing"
	"time"

	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/model"
	"github.com/seanmcadam/barnacle/internal/storage"
	"github.com/seanmcadam/barnacle/internal/storage/mem"
)

func TestIssue306DumpFallbackPicksNewerIP(t *testing.T) {
	store := issue306Store(t)
	ctx := context.Background()
	older := time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)
	newer := older.Add(time.Hour)
	issue306Samples(t, store, []model.Sample{
		issue306Ping("192.0.2.10", older, 0),
		issue306Ping("192.0.2.20", newer, 1),
	})
	issue306Meta(t, store, "192.0.2.10", "gateway")
	issue306Meta(t, store, "192.0.2.20", "gateway")
	if err := store.PutOutage(ctx, model.Outage{Target: "192.0.2.20", Start: newer}); err != nil {
		t.Fatal(err)
	}

	got := issue306Dump(t, store, config.Target{Name: "gateway", Address: "gw.example"})
	if !strings.Contains(got, "device target=192.0.2.20 state=down") {
		t.Fatalf("dump did not follow the newer IP and open outage:\n%s", got)
	}
	if strings.Contains(got, "device target=192.0.2.10 ") {
		t.Fatalf("dump followed the lexicographically first IP:\n%s", got)
	}
	if !strings.Contains(got, "outage target=192.0.2.20 ") {
		t.Fatalf("dump missed the open outage on the newer IP:\n%s", got)
	}
}

func TestIssue306DumpFallbackCornerCases(t *testing.T) {
	older := time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)
	newer := older.Add(time.Hour)

	t.Run("no stored IPs falls back to the hostname", func(t *testing.T) {
		store := issue306Store(t)
		got := issue306Dump(t, store, config.Target{Name: "gateway", Address: "gw.example"})
		if !strings.Contains(got, "device target=gateway state=up") {
			t.Fatalf("dump\n%s", got)
		}
	})

	t.Run("one stored IP is the dump key", func(t *testing.T) {
		store := issue306Store(t)
		issue306Samples(t, store, []model.Sample{issue306Ping("192.0.2.10", older, 0)})
		issue306Meta(t, store, "192.0.2.10", "gateway")
		got := issue306Dump(t, store, config.Target{Name: "gateway", Address: "gw.example"})
		if !strings.Contains(got, "device target=192.0.2.10 state=up") {
			t.Fatalf("dump\n%s", got)
		}
	})

	t.Run("several stored IPs keep the matching monitor", func(t *testing.T) {
		store := issue306Store(t)
		issue306Samples(t, store, []model.Sample{
			issue306Ping("192.0.2.1", newer, 0),
			issue306Ping("192.0.2.9", older, 0),
		})
		issue306Meta(t, store, "192.0.2.1", "other")
		issue306Meta(t, store, "192.0.2.9", "gateway")
		got := issue306Dump(t, store, config.Target{Name: "gateway", Address: "gw.example"})
		if !strings.Contains(got, "device target=192.0.2.9 state=up") {
			t.Fatalf("dump\n%s", got)
		}
		if strings.Contains(got, "device target=192.0.2.1 ") {
			t.Fatalf("dump used another monitor's IP:\n%s", got)
		}
	})

	t.Run("a target that changed IP follows the newer samples", func(t *testing.T) {
		store := issue306Store(t)
		ctx := context.Background()
		// Newer samples sit on the lexicographically later IP so this
		// fails if dump still returns the first ListSeries match.
		issue306Samples(t, store, []model.Sample{
			issue306Ping("192.0.2.10", older, 0),
			issue306Ping("192.0.2.20", newer, 1),
		})
		issue306Meta(t, store, "192.0.2.10", "gateway")
		issue306Meta(t, store, "192.0.2.20", "gateway")
		if err := store.PutOutage(ctx, model.Outage{Target: "192.0.2.20", Start: newer}); err != nil {
			t.Fatal(err)
		}
		got := issue306Dump(t, store, config.Target{Name: "gateway", Address: "gw.example"})
		if !strings.Contains(got, "device target=192.0.2.20 state=down") {
			t.Fatalf("dump\n%s", got)
		}
		if strings.Contains(got, "device target=192.0.2.10 ") {
			t.Fatalf("dump kept the previous IP:\n%s", got)
		}
	})

	t.Run("empty and legacy empty-target rows stay skipped", func(t *testing.T) {
		store := issue306Store(t)
		ctx := context.Background()
		issue306Samples(t, store, []model.Sample{
			issue306Ping("192.0.2.10", older, 0),
			issue306Ping("192.0.2.20", newer, 1),
			{Series: model.Series{Name: model.MetricDNSOK, Labels: []model.Label{{Name: model.LabelTarget, Value: ""}, {Name: model.LabelCheck, Value: "lookup"}}}, Time: newer, Value: 0},
			{Series: model.Series{Name: model.MetricDNSOK, Labels: []model.Label{{Name: model.LabelTarget, Value: "lookup"}, {Name: model.LabelCheck, Value: "lookup"}}}, Time: newer, Value: 0},
		})
		issue306Meta(t, store, "192.0.2.10", "gateway")
		issue306Meta(t, store, "192.0.2.20", "gateway")
		if err := store.PutOutage(ctx, model.Outage{Target: "192.0.2.20", Start: newer}); err != nil {
			t.Fatal(err)
		}
		got := issue306Dump(t, store, config.Target{Name: "gateway", Address: "gw.example"})
		if !strings.Contains(got, "device target=192.0.2.20 state=down") {
			t.Fatalf("dump\n%s", got)
		}
		if strings.Contains(got, "target= ") || strings.Contains(got, "target=\n") || strings.Contains(got, "target= check=") {
			t.Fatalf("empty target dumped\n%s", got)
		}
		if !strings.Contains(got, "sample series=dns_ok target=lookup check=lookup") {
			t.Fatalf("named sample missing\n%s", got)
		}
		if !strings.Contains(got, "sample series=ping_unreachable target=192.0.2.10 ") {
			t.Fatalf("older IP samples should still print\n%s", got)
		}
	})

	t.Run("a check monitor follows the newer IP", func(t *testing.T) {
		store := issue306Store(t)
		ctx := context.Background()
		issue306Samples(t, store, []model.Sample{
			{Series: model.Series{Name: model.MetricHTTPOK, Labels: []model.Label{
				{Name: model.LabelTarget, Value: "192.0.2.10"},
				{Name: model.LabelCheck, Value: "admin"},
			}}, Time: older, Value: 1},
			{Series: model.Series{Name: model.MetricHTTPOK, Labels: []model.Label{
				{Name: model.LabelTarget, Value: "192.0.2.20"},
				{Name: model.LabelCheck, Value: "admin"},
			}}, Time: newer, Value: 0},
		})
		if err := store.PutOutage(ctx, model.Outage{Target: model.CheckTarget("192.0.2.20", "admin"), Start: newer}); err != nil {
			t.Fatal(err)
		}
		cfg := config.Default()
		cfg.Targets = []config.Target{{
			Name: "gateway", Address: "gw.example",
			Checks: []config.Check{{Name: "admin", Kind: config.KindHTTP, URL: "https://gw.example/admin", Timeout: "5s"}},
		}}
		issue306DNSDown(t)
		var out bytes.Buffer
		if err := writeDump(&out, store, cfg); err != nil {
			t.Fatal(err)
		}
		got := out.String()
		if !strings.Contains(got, "device target=192.0.2.20 check=admin state=down") {
			t.Fatalf("dump\n%s", got)
		}
		if strings.Contains(got, "device target=192.0.2.10 check=admin") {
			t.Fatalf("dump followed the first check IP:\n%s", got)
		}
	})
}

func TestIssue306StoreIdentityLatestSampleError(t *testing.T) {
	store := issue306Store(t)
	older := time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)
	issue306Samples(t, store, []model.Sample{issue306Ping("192.0.2.10", older, 0)})
	issue306Meta(t, store, "192.0.2.10", "gateway")
	_, err := storeIdentity(context.Background(), dumpFailStore{Store: store, latest: errors.New("latest")}, config.Monitor{Name: "gateway", Address: "gw.example"})
	if err == nil {
		t.Fatal("latest sample error was ignored")
	}
}

func issue306Store(t *testing.T) storage.Store {
	t.Helper()
	store, err := mem.Open()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return store
}

func issue306DNSDown(t *testing.T) {
	t.Helper()
	prev := identityLookup
	t.Cleanup(func() { identityLookup = prev })
	identityLookup = func(context.Context, string, string) ([]net.IP, error) {
		return nil, errors.New("dns down")
	}
}

func issue306Dump(t *testing.T, store storage.Store, target config.Target) string {
	t.Helper()
	issue306DNSDown(t)
	cfg := config.Default()
	cfg.Targets = []config.Target{target}
	var out bytes.Buffer
	if err := writeDump(&out, store, cfg); err != nil {
		t.Fatal(err)
	}
	return out.String()
}

func issue306Samples(t *testing.T, store storage.Store, samples []model.Sample) {
	t.Helper()
	if err := store.AppendSamples(context.Background(), samples); err != nil {
		t.Fatal(err)
	}
}

func issue306Meta(t *testing.T, store storage.Store, ip, name string) {
	t.Helper()
	if err := store.PutTargetMeta(context.Background(), model.TargetMeta{IP: ip, Name: name}); err != nil {
		t.Fatal(err)
	}
}

func issue306Ping(ip string, when time.Time, value float64) model.Sample {
	return model.Sample{
		Series: model.Series{Name: "ping_unreachable", Labels: []model.Label{{Name: model.LabelTarget, Value: ip}}},
		Time:   when,
		Value:  value,
	}
}
