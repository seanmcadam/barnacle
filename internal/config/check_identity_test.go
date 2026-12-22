// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package config

import (
	"strings"
	"testing"
)

func TestCheckIdentity(t *testing.T) {
	t.Run("config: a named check uses its configured name", func(t *testing.T) {
		check := Check{Name: "admin", Kind: KindHTTP, URL: "https://192.0.2.1/admin"}
		if check.Identity() != "admin" {
			t.Fatalf("identity %q", check.Identity())
		}
	})
	t.Run("config: unnamed checks use fields that do not depend on list position", func(t *testing.T) {
		httpCheck := Check{Kind: KindHTTP, URL: "https://192.0.2.1/admin"}
		if httpCheck.Identity() != "https://192.0.2.1/admin" {
			t.Fatalf("http identity %q", httpCheck.Identity())
		}
		dnsCheck := Check{Kind: KindDNS, Query: "example.com", Type: "AAAA", Expected: "2001:db8::1"}
		if dnsCheck.Identity() != "example.com AAAA 2001:db8::1" {
			t.Fatalf("dns identity %q", dnsCheck.Identity())
		}
		plain := Check{Kind: KindDNS, Query: "example.com"}
		if plain.Identity() != "example.com A" {
			t.Fatalf("default dns identity %q", plain.Identity())
		}
	})
	t.Run("config: two checks of the same kind on one target cannot share an identity", func(t *testing.T) {
		cfg := Default()
		cfg.Targets = []Target{{
			Name: "gw", Address: "192.0.2.1", DownAfter: 1, UpAfter: 1,
			Checks: []Check{
				{Kind: KindHTTP, URL: "https://192.0.2.1/admin", Timeout: "5s"},
				{Kind: KindHTTP, URL: "https://192.0.2.1/admin", Timeout: "5s"},
			},
		}}
		err := cfg.Validate()
		if err == nil || !strings.Contains(err.Error(), "share identity") {
			t.Fatalf("error %v", err)
		}
	})
	t.Run("config: unnamed checks load", func(t *testing.T) {
		raw := []byte(`{
  "targets": [
    {
      "address": "192.0.2.1",
      "checks": [
        {"kind": "http", "url": "https://192.0.2.1/admin"},
        {"kind": "http", "url": "https://192.0.2.1/docs"}
      ]
    }
  ]
}
`)
		cfg, err := Unmarshal(raw)
		if err != nil {
			t.Fatal(err)
		}
		if cfg.Targets[0].Checks[0].Identity() == cfg.Targets[0].Checks[1].Identity() {
			t.Fatalf("identities collided: %+v", cfg.Targets[0].Checks)
		}
	})
}

func TestHomeGraphsCheckField(t *testing.T) {
	base := func() Config {
		cfg := Default()
		cfg.Targets = []Target{{
			Name: "gw", Address: "192.0.2.1", DownAfter: 1, UpAfter: 1,
			Checks: []Check{
				{Name: "admin", Kind: KindHTTP, URL: "https://192.0.2.1/admin", Timeout: "5s"},
				{Name: "docs", Kind: KindHTTP, URL: "https://192.0.2.1/docs", Timeout: "5s"},
			},
		}}
		return cfg
	}
	t.Run("config: homeGraphs check selects one matching check", func(t *testing.T) {
		cfg := base()
		cfg.HomeGraphs = &HomeGraphs{Groups: []HomeGraphGroup{{
			ID: "checks", Title: "Checks",
			Graphs: []HomeGraph{{Title: "Admin", Series: []HomeSeries{{
				Target: "gw", Metric: "http_ok", Check: "admin",
			}}}},
		}}}
		if err := cfg.Validate(); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("config: omitted check is valid when the target has one matching check", func(t *testing.T) {
		cfg := Default()
		cfg.Targets = []Target{{
			Name: "gw", Address: "192.0.2.1", DownAfter: 1, UpAfter: 1,
			Checks: []Check{{Name: "admin", Kind: KindHTTP, URL: "https://192.0.2.1/admin", Timeout: "5s"}},
		}}
		cfg.HomeGraphs = &HomeGraphs{Groups: []HomeGraphGroup{{
			ID: "checks", Title: "Checks",
			Graphs: []HomeGraph{{Title: "Admin", Series: []HomeSeries{{Target: "gw", Metric: "http_ok"}}}},
		}}}
		if err := cfg.Validate(); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("config: omitted check is rejected when the choice is ambiguous", func(t *testing.T) {
		cfg := base()
		cfg.HomeGraphs = &HomeGraphs{Groups: []HomeGraphGroup{{
			ID: "checks", Title: "Checks",
			Graphs: []HomeGraph{{Title: "HTTP", Series: []HomeSeries{{Target: "gw", Metric: "http_ok"}}}},
		}}}
		err := cfg.Validate()
		if err == nil || !strings.Contains(err.Error(), "needs check") || !strings.Contains(err.Error(), "admin") || !strings.Contains(err.Error(), "docs") {
			t.Fatalf("error %v", err)
		}
		raw, err := Marshal(cfg)
		if err == nil {
			t.Fatalf("marshal accepted ambiguous series\n%s", raw)
		}
	})
	t.Run("config: an already saved ambiguous homeGraphs series still loads", func(t *testing.T) {
		raw := []byte(`{
  "targets": [
    {
      "name": "gw",
      "address": "192.0.2.1",
      "checks": [
        {"name": "admin", "kind": "http", "url": "https://192.0.2.1/admin"},
        {"name": "docs", "kind": "http", "url": "https://192.0.2.1/docs"}
      ]
    }
  ],
  "homeGraphs": {
    "groups": [
      {
        "id": "checks",
        "title": "Checks",
        "graphs": [
          {"title": "HTTP", "series": [{"target": "gw", "metric": "http_ok"}]}
        ]
      }
    ]
  }
}
`)
		cfg, err := Unmarshal(raw)
		if err != nil {
			t.Fatal(err)
		}
		if err := cfg.Validate(); err == nil {
			t.Fatal("validate accepted an ambiguous saved series")
		}
	})
}
