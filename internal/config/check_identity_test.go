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
	t.Run("config: an unnamed check is rejected", func(t *testing.T) {
		cfg := Default()
		cfg.Targets = []Target{{
			Name: "gw", Address: "192.0.2.1", DownAfter: 1, UpAfter: 1,
			Checks: []Check{{Kind: KindHTTP, URL: "https://192.0.2.1/admin", Timeout: "5s"}},
		}}
		if err := cfg.Validate(); err == nil {
			t.Fatal("unnamed check was accepted")
		}
		raw := []byte(`{"targets":[{"address":"192.0.2.1","checks":[{"kind":"http","url":"https://192.0.2.1/admin"}]}]}`)
		if _, err := Unmarshal(raw); err == nil {
			t.Fatal("unnamed check loaded")
		}
	})
	t.Run("config: two checks of the same kind on one target cannot share an identity", func(t *testing.T) {
		cfg := Default()
		cfg.Targets = []Target{{
			Name: "gw", Address: "192.0.2.1", DownAfter: 1, UpAfter: 1,
			Checks: []Check{
				{Name: "admin", Kind: KindHTTP, URL: "https://192.0.2.1/admin", Timeout: "5s"},
				{Name: "admin", Kind: KindHTTP, URL: "https://192.0.2.1/docs", Timeout: "5s"},
			},
		}}
		err := cfg.Validate()
		if err == nil || !strings.Contains(err.Error(), "duplicate target") {
			t.Fatalf("error %v", err)
		}
	})
	t.Run("config: dependsOn a check-only IP stays rejected", func(t *testing.T) {
		raw := []byte(`{"targets":[
      {"address":"192.0.2.53","ping":false,"checks":[{"name":"resolver","kind":"dns","server":"192.0.2.53","query":"example.com","liveness":true}]},
      {"name":"camera","address":"192.0.2.10","dependsOn":"192.0.2.53"}
    ]}`)
		_, err := Unmarshal(raw)
		if err == nil || !strings.Contains(err.Error(), `dependsOn "192.0.2.53" is not a configured target`) {
			t.Fatalf("error %v", err)
		}
	})
	t.Run("config: dependsOn a check-only IP with no liveness check stays rejected", func(t *testing.T) {
		raw := []byte(`{"targets":[
      {"address":"192.0.2.53","ping":false,"checks":[{"name":"admin","kind":"http","url":"https://192.0.2.53/admin","liveness":false}]},
      {"name":"camera","address":"192.0.2.10","dependsOn":"192.0.2.53"}
    ]}`)
		_, err := Unmarshal(raw)
		if err == nil || !strings.Contains(err.Error(), `dependsOn "192.0.2.53" is not a configured target`) {
			t.Fatalf("error %v", err)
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
	t.Run("config: a saved homeGraphs check metric with no matching check still loads", func(t *testing.T) {
		raw := []byte(`{
  "targets": [{"name": "gw", "address": "192.0.2.1"}],
  "homeGraphs": {
    "groups": [{
      "id": "checks",
      "title": "Checks",
      "graphs": [{"title": "HTTP", "series": [{"target": "gw", "metric": "http_ok"}]}]
    }]
  }
}
`)
		cfg, err := Unmarshal(raw)
		if err != nil {
			t.Fatal(err)
		}
		if err := cfg.Validate(); err == nil {
			t.Fatal("validate accepted a check metric with no matching check")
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
	t.Run("config: load still rejects an invalid homeGraphOrder when a homeGraphs check is relaxed", func(t *testing.T) {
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
  },
  "homeGraphOrder": [""]
}
`)
		if _, err := Unmarshal(raw); err == nil {
			t.Fatal("unmarshal accepted an invalid homeGraphOrder")
		}
		cfg, err := Unmarshal([]byte(`{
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
`))
		if err != nil {
			t.Fatal(err)
		}
		if err := cfg.Validate(); err == nil {
			t.Fatal("validate accepted an ambiguous saved series")
		}
	})
}
