// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package config

import (
	"bytes"
	"strings"
	"testing"
)

func TestHomeGraphFlags(t *testing.T) {
	t.Run("config: omitted home graph flags stay on and are not written", func(t *testing.T) {
		cfg, err := Unmarshal([]byte(`{"targets":[{"name":"gw","address":"192.0.2.1","display":"graph"}]}` + "\n"))
		if err != nil {
			t.Fatal(err)
		}
		if !cfg.Targets[0].HomeUplinkOn() || !cfg.Targets[0].HomeBandwidthOn() {
			t.Fatalf("defaults %#v %#v", cfg.Targets[0].HomeUplink, cfg.Targets[0].HomeBandwidth)
		}
		data, err := Marshal(cfg)
		if err != nil {
			t.Fatal(err)
		}
		assertPretty(t, data)
		if bytes.Contains(data, []byte("homeUplink")) || bytes.Contains(data, []byte("homeBandwidth")) {
			t.Fatalf("default flags were written\n%s", data)
		}
		again, err := Unmarshal(data)
		if err != nil {
			t.Fatal(err)
		}
		if !again.Targets[0].HomeUplinkOn() || !again.Targets[0].HomeBandwidthOn() {
			t.Fatalf("reload %#v %#v", again.Targets[0].HomeUplink, again.Targets[0].HomeBandwidth)
		}
	})

	t.Run("config: home graph flags round-trip as pretty JSON", func(t *testing.T) {
		cfg, err := Unmarshal([]byte(`{"targets":[{"name":"gw","address":"192.0.2.1","display":"graph","homeUplink":false,"homeBandwidth":false}]}` + "\n"))
		if err != nil {
			t.Fatal(err)
		}
		if cfg.Targets[0].HomeUplinkOn() || cfg.Targets[0].HomeBandwidthOn() {
			t.Fatalf("disabled flags %#v %#v", cfg.Targets[0].HomeUplink, cfg.Targets[0].HomeBandwidth)
		}
		data, err := Marshal(cfg)
		if err != nil {
			t.Fatal(err)
		}
		assertPretty(t, data)
		if !bytes.Contains(data, []byte(`"homeUplink": false`)) || !bytes.Contains(data, []byte(`"homeBandwidth": false`)) {
			t.Fatalf("flags missing\n%s", data)
		}
		again, err := Unmarshal(data)
		if err != nil {
			t.Fatal(err)
		}
		if again.Targets[0].HomeUplinkOn() || again.Targets[0].HomeBandwidthOn() {
			t.Fatalf("reload %#v %#v", again.Targets[0].HomeUplink, again.Targets[0].HomeBandwidth)
		}
		raw, err := Marshal(again)
		if err != nil {
			t.Fatal(err)
		}
		if string(raw) != string(data) {
			t.Fatalf("round trip changed bytes\n%s\n%s", data, raw)
		}
	})

	t.Run("config: explicit true home graph flags stay on", func(t *testing.T) {
		cfg, err := Unmarshal([]byte(`{"targets":[{"name":"gw","address":"192.0.2.1","homeUplink":true,"homeBandwidth":true}]}` + "\n"))
		if err != nil {
			t.Fatal(err)
		}
		if !cfg.Targets[0].HomeUplinkOn() || !cfg.Targets[0].HomeBandwidthOn() {
			t.Fatalf("true flags %#v %#v", cfg.Targets[0].HomeUplink, cfg.Targets[0].HomeBandwidth)
		}
	})
}

func TestHomeGraphOrder(t *testing.T) {
	t.Run("config: omitted homeGraphOrder is not written", func(t *testing.T) {
		cfg, err := Unmarshal([]byte(`{"targets":[{"name":"gw","address":"192.0.2.1","display":"graph"}]}` + "\n"))
		if err != nil {
			t.Fatal(err)
		}
		if len(cfg.HomeGraphOrder) != 0 {
			t.Fatalf("order %#v", cfg.HomeGraphOrder)
		}
		data, err := Marshal(cfg)
		if err != nil {
			t.Fatal(err)
		}
		assertPretty(t, data)
		if bytes.Contains(data, []byte("homeGraphOrder")) {
			t.Fatalf("empty order was written\n%s", data)
		}
	})

	t.Run("config: homeGraphOrder round-trips as pretty JSON", func(t *testing.T) {
		cfg, err := Unmarshal([]byte(`{"targets":[{"name":"gw","address":"192.0.2.1"},{"name":"pi","address":"192.0.2.2"}],"homeGraphOrder":["bandwidth-pi","uplink-gw","uplink-pi","bandwidth-gw"]}` + "\n"))
		if err != nil {
			t.Fatal(err)
		}
		if strings.Join(cfg.HomeGraphOrder, ",") != "bandwidth-pi,uplink-gw,uplink-pi,bandwidth-gw" {
			t.Fatalf("order %#v", cfg.HomeGraphOrder)
		}
		data, err := Marshal(cfg)
		if err != nil {
			t.Fatal(err)
		}
		assertPretty(t, data)
		if !bytes.Contains(data, []byte(`"homeGraphOrder"`)) {
			t.Fatalf("order missing\n%s", data)
		}
		again, err := Unmarshal(data)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := Marshal(again)
		if err != nil {
			t.Fatal(err)
		}
		if string(raw) != string(data) {
			t.Fatalf("round trip changed bytes\n%s\n%s", data, raw)
		}
	})

	t.Run("config: stale homeGraphOrder ids still load", func(t *testing.T) {
		cfg, err := Unmarshal([]byte(`{"targets":[{"name":"gw","address":"192.0.2.1"}],"homeGraphOrder":["uplink-gone","bandwidth-gw","uplink-gw"]}` + "\n"))
		if err != nil {
			t.Fatal(err)
		}
		if strings.Join(cfg.HomeGraphOrder, ",") != "uplink-gone,bandwidth-gw,uplink-gw" {
			t.Fatalf("order %#v", cfg.HomeGraphOrder)
		}
	})

	t.Run("config: invalid homeGraphOrder is rejected", func(t *testing.T) {
		cases := []string{
			`{"homeGraphOrder":[""]}`,
			`{"homeGraphOrder":["gw"]}`,
			`{"homeGraphOrder":["uplink-"]}`,
			`{"homeGraphOrder":["uplink-gw","uplink-gw"]}`,
			`{"homeGraphOrder":["uplink-gw\npi"]}`,
		}
		for _, raw := range cases {
			if _, err := Unmarshal([]byte(raw + "\n")); err == nil {
				t.Fatalf("accepted %s", raw)
			}
		}
	})
}
