// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestExistingSSHConfigLoadsBannerDefaults(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "integration", "ssh-config.json"))
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := Unmarshal(data)
	if err != nil {
		t.Fatal(err)
	}
	target := cfg.Targets[0]
	if target.CollectFailAfter != 0 && target.CollectFailAfter != DefaultCollectFailAfter {
		t.Fatalf("collectFailAfter %d", target.CollectFailAfter)
	}
	if target.SSH == nil || !target.SSH.BannerOn() {
		t.Fatalf("ssh %+v", target.SSH)
	}
	if target.SSH.BannerTimeout != "" && target.SSH.BannerTimeout != DefaultSSHBannerTimeout {
		t.Fatalf("bannerTimeout %q", target.SSH.BannerTimeout)
	}
}

func TestBannerOptOutLoads(t *testing.T) {
	raw := []byte(`{
  "targets": [
    {
      "name": "core1",
      "address": "172.18.3.17",
      "ssh": {
        "user": "barnacle",
        "keyId": "edge",
        "profile": "linux",
        "banner": false
      }
    }
  ],
  "keyStore": {"mode": "keystore", "keys": [{"id": "edge"}]}
}`)
	cfg, err := Unmarshal(raw)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Targets[0].SSH.BannerOn() {
		t.Fatal("banner opt-out was ignored")
	}
}

func TestBannerTimeoutAndCollectFailAfter(t *testing.T) {
	base := `{
  "targets": [{
    "name": "core1",
    "address": "172.18.3.17",
    "collectFailAfter": %s,
    "ssh": {
      "user": "barnacle",
      "keyId": "edge",
      "profile": "linux",
      "bannerTimeout": %s
    }
  }],
  "keyStore": {"mode": "keystore", "keys": [{"id": "edge"}]}
}`
	ok, err := Unmarshal([]byte(sprintfConfig(base, "5", `"4s"`)))
	if err != nil {
		t.Fatal(err)
	}
	if ok.Targets[0].CollectFailAfter != 5 || ok.Targets[0].SSH.BannerTimeout != "4s" {
		t.Fatalf("parsed %+v %+v", ok.Targets[0].CollectFailAfter, ok.Targets[0].SSH)
	}
	for _, tc := range []struct {
		fail, timeout, want string
	}{
		{"101", `"5s"`, "collectFailAfter"},
		{"-1", `"5s"`, "collectFailAfter"},
		{"3", `"50ms"`, "bannerTimeout"},
		{"3", `"2m"`, "bannerTimeout"},
		{"3", `"nope"`, "bannerTimeout"},
	} {
		_, err := Unmarshal([]byte(sprintfConfig(base, tc.fail, tc.timeout)))
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("fail %s timeout %s: %v", tc.fail, tc.timeout, err)
		}
	}
}

func sprintfConfig(base, fail, timeout string) string {
	return strings.Replace(strings.Replace(base, "%s", fail, 1), "%s", timeout, 1)
}
