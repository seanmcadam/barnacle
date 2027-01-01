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
