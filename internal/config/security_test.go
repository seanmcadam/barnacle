// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package config

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestTrapCredentialsRequired(t *testing.T) {
	cfg := Default()
	on := true
	cfg.Traps.Enabled = &on
	if err := cfg.Validate(); err == nil {
		t.Fatal("enabled traps with no community or user were accepted")
	}
	cfg.Traps.Community = "public"
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	cfg.Traps.Community = ""
	cfg.Traps.User = "trapops"
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestConfigFileMode(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "nested", "config.json")
	if err := Save(path, Default()); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("file mode %o", info.Mode().Perm())
	}
	dirInfo, err := os.Stat(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	if dirInfo.Mode().Perm() != 0o700 {
		t.Fatalf("dir mode %o", dirInfo.Mode().Perm())
	}

	named := filepath.Join(dir, "configs")
	if err := SaveNamed(named, "lan", Default()); err != nil {
		t.Fatal(err)
	}
	namedInfo, err := os.Stat(filepath.Join(named, "lan.json"))
	if err != nil {
		t.Fatal(err)
	}
	if namedInfo.Mode().Perm() != 0o600 {
		t.Fatalf("named mode %o", namedInfo.Mode().Perm())
	}
	namedDir, err := os.Stat(named)
	if err != nil {
		t.Fatal(err)
	}
	if namedDir.Mode().Perm() != 0o700 {
		t.Fatalf("named dir mode %o", namedDir.Mode().Perm())
	}
}

func TestHistoryFileMode(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	first := Default()
	now := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	if err := SaveKeeping(path, first, now); err != nil {
		t.Fatal(err)
	}
	second := first
	second.Timezone = "UTC"
	if err := SaveKeeping(path, second, now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	revs, err := ListHistory(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(revs) != 1 {
		t.Fatalf("revisions %d", len(revs))
	}
	info, err := os.Stat(filepath.Join(HistoryDir(path), revs[0].ID+".json"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("history mode %o", info.Mode().Perm())
	}
	histDir, err := os.Stat(HistoryDir(path))
	if err != nil {
		t.Fatal(err)
	}
	if histDir.Mode().Perm() != 0o700 {
		t.Fatalf("history dir mode %o", histDir.Mode().Perm())
	}
}

func TestPathAllowList(t *testing.T) {
	cfg := Default()
	cfg.Host.Proc = "/etc"
	if err := cfg.Validate(); err == nil {
		t.Fatal("host.proc /etc accepted")
	}
	cfg = Default()
	cfg.Host.Sys = "/tmp"
	if err := cfg.Validate(); err == nil {
		t.Fatal("host.sys /tmp accepted")
	}
	cfg = Default()
	cfg.Host.Proc = "/host/proc"
	cfg.Host.Sys = "/host/sys"
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	cfg = Default()
	cfg.StoragePath = "/etc/barnacle"
	if err := cfg.Validate(); err == nil {
		t.Fatal("storagePath /etc/barnacle accepted")
	}
	cfg.StoragePath = filepath.Join(t.TempDir(), "metrics")
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	cfg.StoragePath = "/data"
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	cfg.StoragePath = "/var/lib/barnacle"
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}

	t.Setenv(AllowUnsafePathsEnv, "1")
	cfg = Default()
	cfg.Host.Proc = "/etc"
	cfg.StoragePath = "/etc/barnacle"
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestProbeAllowCIDRs(t *testing.T) {
	cfg := Default()
	cfg.Probe.AllowCIDRs = []string{"192.0.2.0/24"}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	cfg.Probe.AllowCIDRs = []string{"not-a-cidr"}
	if err := cfg.Validate(); err == nil {
		t.Fatal("bad cidr accepted")
	}
}

func TestMarshalOmitsEmptyProbe(t *testing.T) {
	data, err := Marshal(Default())
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(data, []byte(`"probe"`)) {
		t.Fatalf("empty probe was written\n%s", data)
	}
	cfg := Default()
	cfg.Probe.AllowCIDRs = []string{"192.0.2.0/24"}
	data, err = Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(data, []byte(`"allowCidrs"`)) {
		t.Fatalf("probe allow list missing\n%s", data)
	}
}

func TestExampleConfigsStayCanonical(t *testing.T) {
	path := filepath.Join("..", "..", "deploy", "examples", "lan.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := Unmarshal(raw)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, raw) {
		t.Fatalf("%s is not canonical\n%s", path, got)
	}
}

func TestWeakSNMPAuth(t *testing.T) {
	cfg := Default()
	if cfg.WeakSNMPAuth() {
		t.Fatal("default reported weak auth")
	}
	cfg.Traps.User = "trapops"
	cfg.Traps.AuthProtocol = "MD5"
	cfg.Traps.AuthPass = "example-auth"
	if !cfg.WeakSNMPAuth() {
		t.Fatal("MD5 was not reported")
	}
}
