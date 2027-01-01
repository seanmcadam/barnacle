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
	"time"
)

func TestIssue297ConfigLeftovers(t *testing.T) {
	if err := validCertDays(CertDays{Warn: 4000, Critical: 1}); err == nil {
		t.Fatal("oversized certDays accepted")
	}

	cfg := Default()
	cfg.Targets = []Target{{
		Name: "gw", Address: "192.0.2.1", DownAfter: 1, UpAfter: 1,
		Checks: []Check{{Name: "web", Kind: KindHTTP, URL: "https://192.0.2.1/", DownAfter: 1, UpAfter: 1, Timeout: "5s"}},
	}}
	cfg.HomeGraphs = &HomeGraphs{Groups: []HomeGraphGroup{{
		ID: "home", Title: "Home",
		Graphs: []HomeGraph{
			{Title: "missing", Series: []HomeSeries{{Target: "gw", Metric: "http_ok", Check: "nope"}}},
			{Title: "bad", Series: []HomeSeries{{Target: "gw", Metric: ""}}},
		},
	}}}
	if err := cfg.validateLoad(); err == nil {
		t.Fatal("non-strict homeGraphs accepted a later invalid series")
	}

	series := HomeSeries{Target: "gw", Metric: "http_ok", Check: "nope"}
	if err := validateHomeSeriesCheck(cfg.Targets, series, false); err != nil {
		t.Fatal(err)
	}

	dropRevision("")

	blocked := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(blocked, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := SaveKeeping(filepath.Join(blocked, "config.json"), Default(), time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)); err == nil {
		t.Fatal("save under a file succeeded")
	}

	hist := t.TempDir()
	for i := 0; i < HistoryDepth+1; i++ {
		name := filepath.Join(hist, time.Date(2026, 1, 1, 0, 0, i, 0, time.UTC).Format("20060102T150405.000000000Z")+".json")
		if err := os.WriteFile(name, []byte("{}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(hist, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(hist, 0o700) })
	if err := pruneHistory(hist); err == nil && os.Geteuid() != 0 {
		t.Fatal("prune of a read-only history dir succeeded")
	}

	if err := validHostname("1.2"); err == nil {
		t.Fatal("dotted numeric hostname accepted")
	}
	if err := validHostPort(":80", false); err == nil {
		t.Fatal("empty host accepted")
	}

	used := map[string]struct{}{"if": {}}
	got := IfaceIdent(strings.Repeat("-", 8), 0, used)
	if got == "" {
		t.Fatal("empty collision ident")
	}
	long := strings.Repeat("a", MaxIfaceName)
	used = map[string]struct{}{long: {}}
	second := IfaceIdent(long, 1, used)
	if second == long {
		t.Fatal("collision kept the same name")
	}
	stemUsed := map[string]struct{}{"-": {}, "--2": {}}
	_ = IfaceIdent("-", 1, stemUsed)

	legacy := Default()
	legacy.Targets = []Target{{Name: "blank", Address: "   ", DownAfter: 1, UpAfter: 1}}
	if err := foldLegacyChecks(&legacy, []Check{{Name: "web", Kind: KindHTTP, URL: "https://192.0.2.9/", DownAfter: 1, UpAfter: 1, Timeout: "5s"}}); err != nil {
		t.Fatal(err)
	}

	if !allowedPath("/tmp/x", []string{"", "/tmp"}) {
		t.Fatal("empty prefix skipped incorrectly")
	}
	if err := validDiskPath("relative"); err == nil {
		t.Fatal("relative disk path accepted")
	}

	if _, err := validStarlinkAddress("not-a-host-port"); err == nil {
		t.Fatal("starlink address without port accepted")
	}

	dup := Default()
	dup.Targets = []Target{
		{Name: "a", Address: "192.0.2.1", DownAfter: 1, UpAfter: 1},
		{Name: "b", Address: "192.0.2.1", DownAfter: 1, UpAfter: 1},
		{Name: "c", Address: "192.0.2.3", DownAfter: 1, UpAfter: 1, DependsOn: "192.0.2.1"},
	}
	if err := dup.validateDependsOn(); err == nil {
		t.Fatal("dependsOn matching two targets accepted")
	}

	byName := map[string]Target{
		"leaf": {Name: "leaf", Address: "192.0.2.8", Disabled: true, DependsOn: ""},
	}
	if got := enabledAncestor("leaf", byName, map[string]string{}, nil); got != "" {
		t.Fatalf("disabled ancestor %q", got)
	}

	store := Default()
	store.StoragePath = "/tmp/foo/../bar"
	if err := validStoragePath(store.StoragePath); err == nil {
		t.Fatal("storagePath with .. accepted")
	}

	inline := Default()
	inline.KeyStore.Mode = ModeInline
	inline.KeyStore.InlineAck = true
	if err := validInlinePrivateKey("edge", "not-pem"); err == nil {
		t.Fatal("non-pem inline key accepted")
	}
}
