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

func TestHistory(t *testing.T) {
	t.Run("history: a changed save keeps the previous file and restore puts it back", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "config.json")
		now := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
		first := Default()
		first.Timezone = "UTC"
		if err := SaveKeeping(path, first, now); err != nil {
			t.Fatal(err)
		}
		second := first
		second.Interval = "45s"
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
		got, err := RestoreHistory(path, revs[0].ID, now.Add(2*time.Second))
		if err != nil {
			t.Fatal(err)
		}
		if got.Interval != first.Interval {
			t.Fatalf("restored interval %s", got.Interval)
		}
		active, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		want, err := Marshal(first)
		if err != nil {
			t.Fatal(err)
		}
		if string(active) != string(want) {
			t.Fatalf("active bytes differ")
		}
	})

	t.Run("history: an identical save does not add a revision", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "config.json")
		now := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
		cfg := Default()
		if err := SaveKeeping(path, cfg, now); err != nil {
			t.Fatal(err)
		}
		if err := SaveKeeping(path, cfg, now.Add(time.Second)); err != nil {
			t.Fatal(err)
		}
		revs, err := ListHistory(path)
		if err != nil {
			t.Fatal(err)
		}
		if len(revs) != 0 {
			t.Fatalf("revisions %d", len(revs))
		}
	})

	t.Run("history: depth keeps the newest revisions", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "config.json")
		now := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
		cfg := Default()
		if err := SaveKeeping(path, cfg, now); err != nil {
			t.Fatal(err)
		}
		for i := 1; i <= HistoryDepth+1; i++ {
			cfg.Interval = (time.Duration(i+1) * time.Second).String()
			if err := SaveKeeping(path, cfg, now.Add(time.Duration(i)*time.Second)); err != nil {
				t.Fatal(err)
			}
		}
		revs, err := ListHistory(path)
		if err != nil {
			t.Fatal(err)
		}
		if len(revs) != HistoryDepth {
			t.Fatalf("revisions %d", len(revs))
		}
		if revs[0].ID < revs[len(revs)-1].ID {
			t.Fatalf("order %s then %s", revs[0].ID, revs[len(revs)-1].ID)
		}
	})

	t.Run("history: a single-file mount still reports the directory error", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root ignores directory mode")
		}
		dir := t.TempDir()
		path := filepath.Join(dir, "config.json")
		cfg := Default()
		if err := SaveKeeping(path, cfg, time.Unix(0, 0)); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(dir, 0o500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
		cfg.Interval = "45s"
		err := SaveKeeping(path, cfg, time.Unix(2, 0))
		if err == nil || !strings.Contains(err.Error(), "mount the config directory") {
			t.Fatalf("error %v", err)
		}
	})
}

func TestNamed(t *testing.T) {
	t.Run("named: the dev directory sits beside the config directory", func(t *testing.T) {
		if got := NamedDir("/config/config.json"); got != "/configs" {
			t.Fatalf("container dir %s", got)
		}
		root := filepath.Join(t.TempDir(), "barnacle-dev")
		got := NamedDir(filepath.Join(root, "config", "config.json"))
		if got != filepath.Join(root, "configs") {
			t.Fatalf("host dir %s", got)
		}
	})

	t.Run("named: save and load round-trip the pretty file dev.sh lists", func(t *testing.T) {
		dir := t.TempDir()
		cfg := Default()
		cfg.Timezone = "UTC"
		if err := SaveNamed(dir, "lan", cfg); err != nil {
			t.Fatal(err)
		}
		names, err := ListNamed(dir)
		if err != nil {
			t.Fatal(err)
		}
		if len(names) != 1 || names[0] != "lan" {
			t.Fatalf("names %v", names)
		}
		loaded, err := LoadNamed(dir, "lan")
		if err != nil {
			t.Fatal(err)
		}
		if loaded.Timezone != "UTC" {
			t.Fatalf("timezone %s", loaded.Timezone)
		}
		if err := SaveNamed(dir, "../lan", cfg); err == nil {
			t.Fatal("path name was accepted")
		}
	})
}
