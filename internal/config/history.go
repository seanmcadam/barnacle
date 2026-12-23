// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package config

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const (
	// HistoryDirName is the directory of previous active configs, next to
	// the config file. It lives in the mounted config directory so a
	// single-file bind mount fails with the same error as Save.
	HistoryDirName = "history"
	// HistoryDepth is how many previous files are kept. Older ones are
	// removed after a successful save. Twenty is enough to undo an editing
	// session without filling the config volume.
	HistoryDepth = 20
)

// Revision is one previous config file.
type Revision struct {
	ID string
}

// HistoryDir is the directory that holds revisions of the file at path.
func HistoryDir(path string) string {
	return filepath.Join(filepath.Dir(path), HistoryDirName)
}

// NamedDir is the directory of named configs next to the config directory.
// scripts/dev.sh stores those files in <state>/configs while the active
// file is <state>/config/config.json. Inside the dev container the active
// file is /config/config.json, so this path is /configs, where
// compose.dev.yaml mounts the same host directory.
func NamedDir(path string) string {
	return filepath.Clean(filepath.Join(filepath.Dir(path), "..", "configs"))
}

// SaveKeeping writes cfg with the same atomic replace as Save.
// When the current file exists and its bytes differ, those bytes are kept
// as a revision. The revision is removed again if the replace fails, and
// history is pruned only after the new file is in place. now supplies the
// revision id so tests can use a fake clock. An identical file does not
// add a revision.
func SaveKeeping(path string, cfg Config, now time.Time) error {
	data, err := Marshal(cfg)
	if err != nil {
		return err
	}
	return writeKeeping(path, data, now)
}

// ListHistory returns revisions newest first.
func ListHistory(path string) ([]Revision, error) {
	entries, err := os.ReadDir(HistoryDir(path))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("config: %w", err)
	}
	var out []Revision
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		id := strings.TrimSuffix(entry.Name(), ".json")
		if err := validRevision(id); err != nil {
			continue
		}
		out = append(out, Revision{ID: id})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID > out[j].ID })
	return out, nil
}

// ReadHistory loads one revision. The id is a single file name, not a path.
func ReadHistory(path, id string) (Config, error) {
	if err := validRevision(id); err != nil {
		return Config{}, err
	}
	data, err := os.ReadFile(filepath.Join(HistoryDir(path), id+".json"))
	if err != nil {
		return Config{}, fmt.Errorf("config: %w", err)
	}
	return Unmarshal(data)
}

// RestoreHistory makes a revision the active file.
// The current file is kept as a new revision when it differs.
func RestoreHistory(path, id string, now time.Time) (Config, error) {
	cfg, err := ReadHistory(path, id)
	if err != nil {
		return Config{}, err
	}
	if err := SaveKeeping(path, cfg, now); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

func writeKeeping(path string, data []byte, now time.Time) error {
	prev, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("config: %w", err)
	}
	var kept string
	if err == nil && !bytes.Equal(prev, data) {
		kept, err = keepRevision(path, prev, now)
		if err != nil {
			return err
		}
	}
	if err := os.MkdirAll(filepath.Dir(path), dirMode); err != nil {
		dropRevision(kept)
		return saveErr(path, err)
	}
	if err := writeAtomic(path, data, fileMode); err != nil {
		dropRevision(kept)
		return err
	}
	if kept == "" {
		return nil
	}
	return pruneHistory(HistoryDir(path))
}

func keepRevision(path string, prev []byte, now time.Time) (string, error) {
	dir := HistoryDir(path)
	if err := os.MkdirAll(dir, dirMode); err != nil {
		return "", saveErr(path, err)
	}
	id := revisionID(now)
	name := filepath.Join(dir, id+".json")
	for n := 2; n < 100; n++ {
		if _, err := os.Stat(name); os.IsNotExist(err) {
			break
		}
		name = filepath.Join(dir, fmt.Sprintf("%s-%d.json", id, n))
	}
	if err := writeAtomic(name, prev, fileMode); err != nil {
		return "", err
	}
	return name, nil
}

func dropRevision(name string) {
	if name == "" {
		return
	}
	_ = os.Remove(name)
}

func revisionID(now time.Time) string {
	if now.IsZero() {
		now = time.Unix(0, 0)
	}
	return now.UTC().Format("20060102T150405.000000000Z")
}

func pruneHistory(dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("config: %w", err)
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		names = append(names, entry.Name())
	}
	sort.Strings(names)
	if len(names) <= HistoryDepth {
		return nil
	}
	for _, name := range names[:len(names)-HistoryDepth] {
		if err := os.Remove(filepath.Join(dir, name)); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("config: %w", err)
		}
	}
	return nil
}

func validRevision(id string) error {
	if id == "" || len(id) > 80 || id == "." || id == ".." {
		return fmt.Errorf("config: revision %q", id)
	}
	for _, r := range id {
		switch {
		case r >= '0' && r <= '9', r >= 'A' && r <= 'Z', r >= 'a' && r <= 'z', r == '-', r == '.':
		default:
			return fmt.Errorf("config: revision %q", id)
		}
	}
	return nil
}
