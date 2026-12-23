// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package config

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// ValidConfigName matches the names scripts/dev.sh accepts for
// configs/<name>.json. The name is one path component.
func ValidConfigName(name string) error {
	if name == "" || len(name) > 64 || name == "." || name == ".." || strings.HasPrefix(name, ".") {
		return fmt.Errorf("config: name %q", name)
	}
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case r == '.' || r == '_' || r == '-':
		default:
			return fmt.Errorf("config: name %q", name)
		}
	}
	return nil
}

// ListNamed returns config names in dir, without the .json suffix, sorted.
func ListNamed(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("config: %w", err)
	}
	var names []string
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		name := strings.TrimSuffix(entry.Name(), ".json")
		if err := ValidConfigName(name); err != nil {
			continue
		}
		names = append(names, name)
	}
	sort.Strings(names)
	return names, nil
}

// SaveNamed writes cfg as configs/<name>.json using the same pretty JSON
// and validation as barnacle check.
func SaveNamed(dir, name string, cfg Config) error {
	if err := ValidConfigName(name); err != nil {
		return err
	}
	data, err := Marshal(cfg)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, dirMode); err != nil {
		return saveErr(dir, err)
	}
	return writeAtomic(filepath.Join(dir, name+".json"), data, fileMode)
}

// LoadNamed reads one named config.
func LoadNamed(dir, name string) (Config, error) {
	if err := ValidConfigName(name); err != nil {
		return Config{}, err
	}
	data, err := os.ReadFile(filepath.Join(dir, name+".json"))
	if err != nil {
		return Config{}, fmt.Errorf("config: %w", err)
	}
	return Unmarshal(data)
}
