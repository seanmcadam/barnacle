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
	"strings"
)

const (
	fileMode = 0o600
	dirMode  = 0o700

	// AllowUnsafePathsEnv lets an operator keep a custom host or storage
	// path that is outside the built-in prefix allow-list.
	AllowUnsafePathsEnv = "BARNACLE_ALLOW_UNSAFE_PATHS"
)

func allowUnsafePaths() bool {
	v := strings.TrimSpace(os.Getenv(AllowUnsafePathsEnv))
	return v == "1" || strings.EqualFold(v, "true") || strings.EqualFold(v, "yes")
}

func underPrefix(path, prefix string) bool {
	if path == prefix {
		return true
	}
	if prefix == string(filepath.Separator) {
		return strings.HasPrefix(path, prefix)
	}
	return strings.HasPrefix(path, prefix+string(filepath.Separator))
}

func allowedPath(path string, prefixes []string) bool {
	if allowUnsafePaths() {
		return true
	}
	for _, prefix := range prefixes {
		if prefix == "" {
			continue
		}
		if underPrefix(path, filepath.Clean(prefix)) {
			return true
		}
	}
	return false
}

func tempPrefixes() []string {
	out := []string{"/tmp"}
	if tmp := os.TempDir(); tmp != "" {
		out = append(out, tmp)
	}
	return out
}

func validProcPath(path string) error {
	if err := validAbsPath("host.proc", path); err != nil {
		return err
	}
	if !allowedPath(path, []string{"/proc", "/host/proc"}) {
		return fmt.Errorf("config: host.proc %q", path)
	}
	return nil
}

func validSysPath(path string) error {
	if err := validAbsPath("host.sys", path); err != nil {
		return err
	}
	if !allowedPath(path, []string{"/sys", "/host/sys"}) {
		return fmt.Errorf("config: host.sys %q", path)
	}
	return nil
}

func validDiskPath(path string) error {
	if err := validAbsPath("host.disks", path); err != nil {
		return err
	}
	prefixes := append([]string{"/", "/data", "/mnt", "/media", "/home", "/host", "/var", "/opt", "/usr", "/srv"}, tempPrefixes()...)
	if !allowedPath(path, prefixes) {
		return fmt.Errorf("config: host.disks %q", path)
	}
	return nil
}

func validStoragePrefix(path string) error {
	prefixes := append([]string{"/data", "/var/lib/barnacle"}, tempPrefixes()...)
	if !allowedPath(path, prefixes) {
		return fmt.Errorf("config: storagePath %q", path)
	}
	return nil
}
