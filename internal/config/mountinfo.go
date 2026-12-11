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
	"path"
	"strconv"
	"strings"
)

// MountInfo is the source of mount information.
// The process reads /proc/self/mountinfo. Tests pass a fake.
type MountInfo interface {
	ReadMountInfo() ([]byte, error)
}

// ProcMountInfo reads /proc/self/mountinfo, or Path when that is set.
type ProcMountInfo struct {
	Path string
}

// ReadMountInfo returns the mount table.
func (p ProcMountInfo) ReadMountInfo() ([]byte, error) {
	name := p.Path
	if name == "" {
		name = "/proc/self/mountinfo"
	}
	data, err := os.ReadFile(name)
	if err != nil {
		return nil, fmt.Errorf("config: mountinfo: %w", err)
	}
	return data, nil
}

// Mount is one mount point from mountinfo.
type Mount struct {
	MountPoint string
}

// ParseMountInfo parses /proc/self/mountinfo text.
// A path is persistent when it appears as a mount point (requirement 4.6).
// The optional-field separator is the hyphen required by the format.
func ParseMountInfo(data []byte) ([]Mount, error) {
	if len(data) == 0 {
		return nil, nil
	}
	var mounts []Mount
	for lineNo, line := range bytes.Split(data, []byte("\n")) {
		text := strings.TrimRight(string(line), "\r")
		if strings.TrimSpace(text) == "" {
			continue
		}
		point, err := parseMountLine(text)
		if err != nil {
			return nil, fmt.Errorf("config: mountinfo line %d: %w", lineNo+1, err)
		}
		mounts = append(mounts, Mount{MountPoint: point})
	}
	return mounts, nil
}

// Persistent reports whether path is a mount point in src.
// A path that is not a mount is not persistent.
func Persistent(src MountInfo, mountPath string) (bool, error) {
	data, err := src.ReadMountInfo()
	if err != nil {
		return false, err
	}
	mounts, err := ParseMountInfo(data)
	if err != nil {
		return false, err
	}
	want := path.Clean(mountPath)
	for _, mount := range mounts {
		if path.Clean(mount.MountPoint) == want {
			return true, nil
		}
	}
	return false, nil
}

func parseMountLine(line string) (string, error) {
	fields := strings.Fields(line)
	if len(fields) < 10 {
		return "", fmt.Errorf("short line")
	}
	sep := -1
	for i, field := range fields {
		if field == "-" {
			sep = i
			break
		}
	}
	// mount id, parent, major:minor, root, mount point, options, then "-".
	if sep < 6 || sep+3 >= len(fields) {
		return "", fmt.Errorf("missing separator")
	}
	return unescapeMount(fields[4])
}

func unescapeMount(s string) (string, error) {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' {
			b.WriteByte(s[i])
			continue
		}
		if i+3 >= len(s) {
			return "", fmt.Errorf("bad escape")
		}
		oct := s[i+1 : i+4]
		v, err := strconv.ParseUint(oct, 8, 8)
		if err != nil {
			return "", fmt.Errorf("bad escape")
		}
		b.WriteByte(byte(v))
		i += 3
	}
	return b.String(), nil
}
