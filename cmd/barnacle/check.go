// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package main

import (
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/seanmcadam/barnacle/internal/config"
)

// checkConfig reads one config file and validates it.
// A missing file is an error. The file is not created or rewritten.
// --print writes the canonical pretty JSON to stdout.
func checkConfig(stdout, stderr io.Writer, args []string) int {
	printCanonical := false
	path := ""
	for _, arg := range args {
		switch {
		case arg == "--print":
			printCanonical = true
		case arg == "-h" || arg == "--help":
			if _, err := fmt.Fprintf(stdout, "usage: barnacle check [--print] [path]\n"); err != nil {
				return 1
			}
			return 0
		case strings.HasPrefix(arg, "-"):
			if _, err := fmt.Fprintf(stderr, "barnacle: check: unknown flag %s\n", arg); err != nil {
				return 1
			}
			return 2
		case path == "":
			path = arg
		default:
			if _, err := fmt.Fprintf(stderr, "barnacle: usage: barnacle check [--print] [path]\n"); err != nil {
				return 1
			}
			return 2
		}
	}
	if path == "" {
		path = os.Getenv("BARNACLE_CONFIG")
	}
	if path == "" {
		path = config.DefaultPath
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if _, werr := fmt.Fprintf(stderr, "barnacle: %v\n", err); werr != nil {
			return 1
		}
		return 1
	}
	cfg, err := config.Unmarshal(data)
	if err != nil {
		if _, werr := fmt.Fprintf(stderr, "barnacle: %v\n", err); werr != nil {
			return 1
		}
		return 1
	}
	if err := cfg.Validate(); err != nil {
		if _, werr := fmt.Fprintf(stderr, "barnacle: %v\n", err); werr != nil {
			return 1
		}
		return 1
	}
	if printCanonical {
		out, err := config.Marshal(cfg)
		if err != nil {
			if _, werr := fmt.Fprintf(stderr, "barnacle: %v\n", err); werr != nil {
				return 1
			}
			return 1
		}
		if _, err := stdout.Write(out); err != nil {
			return 1
		}
		return 0
	}
	if _, err := fmt.Fprintf(stdout, "config ok\n"); err != nil {
		return 1
	}
	return 0
}
