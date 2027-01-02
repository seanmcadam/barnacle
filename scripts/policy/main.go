// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

// Command policy enforces the repository working-rule checks.
package main

import (
	"fmt"
	"io"
	"os"
)

var exit = os.Exit

func main() {
	exit(run(os.Args[1:], os.Stdout, os.Stderr, os.Getenv))
}

func run(args []string, stdout, stderr io.Writer, getenv func(string) string) int {
	root, err := os.Getwd()
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "policy: %v\n", err)
		return 1
	}
	if len(args) > 0 && args[0] == "tag" {
		if len(args) != 2 {
			_, _ = fmt.Fprintln(stderr, "policy: usage: policy tag <name>")
			return 2
		}
		if err := checkTag(root, args[1]); err != nil {
			_, _ = fmt.Fprintf(stderr, "policy: %v\n", err)
			return 1
		}
		return 0
	}
	res, err := checkAll(root, getenv)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "policy: %v\n", err)
		return 1
	}
	if out := getenv("GITHUB_OUTPUT"); out != "" {
		f, ferr := os.OpenFile(out, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
		if ferr != nil {
			_, _ = fmt.Fprintf(stderr, "policy: %v\n", ferr)
			return 1
		}
		val := "false"
		if res.needsApproval {
			val = "true"
		}
		if _, werr := fmt.Fprintf(f, "needs_approval=%s\n", val); werr != nil {
			_ = f.Close()
			_, _ = fmt.Fprintf(stderr, "policy: %v\n", werr)
			return 1
		}
		if cerr := f.Close(); cerr != nil {
			_, _ = fmt.Fprintf(stderr, "policy: %v\n", cerr)
			return 1
		}
	}
	for _, line := range res.reports {
		_, _ = fmt.Fprintf(stdout, "policy: %s\n", line)
	}
	if res.needsApproval {
		_, _ = fmt.Fprintln(stdout, "policy: owner approval required")
		for _, line := range res.approvalReasons {
			_, _ = fmt.Fprintf(stdout, "policy: %s\n", line)
		}
		if getenv("GITHUB_ACTIONS") == "" {
			return 1
		}
	}
	_, _ = fmt.Fprintln(stdout, "policy: ok")
	return 0
}
