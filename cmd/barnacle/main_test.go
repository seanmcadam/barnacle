// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package main

import (
	"bytes"
	"context"
	"runtime"
	"strings"
	"testing"

	"github.com/seanmcadam/barnacle/internal/version"
)

func TestVersionCommand(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run(&stdout, &stderr, []string{"version"})
	if code != 0 {
		t.Fatalf("code %d, stderr %q", code, stderr.String())
	}
	if stderr.Len() != 0 {
		t.Fatalf("stderr %q", stderr.String())
	}
	got := stdout.String()
	for _, part := range []string{
		"barnacle ",
		"version=" + version.Version,
		"arch=" + runtime.GOARCH,
	} {
		if !strings.Contains(got, part) {
			t.Fatalf("stdout %q missing %q", got, part)
		}
	}
}

func TestUsage(t *testing.T) {
	cases := [][]string{
		{"nope"},
		{"version", "extra"},
	}
	for _, args := range cases {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := run(&stdout, &stderr, args)
			if code != 2 {
				t.Fatalf("code %d", code)
			}
			if !strings.Contains(stderr.String(), "usage") {
				t.Fatalf("stderr %q", stderr.String())
			}
			if stdout.Len() != 0 {
				t.Fatalf("stdout %q", stdout.String())
			}
		})
	}
}

func TestServeStopsWhenContextEnds(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var stderr bytes.Buffer
	if code := serve(ctx, &stderr); code != 0 {
		t.Fatalf("code %d", code)
	}
	got := stderr.String()
	for _, part := range []string{"version=", "arch=" + runtime.GOARCH, "stopping"} {
		if !strings.Contains(got, part) {
			t.Fatalf("log %q missing %q", got, part)
		}
	}
}
