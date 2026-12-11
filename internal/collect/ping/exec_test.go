// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package ping

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestExecScript(t *testing.T) {
	dir := t.TempDir()
	argsPath := filepath.Join(dir, "args")
	script := filepath.Join(dir, "fping")
	body := "#!/bin/sh\nprintf '%s\\n' \"$@\" > " + shellQuote(argsPath) + "\necho \"$1\" >/dev/null\nlast=\nfor a in \"$@\"; do last=$a; done\necho \"$last : 1.00 - 3.00\" >&2\nexit 1\n"
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	out, err := (Exec{Path: script}).Ping(context.Background(), Spec{
		Address: "192.0.2.10",
		Count:   3,
		Period:  200 * time.Millisecond,
		Timeout: 500 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(out)) != "192.0.2.10 : 1.00 - 3.00" {
		t.Fatalf("output %q", out)
	}
	got, err := os.ReadFile(argsPath)
	if err != nil {
		t.Fatal(err)
	}
	want := "-4\n-C\n3\n-q\n-r\n0\n-p\n200\n-t\n500\n192.0.2.10\n"
	if string(got) != want {
		t.Fatalf("args =\n%s\nwant\n%s", got, want)
	}

	v6, err := (Exec{Path: script}).Ping(context.Background(), Spec{
		Address: "2001:db8::10",
		Count:   1,
		Period:  time.Millisecond,
		Timeout: time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(v6), "2001:db8::10 :") {
		t.Fatalf("v6 output %q", v6)
	}
	got, err = os.ReadFile(argsPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(got), "-6\n") {
		t.Fatalf("v6 args =\n%s", got)
	}
}

func TestExecFailures(t *testing.T) {
	dir := t.TempDir()
	script := filepath.Join(dir, "fping")
	body := "#!/bin/sh\necho 'fping: unknown' >&2\nexit 3\n"
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := (Exec{Path: script}).Ping(context.Background(), Spec{
		Address: "192.0.2.10",
		Count:   1,
		Period:  time.Millisecond,
		Timeout: time.Millisecond,
	}); err == nil {
		t.Fatal("exit 3 returned nil")
	}
	if _, err := (Exec{Path: script}).Ping(context.Background(), Spec{
		Count:   1,
		Period:  time.Millisecond,
		Timeout: time.Millisecond,
	}); err == nil {
		t.Fatal("empty address returned nil")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := (Exec{Path: script}).Ping(ctx, Spec{
		Address: "192.0.2.10",
		Count:   1,
		Period:  time.Millisecond,
		Timeout: time.Millisecond,
	}); err == nil {
		t.Fatal("cancelled ping returned nil")
	}
	if _, err := (Exec{Path: filepath.Join(dir, "missing")}).Ping(context.Background(), Spec{
		Address: "192.0.2.10",
		Count:   1,
		Period:  time.Millisecond,
		Timeout: time.Millisecond,
	}); err == nil {
		t.Fatal("missing binary returned nil")
	}
}

func shellQuote(path string) string {
	return "'" + strings.ReplaceAll(path, "'", "'\\''") + "'"
}
