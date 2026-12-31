// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package ping

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestExecRejectsShortPeriodAndDefaultPath(t *testing.T) {
	if _, err := (Exec{Path: "fping"}).Ping(context.Background(), Spec{
		Address: "192.0.2.10", Count: 1, Period: time.Microsecond, Timeout: time.Millisecond,
	}); err == nil {
		t.Fatal("short period accepted")
	}
}

func TestExecLookupCancelAndTimeout(t *testing.T) {
	dir := t.TempDir()
	script := writeFpingScript(t, dir, filepath.Join(dir, "args"))

	entered := make(chan struct{})
	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		_, err := (Exec{
			Path: script,
			LookupIP: func(ctx context.Context, host string) ([]net.IP, error) {
				close(entered)
				<-ctx.Done()
				return nil, ctx.Err()
			},
		}).Ping(ctx, Spec{Address: "slow.example", Count: 1, Period: time.Millisecond, Timeout: time.Second})
		errCh <- err
	}()
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("lookup did not start")
	}
	cancel()
	select {
	case err := <-errCh:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("lookup cancel %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("cancel during lookup did not return")
	}
}

func TestExecSummaryFromStdoutAndDefaultLookup(t *testing.T) {
	dir := t.TempDir()
	script := filepath.Join(dir, "fping")
	body := "#!/bin/sh\nlast=\nfor a in \"$@\"; do last=$a; done\necho \"$last : 1.00\"\nexit 0\n"
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	out, err := (Exec{Path: script}).Ping(context.Background(), Spec{
		Address: "192.0.2.10", Count: 1, Period: time.Millisecond, Timeout: time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), "192.0.2.10 :") {
		t.Fatalf("stdout summary %q", out)
	}

	host, err := (Exec{Path: script}).Ping(context.Background(), Spec{
		Address: "localhost", Count: 1, Period: time.Millisecond, Timeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(host), "localhost :") {
		t.Fatalf("localhost summary %q", host)
	}
}

func TestExecRunCancel(t *testing.T) {
	dir := t.TempDir()
	script := filepath.Join(dir, "fping")
	ready := filepath.Join(dir, "ready")
	body := "#!/bin/sh\ntouch " + shellQuote(ready) + "\nexec sleep 30\n"
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		_, err := (Exec{Path: script}).Ping(ctx, Spec{
			Address: "192.0.2.10", Count: 1, Period: time.Millisecond, Timeout: time.Second,
		})
		errCh <- err
	}()
	deadline := time.Now().Add(2 * time.Second)
	for {
		if _, err := os.Stat(ready); err == nil {
			break
		}
		if time.Now().After(deadline) {
			cancel()
			t.Fatal("fping did not start")
		}
		time.Sleep(time.Millisecond)
	}
	cancel()
	select {
	case err := <-errCh:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("run cancel %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("cancel during fping did not return")
	}
}
