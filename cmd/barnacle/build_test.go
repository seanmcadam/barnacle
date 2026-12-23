// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package main

import (
	"bytes"
	"debug/elf"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/seanmcadam/barnacle/internal/config"
)

func TestStaticBuild(t *testing.T) {
	for _, arch := range []string{"amd64", "arm64"} {
		t.Run(arch, func(t *testing.T) {
			t.Parallel()
			bin := build(t, arch, "-s -w")
			assertStaticELF(t, bin, arch)
		})
	}
}

func TestLdflagsAndSIGTERM(t *testing.T) {
	const (
		ver    = "v0.0.0-test"
		commit = "abc123"
		date   = "2026-12-11T00:00:00Z"
	)
	ldflags := "-s -w" +
		" -X github.com/seanmcadam/barnacle/internal/version.Version=" + ver +
		" -X github.com/seanmcadam/barnacle/internal/version.Commit=" + commit +
		" -X github.com/seanmcadam/barnacle/internal/version.Date=" + date
	bin := build(t, runtime.GOARCH, ldflags)
	// Privileged ports 514 and 162 need root. This process test uses
	// unused high ports so it can still start the receivers and stop them.
	cfg := config.Default()
	cfg.Syslog.UDP = net.JoinHostPort("127.0.0.1", freeUDPPort(t))
	cfg.Syslog.TCP = net.JoinHostPort("127.0.0.1", freeTCPPort(t))
	cfg.Traps.Listen = net.JoinHostPort("127.0.0.1", freeUDPPort(t))
	path := filepath.Join(t.TempDir(), "config.json")
	if err := config.Save(path, cfg); err != nil {
		t.Fatal(err)
	}
	t.Setenv("BARNACLE_CONFIG", path)

	out, err := exec.Command(bin, "version").CombinedOutput()
	if err != nil {
		t.Fatalf("version: %v\n%s", err, out)
	}
	text := string(out)
	for _, part := range []string{
		"version=" + ver,
		"commit=" + commit,
		"built=" + date,
		"os=" + runtime.GOOS,
		"arch=" + runtime.GOARCH,
	} {
		if !strings.Contains(text, part) {
			t.Fatalf("version output %q missing %q", text, part)
		}
	}

	cmd := exec.Command(bin)
	stderr, err := cmd.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
	})

	var (
		mu  sync.Mutex
		buf bytes.Buffer
	)
	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		tmp := make([]byte, 256)
		for {
			n, rerr := stderr.Read(tmp)
			if n > 0 {
				mu.Lock()
				buf.Write(tmp[:n])
				mu.Unlock()
			}
			if rerr != nil {
				return
			}
		}
	}()

	deadline := time.Now().Add(10 * time.Second)
	started := false
	for time.Now().Before(deadline) {
		mu.Lock()
		ok := bytes.Contains(buf.Bytes(), []byte("version="+ver))
		mu.Unlock()
		if ok {
			started = true
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !started {
		mu.Lock()
		got := buf.String()
		mu.Unlock()
		t.Fatalf("process did not log its version: %q", got)
	}

	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	waitErr := make(chan error, 1)
	go func() { waitErr <- cmd.Wait() }()
	select {
	case err := <-waitErr:
		if err != nil {
			t.Fatalf("exit after SIGTERM: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("timeout waiting for SIGTERM exit")
	}
	<-readDone

	mu.Lock()
	got := buf.String()
	mu.Unlock()
	if !strings.Contains(got, "stopping") {
		t.Fatalf("log %q", got)
	}
	if !strings.Contains(got, "arch="+runtime.GOARCH) {
		t.Fatalf("log %q", got)
	}
}

func build(t *testing.T, arch, ldflags string) string {
	t.Helper()
	out := filepath.Join(t.TempDir(), "barnacle")
	cmd := exec.Command("go", "build", "-buildvcs=false", "-trimpath", "-o", out, "-ldflags", ldflags, ".")
	cmd.Env = envReplace(os.Environ(), map[string]string{
		"CGO_ENABLED": "0",
		"GOOS":        "linux",
		"GOARCH":      arch,
	})
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go build GOARCH=%s: %v\n%s", arch, err, output)
	}
	return out
}

func envReplace(base []string, replace map[string]string) []string {
	out := make([]string, 0, len(base)+len(replace))
	for _, kv := range base {
		key, _, _ := strings.Cut(kv, "=")
		if _, ok := replace[key]; ok {
			continue
		}
		out = append(out, kv)
	}
	for k, v := range replace {
		out = append(out, k+"="+v)
	}
	return out
}

func assertStaticELF(t *testing.T, path, arch string) {
	t.Helper()
	f, err := elf.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()

	var want elf.Machine
	switch arch {
	case "amd64":
		want = elf.EM_X86_64
	case "arm64":
		want = elf.EM_AARCH64
	default:
		t.Fatalf("unknown arch %s", arch)
	}
	if f.Machine != want {
		t.Fatalf("machine = %s, want %s", f.Machine, want)
	}
	for _, p := range f.Progs {
		if p.Type == elf.PT_INTERP {
			t.Fatal("binary has a dynamic interpreter")
		}
	}
}

func freeTCPPort(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	return strconv.Itoa(port)
}

func freeUDPPort(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := pc.LocalAddr().(*net.UDPAddr).Port
	if err := pc.Close(); err != nil {
		t.Fatal(err)
	}
	return strconv.Itoa(port)
}
