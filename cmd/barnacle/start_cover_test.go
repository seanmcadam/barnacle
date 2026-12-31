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
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/seanmcadam/barnacle/internal/clock"
	"github.com/seanmcadam/barnacle/internal/config"
	"golang.org/x/crypto/bcrypt"
)

func TestStartStoreOpenError(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	storePath := filepath.Join(dir, "metrics")
	if err := os.WriteFile(storePath, []byte("not a store"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg := quietConfig()
	cfg.StoragePath = storePath
	if err := config.Save(path, cfg); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var stderr bytes.Buffer
	if code := start(ctx, &stderr, options{ConfigPath: path}); code != 1 {
		t.Fatalf("code %d, log %q", code, stderr.String())
	}
	if !strings.Contains(stderr.String(), "storage") && !strings.Contains(stderr.String(), storePath) && stderr.Len() == 0 {
		t.Fatalf("log %q", stderr.String())
	}
}

func TestStartKeysOpenError(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	if err := os.WriteFile(filepath.Join(dir, "keys"), []byte("not a directory"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := config.Save(path, quietConfig()); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var stderr bytes.Buffer
	if code := start(ctx, &stderr, options{ConfigPath: path}); code != 1 {
		t.Fatalf("code %d, log %q", code, stderr.String())
	}
	if !strings.Contains(stderr.String(), "keystore") && !strings.Contains(stderr.String(), "keys") {
		t.Fatalf("log %q", stderr.String())
	}
}

func TestStartLogsMountErrorAndPersistentMount(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	if err := config.Save(path, quietConfig()); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	var stderr bytes.Buffer
	if code := start(ctx, &stderr, options{ConfigPath: path, Mounts: errMount{}}); code != 0 {
		t.Fatalf("code %d, log %q", code, stderr.String())
	}
	if !strings.Contains(stderr.String(), "config mount") {
		t.Fatalf("log %q", stderr.String())
	}

	stderr.Reset()
	mounts := staticMount{data: []byte("21 1 8:1 / " + dir + " rw,relatime - ext4 /dev/sda1 rw\n")}
	if code := start(ctx, &stderr, options{ConfigPath: path, Mounts: mounts}); code != 0 {
		t.Fatalf("persistent code %d, log %q", code, stderr.String())
	}
	if !strings.Contains(stderr.String(), "persistent") {
		t.Fatalf("log %q", stderr.String())
	}
}

func TestStartHTTPBindFailure(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	path := writeQuietConfig(t, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var stderr bytes.Buffer
	code := start(ctx, &stderr, options{ConfigPath: path, Listen: ln.Addr().String()})
	if code != 1 {
		t.Fatalf("code %d, log %q", code, stderr.String())
	}
	if !strings.Contains(stderr.String(), "listen") && !strings.Contains(stderr.String(), "bind") && !strings.Contains(stderr.String(), "address already in use") {
		t.Fatalf("log %q", stderr.String())
	}
}

func TestStartSyslogBindFailure(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pc.Close() }()
	udp := pc.LocalAddr().String()
	path := writeQuietConfig(t, func(cfg *config.Config) {
		on := true
		cfg.Syslog.Enabled = &on
		cfg.Syslog.UDP = udp
		cfg.Syslog.TCP = "127.0.0.1:" + freeTCPPort(t)
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var stderr bytes.Buffer
	code := start(ctx, &stderr, options{ConfigPath: path, Listen: "127.0.0.1:0"})
	if code != 1 {
		t.Fatalf("code %d, log %q", code, stderr.String())
	}
	if !strings.Contains(stderr.String(), "syslog") {
		t.Fatalf("log %q", stderr.String())
	}
}

func TestStartTrapBindFailure(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pc.Close() }()
	path := writeQuietConfig(t, func(cfg *config.Config) {
		on := true
		cfg.Traps.Enabled = &on
		cfg.Traps.Listen = pc.LocalAddr().String()
		cfg.Traps.Community = "public"
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var stderr bytes.Buffer
	code := start(ctx, &stderr, options{ConfigPath: path, Listen: "127.0.0.1:0"})
	if code != 1 {
		t.Fatalf("code %d, log %q", code, stderr.String())
	}
	if !strings.Contains(stderr.String(), "trap") {
		t.Fatalf("log %q", stderr.String())
	}
}

func TestStartServeErrorOnBadListen(t *testing.T) {
	path := writeQuietConfig(t, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var stderr bytes.Buffer
	code := start(ctx, &stderr, options{ConfigPath: path, Listen: "127.0.0.1:99999"})
	if code != 1 {
		t.Fatalf("code %d, log %q", code, stderr.String())
	}
	if !strings.Contains(stderr.String(), "stopping") {
		t.Fatalf("log %q", stderr.String())
	}
}

func TestStartBindsReceiversAndStops(t *testing.T) {
	path := writeQuietConfig(t, func(cfg *config.Config) {
		on := true
		cfg.Syslog.Enabled = &on
		cfg.Syslog.UDP = "127.0.0.1:" + freeUDPPort(t)
		cfg.Syslog.TCP = "127.0.0.1:" + freeTCPPort(t)
		cfg.Traps.Enabled = &on
		cfg.Traps.Listen = "127.0.0.1:" + freeUDPPort(t)
		cfg.Traps.Community = "public"
		cfg.Host.Enabled = true
		cfg.Targets = []config.Target{{Name: "loop", Address: "127.0.0.1", DownAfter: 1, UpAfter: 1}}
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stderr := newReadyLog("listen ")
	done := make(chan int, 1)
	go func() {
		done <- start(ctx, stderr, options{
			ConfigPath: path,
			Listen:     "127.0.0.1:0",
			Clock:      clock.NewFake(time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)),
			Mounts:     staticMount{data: []byte("21 1 8:1 / / rw,relatime - ext4 /dev/sda1 rw\n")},
		})
	}()
	waitReady(t, stderr.ready, "listen")
	cancel()
	if code := waitCode(t, done, "shutdown"); code != 0 {
		t.Fatalf("code %d, log %q", code, stderr.String())
	}
	log := stderr.String()
	for _, part := range []string{"syslog udp", "trap udp", "host true", "stopping"} {
		if !strings.Contains(log, part) {
			t.Fatalf("log %q missing %q", log, part)
		}
	}
}

func TestStartLocalAuth(t *testing.T) {
	hash, err := bcrypt.GenerateFromPassword([]byte("secret"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	path := writeQuietConfig(t, func(cfg *config.Config) {
		cfg.Auth.Mode = config.AuthLocal
		cfg.Auth.Users = []config.User{{Name: "ada", PasswordHash: string(hash)}}
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stderr := newReadyLog("auth local")
	done := make(chan int, 1)
	go func() {
		done <- start(ctx, stderr, options{ConfigPath: path, Listen: "127.0.0.1:0"})
	}()
	waitReady(t, stderr.ready, "auth")
	cancel()
	if code := waitCode(t, done, "shutdown"); code != 0 {
		t.Fatalf("code %d, log %q", code, stderr.String())
	}
}

func TestRunServesUntilNotifyContextEnds(t *testing.T) {
	path := writeQuietConfig(t, nil)
	t.Setenv("BARNACLE_CONFIG", path)
	t.Setenv("BARNACLE_LISTEN", "127.0.0.1:0")
	ctx, cancel := context.WithCancel(context.Background())
	prev := notifyStop
	notifyStop = func(context.Context, ...os.Signal) (context.Context, context.CancelFunc) {
		return ctx, cancel
	}
	t.Cleanup(func() {
		notifyStop = prev
		cancel()
	})

	var stdout bytes.Buffer
	stderr := newReadyLog("listen ")
	done := make(chan int, 1)
	go func() { done <- run(&stdout, stderr, nil) }()
	waitReady(t, stderr.ready, "listen")
	cancel()
	if code := waitCode(t, done, "run shutdown"); code != 0 {
		t.Fatalf("code %d, log %q", code, stderr.String())
	}
	if stdout.Len() != 0 {
		t.Fatalf("stdout %q", stdout.String())
	}
	if !strings.Contains(stderr.String(), "stopping") {
		t.Fatalf("log %q", stderr.String())
	}
}

func TestRunCancelledNotifyContextSkipsBind(t *testing.T) {
	path := writeQuietConfig(t, nil)
	t.Setenv("BARNACLE_CONFIG", path)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	prev := notifyStop
	notifyStop = func(context.Context, ...os.Signal) (context.Context, context.CancelFunc) {
		return ctx, func() {}
	}
	t.Cleanup(func() { notifyStop = prev })
	var stdout, stderr bytes.Buffer
	if code := run(&stdout, &stderr, nil); code != 0 {
		t.Fatalf("code %d, log %q", code, stderr.String())
	}
	if !strings.Contains(stderr.String(), "stopping") {
		t.Fatalf("log %q", stderr.String())
	}
}

type errMount struct{}

func (errMount) ReadMountInfo() ([]byte, error) { return nil, errors.New("mountinfo unavailable") }

type readyLog struct {
	mu    sync.Mutex
	buf   bytes.Buffer
	ready chan struct{}
	once  sync.Once
	mark  string
}

func newReadyLog(mark string) *readyLog {
	return &readyLog{ready: make(chan struct{}), mark: mark}
}

func (r *readyLog) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	n, err := r.buf.Write(p)
	if strings.Contains(r.buf.String(), r.mark) {
		r.once.Do(func() { close(r.ready) })
	}
	return n, err
}

func (r *readyLog) String() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.buf.String()
}

func waitReady(t *testing.T, ready <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-ready:
	case <-time.After(30 * time.Second):
		t.Fatalf("timeout waiting for %s", what)
	}
}

func waitCode(t *testing.T, done <-chan int, what string) int {
	t.Helper()
	select {
	case code := <-done:
		return code
	case <-time.After(30 * time.Second):
		t.Fatalf("timeout waiting for %s", what)
		return 1
	}
}

func quietConfig() config.Config {
	cfg := config.Default()
	off := false
	cfg.Syslog.Enabled = &off
	cfg.Traps.Enabled = &off
	return cfg
}

func writeQuietConfig(t *testing.T, mutate func(*config.Config)) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.json")
	cfg := quietConfig()
	if mutate != nil {
		mutate(&cfg)
	}
	if err := config.Save(path, cfg); err != nil {
		t.Fatal(err)
	}
	return path
}
