// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package web

import (
	"bytes"
	"context"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/seanmcadam/barnacle/internal/collect/ssh"
	"github.com/seanmcadam/barnacle/internal/collect/ssh/fake"
	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/keystore"
	"github.com/seanmcadam/barnacle/internal/keystore/mem"
	"github.com/seanmcadam/barnacle/internal/timefmt"
)

func TestSlowInstallAndPreflightSurviveWriteTimeout(t *testing.T) {
	if writeTimeout != 15*time.Second {
		t.Fatalf("writeTimeout %s, want 15s so this test still covers the server default", writeTimeout)
	}

	t.Run("preflight: a wait that fills the 15s SSH budget still returns HTTP", func(t *testing.T) {
		t.Parallel()
		base := serveLive(t, liveOptions(t, hangRunner{}, nil))
		assertHTTPSurvivesWriteTimeout(t, base, "/api/preflight", preflightBody(false), 25*time.Second)
	})

	t.Run("preflight HTML: a wait that fills the 15s SSH budget still returns HTTP", func(t *testing.T) {
		t.Parallel()
		base := serveLive(t, liveOptions(t, hangRunner{}, nil))
		assertHTMLSurvivesWriteTimeout(t, base, "/preflight", preflightFormValues(false), 25*time.Second)
	})

	t.Run("preflight SMART: opening session plus disk reads past 15s still return HTTP", func(t *testing.T) {
		t.Parallel()
		runner, pin := passingRunner(t)
		delayed := &delayRunner{inner: runner, wait: 8 * time.Second, diskWait: 10 * time.Second}
		base := serveLive(t, liveOptions(t, delayed, nil))
		body := assertHTTPSurvivesWriteTimeout(t, base, "/api/preflight", preflightBodyPin(true, pin), 40*time.Second)
		if !strings.Contains(body, `"status": "pass"`) && !strings.Contains(body, `"status":"pass"`) {
			t.Fatalf("SMART preflight did not finish: %s", body)
		}
	})

	t.Run("server WriteTimeout stays 15s for ordinary requests", func(t *testing.T) {
		f := newFixture(t, time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC))
		srv, err := New(Options{Store: f.store, Config: f.cfg, Clock: f.clk, Auth: f.authn})
		if err != nil {
			t.Fatal(err)
		}
		httpSrv := srv.httpServer(context.Background())
		if httpSrv.WriteTimeout != 15*time.Second {
			t.Fatalf("WriteTimeout %s", httpSrv.WriteTimeout)
		}
		if httpSrv.ReadTimeout != 15*time.Second || httpSrv.ReadHeaderTimeout != 5*time.Second {
			t.Fatalf("read timeouts %s %s", httpSrv.ReadTimeout, httpSrv.ReadHeaderTimeout)
		}
	})

	t.Run("install SMART: a password session longer than 15s still returns HTTP", func(t *testing.T) {
		t.Parallel()
		runner, pin := passingRunner(t)
		password := &delayPassword{inner: &fake.Password{Key: runner.Key}, wait: writeTimeout + 2*time.Second}
		base := serveLive(t, liveOptions(t, runner, password))
		assertHTTPSurvivesWriteTimeout(t, base, "/api/preflight/install", installBodyPin(true, pin), 40*time.Second)
	})

	t.Run("install: a password session longer than 15s still returns HTTP", func(t *testing.T) {
		t.Parallel()
		runner, pin := passingRunner(t)
		password := &delayPassword{inner: &fake.Password{Key: runner.Key}, wait: writeTimeout + 2*time.Second}
		base := serveLive(t, liveOptions(t, runner, password))
		assertHTTPSurvivesWriteTimeout(t, base, "/api/preflight/install", installBodyPin(false, pin), 40*time.Second)
	})

	t.Run("install HTML: a password session longer than 15s still returns HTTP", func(t *testing.T) {
		t.Parallel()
		runner, pin := passingRunner(t)
		password := &delayPassword{inner: &fake.Password{Key: runner.Key}, wait: writeTimeout + 2*time.Second}
		base := serveLive(t, liveOptions(t, runner, password))
		form := installFormValues(false)
		form.Set("hostKey", pin)
		assertHTMLSurvivesWriteTimeout(t, base, "/preflight/install", form, 40*time.Second)
	})

	t.Run("install: password session plus preflight past 15s still returns HTTP", func(t *testing.T) {
		t.Parallel()
		runner, pin := passingRunner(t)
		delayed := &delayRunner{inner: runner, wait: 12 * time.Second}
		password := &delayPassword{inner: &fake.Password{Key: runner.Key}, wait: 18 * time.Second}
		base := serveLive(t, liveOptions(t, delayed, password))
		started := time.Now()
		body := assertHTTPSurvivesWriteTimeout(t, base, "/api/preflight/install", installBodyPin(false, pin), 50*time.Second)
		if time.Since(started) < 25*time.Second {
			t.Fatalf("combined install finished too quickly to cover SSH plus preflight: %s", time.Since(started))
		}
		if !strings.Contains(body, `"checks"`) {
			t.Fatalf("install response missing checks: %s", body)
		}
	})

	t.Run("install: a hung password session reports the SSH timeout instead of dropping at 15s", func(t *testing.T) {
		t.Parallel()
		runner, _ := passingRunner(t)
		base := serveLive(t, liveOptions(t, runner, hangPassword{}))
		started := time.Now()
		body := assertHTTPSurvivesWriteTimeout(t, base, "/api/preflight/install", installBody(false), 40*time.Second)
		if time.Since(started) < writeTimeout {
			t.Fatalf("hung install returned before the write timeout: %s %s", time.Since(started), body)
		}
		if !strings.Contains(strings.ToLower(body), "timeout") && !strings.Contains(strings.ToLower(body), "deadline") && !strings.Contains(body, "failed") {
			t.Fatalf("hung install body %s", body)
		}
	})

	t.Run("ordinary GET /status still answers under the 15s write timeout", func(t *testing.T) {
		t.Parallel()
		runner, _ := passingRunner(t)
		base := serveLive(t, liveOptions(t, runner, nil))
		client := &http.Client{Timeout: 5 * time.Second}
		res, err := client.Get(base + "/status")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = res.Body.Close() }()
		if res.StatusCode != http.StatusOK {
			t.Fatalf("status %d", res.StatusCode)
		}
	})
}

func TestWriteTimeoutStillCutsHandlersThatDoNotExtend(t *testing.T) {
	t.Parallel()
	lnAddr, shutdown := serveSlowHandler(t, writeTimeout)
	defer shutdown()
	client := &http.Client{Timeout: writeTimeout + 5*time.Second}
	started := time.Now()
	res, err := client.Get("http://" + lnAddr + "/")
	elapsed := time.Since(started)
	if err == nil {
		body, _ := io.ReadAll(res.Body)
		_ = res.Body.Close()
		t.Fatalf("slow ordinary handler returned %d %s after %s", res.StatusCode, body, elapsed)
	}
	if elapsed > writeTimeout+3*time.Second {
		t.Fatalf("ordinary write timeout took %s", elapsed)
	}
}

func liveOptions(t *testing.T, runner ssh.Runner, password ssh.PasswordRunner) Options {
	t.Helper()
	cfg := config.Default()
	cfg.Timezone = "UTC"
	mat, err := keystore.Generate("pi")
	if err != nil {
		t.Fatal(err)
	}
	keys := mem.New()
	if err := keys.Put("pi", mat.PrivatePEM); err != nil {
		t.Fatal(err)
	}
	cfg.KeyStore.Keys = []config.KeyRef{{ID: "pi"}}
	loc, err := timefmt.LoadZone("UTC")
	if err != nil {
		t.Fatal(err)
	}
	f := newFixture(t, time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC))
	return Options{
		Store: f.store, Config: cfg, Clock: f.clk, Location: loc, Auth: f.authn,
		Keys: keys, Runner: runner, Password: password,
	}
}

func serveLive(t *testing.T, opt Options) string {
	t.Helper()
	logs := &listenLog{ready: make(chan string, 1)}
	opt.Log = log.New(logs, "", 0)
	srv, err := New(opt)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() { errCh <- srv.Serve(ctx, "127.0.0.1:0") }()
	var addr string
	select {
	case addr = <-logs.ready:
	case err := <-errCh:
		cancel()
		t.Fatalf("serve: %v", err)
	case <-time.After(5 * time.Second):
		cancel()
		t.Fatal("server did not listen")
	}
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-errCh:
			if err != nil {
				t.Errorf("serve shutdown: %v", err)
			}
		case <-time.After(shutdownTimeout + 2*time.Second):
			t.Error("server did not shut down")
		}
	})
	return "http://" + addr
}

func serveSlowHandler(t *testing.T, timeout time.Duration) (string, func()) {
	t.Helper()
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(timeout + 2*time.Second)
		_, _ = w.Write([]byte("late"))
	})
	httpSrv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: readHeaderTimeout,
		ReadTimeout:       readTimeout,
		WriteTimeout:      timeout,
		IdleTimeout:       idleTimeout,
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = httpSrv.Serve(ln) }()
	return ln.Addr().String(), func() {
		ctx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
		defer cancel()
		_ = httpSrv.Shutdown(ctx)
	}
}

func assertHTTPSurvivesWriteTimeout(t *testing.T, base, path, body string, clientTimeout time.Duration) string {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, base+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Barnacle-Request", "1")
	client := &http.Client{Timeout: clientTimeout}
	started := time.Now()
	res, err := client.Do(req)
	elapsed := time.Since(started)
	if err != nil {
		t.Fatalf("%s cut off after %s: %v", path, elapsed, err)
	}
	defer func() { _ = res.Body.Close() }()
	got, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatalf("%s body after %s: %v", path, elapsed, err)
	}
	if elapsed < writeTimeout {
		t.Fatalf("%s returned in %s, want a wait past the %s write timeout", path, elapsed, writeTimeout)
	}
	if res.StatusCode != http.StatusOK && res.StatusCode != http.StatusBadRequest {
		t.Fatalf("%s status %d %s", path, res.StatusCode, got)
	}
	return string(got)
}

func assertHTMLSurvivesWriteTimeout(t *testing.T, base, path string, form url.Values, clientTimeout time.Duration) {
	t.Helper()
	client := &http.Client{Timeout: clientTimeout}
	page, err := client.Get(base + "/preflight")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, page.Body)
	_ = page.Body.Close()
	var csrf string
	for _, c := range page.Cookies() {
		if c.Name == csrfCookie {
			csrf = c.Value
		}
	}
	if csrf == "" {
		t.Fatal("missing csrf cookie")
	}
	form.Set("csrf", csrf)
	req, err := http.NewRequest(http.MethodPost, base+path, strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(&http.Cookie{Name: csrfCookie, Value: csrf})
	started := time.Now()
	res, err := client.Do(req)
	elapsed := time.Since(started)
	if err != nil {
		t.Fatalf("%s cut off after %s: %v", path, elapsed, err)
	}
	defer func() { _ = res.Body.Close() }()
	got, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatalf("%s body after %s: %v", path, elapsed, err)
	}
	if elapsed < writeTimeout {
		t.Fatalf("%s returned in %s, want a wait past the %s write timeout", path, elapsed, writeTimeout)
	}
	if res.StatusCode != http.StatusOK && res.StatusCode != http.StatusBadRequest {
		t.Fatalf("%s status %d %s", path, res.StatusCode, got)
	}
	if !bytes.Contains(got, []byte("Preflight")) && !bytes.Contains(got, []byte("preflight")) {
		t.Fatalf("%s body %s", path, got)
	}
}

func preflightBody(smart bool) string {
	smartFlag := "false"
	if smart {
		smartFlag = "true"
	}
	return `{"name":"pc","address":"192.0.2.20","port":22,"user":"barnacle","keyId":"pi","profile":"linux","smart":` + smartFlag + `}`
}

func preflightBodyPin(smart bool, pin string) string {
	smartFlag := "false"
	if smart {
		smartFlag = "true"
	}
	return `{"name":"pc","address":"192.0.2.20","port":22,"user":"barnacle","keyId":"pi","profile":"linux","smart":` + smartFlag + `,"hostKey":"` + pin + `"}`
}

func installBody(smart bool) string {
	smartFlag := "false"
	if smart {
		smartFlag = "true"
	}
	return `{"name":"pc","address":"192.0.2.20","port":22,"user":"barnacle","login":"admin","password":"secret","keyId":"pi","profile":"linux","smart":` + smartFlag + `}`
}

func installBodyPin(smart bool, pin string) string {
	smartFlag := "false"
	if smart {
		smartFlag = "true"
	}
	return `{"name":"pc","address":"192.0.2.20","port":22,"user":"barnacle","login":"admin","password":"secret","keyId":"pi","profile":"linux","smart":` + smartFlag + `,"hostKey":"` + pin + `"}`
}

func preflightFormValues(smart bool) url.Values {
	form := url.Values{
		"name": {"pc"}, "address": {"192.0.2.20"}, "port": {"22"},
		"user": {"barnacle"}, "keyId": {"pi"}, "profile": {"linux"},
	}
	if smart {
		form.Set("smart", "1")
	}
	return form
}

func installFormValues(smart bool) url.Values {
	form := preflightFormValues(smart)
	form.Set("login", "admin")
	form.Set("password", "secret")
	return form
}

type listenLog struct {
	mu    sync.Mutex
	buf   bytes.Buffer
	ready chan string
}

func (l *listenLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	n, err := l.buf.Write(p)
	line := strings.TrimSpace(string(p))
	if strings.HasPrefix(line, "listen ") {
		select {
		case l.ready <- strings.TrimPrefix(line, "listen "):
		default:
		}
	}
	return n, err
}

type hangRunner struct{}

func (hangRunner) Run(ctx context.Context, _ ssh.Dial, _ []string) (ssh.Result, error) {
	<-ctx.Done()
	return ssh.Result{}, ctx.Err()
}

type delayRunner struct {
	inner    ssh.Runner
	wait     time.Duration
	diskWait time.Duration
}

func (r *delayRunner) Run(ctx context.Context, dial ssh.Dial, commands []string) (ssh.Result, error) {
	wait := r.wait
	if r.diskWait > 0 && diskCommands(commands) {
		wait = r.diskWait
	}
	if err := waitFor(ctx, wait); err != nil {
		return ssh.Result{}, err
	}
	return r.inner.Run(ctx, dial, commands)
}

type delayPassword struct {
	inner ssh.PasswordRunner
	wait  time.Duration
}

func (p *delayPassword) Run(ctx context.Context, dial ssh.PasswordDial, commands []ssh.Command) (ssh.Result, error) {
	if err := waitFor(ctx, p.wait); err != nil {
		return ssh.Result{}, err
	}
	return p.inner.Run(ctx, dial, commands)
}

type hangPassword struct{}

func (hangPassword) Run(ctx context.Context, _ ssh.PasswordDial, _ []ssh.Command) (ssh.Result, error) {
	<-ctx.Done()
	return ssh.Result{}, ctx.Err()
}

func waitFor(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func diskCommands(commands []string) bool {
	for _, cmd := range commands {
		if strings.Contains(cmd, "smartctl") && strings.Contains(cmd, " -j -a ") {
			return true
		}
	}
	return false
}
