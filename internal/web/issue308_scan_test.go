// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package web

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/keystore"
	"github.com/seanmcadam/barnacle/internal/keystore/mem"
	probefake "github.com/seanmcadam/barnacle/internal/probe/fake"
	"github.com/seanmcadam/barnacle/internal/timefmt"
	gossh "golang.org/x/crypto/ssh"
)

func TestIssue308HeldScanAfterResolveCacheExpires(t *testing.T) {
	f := scanFixture(t)
	f.cfg.Targets[0].Address = "snmp.example"
	f.resolve = func(ctx context.Context, host string) (string, error) {
		if host != "snmp.example" {
			return "", errors.New("no such host")
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(time.Second):
			return "192.0.2.1", nil
		}
	}
	h := f.handler(t)
	csrf := csrfOf(t, editorGet(t, h, "/device/gateway/scan"))
	scanned := postFormCookie(t, h, "/device/gateway/scan", csrf, url.Values{"csrf": {csrf}})
	if scanned.StatusCode != http.StatusOK {
		t.Fatalf("scan %d %s", scanned.StatusCode, readBody(t, scanned))
	}
	page := mustOK(t, h, "/device/gateway")
	if !strings.Contains(page, `id="last-scan"`) || !strings.Contains(page, "reachable") {
		t.Fatalf("target page lost the report\n%s", page)
	}
	f.clk.Advance(resolveTTL)
	begin := time.Now()
	page = mustOK(t, h, "/device/gateway")
	if time.Since(begin) > 500*time.Millisecond {
		t.Fatalf("target page waited on DNS for %s", time.Since(begin))
	}
	if !strings.Contains(page, `id="last-scan"`) || !strings.Contains(page, "reachable") {
		t.Fatalf("expired resolve cache hid the held scan\n%s", page)
	}
	if !strings.Contains(page, `href="/device/192.0.2.1/scan"`) {
		t.Fatalf("expired resolve cache lost the Scan link\n%s", page)
	}
}

func TestHeldScanSurvivesFailedRefresh(t *testing.T) {
	f := scanFixture(t)
	f.cfg.Targets[0].Address = "snmp.example"
	var fail atomic.Bool
	f.resolve = func(_ context.Context, host string) (string, error) {
		if host != "snmp.example" {
			return "", errors.New("no such host")
		}
		if fail.Load() {
			return "", errors.New("temporary dns failure")
		}
		return "192.0.2.1", nil
	}
	h := f.handler(t)
	csrf := csrfOf(t, editorGet(t, h, "/device/gateway/scan"))
	scanned := postFormCookie(t, h, "/device/gateway/scan", csrf, url.Values{"csrf": {csrf}})
	if scanned.StatusCode != http.StatusOK {
		t.Fatalf("scan %d %s", scanned.StatusCode, readBody(t, scanned))
	}
	fail.Store(true)
	f.clk.Advance(resolveTTL)
	_ = mustOK(t, h, "/device/gateway")
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		page := mustOK(t, h, "/device/gateway")
		if strings.Contains(page, `id="last-scan"`) && strings.Contains(page, `href="/device/192.0.2.1/scan"`) {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("failed refresh hid the held scan\n%s", mustOK(t, h, "/device/gateway"))
}

func TestScanLookupByIPAfterResolveCacheExpires(t *testing.T) {
	f := scanFixture(t)
	f.cfg.Targets[0].Address = "snmp.example"
	f.resolve = func(_ context.Context, host string) (string, error) {
		if host == "snmp.example" {
			return "192.0.2.1", nil
		}
		return "", errors.New("no such host")
	}
	h := f.handler(t)
	f.clk.Advance(resolveTTL)
	body := mustOK(t, h, "/device/192.0.2.1/scan")
	if !strings.Contains(body, "192.0.2.1") || !strings.Contains(body, `action="/device/192.0.2.1/scan"`) {
		t.Fatalf("scan by IP after expiry\n%s", body)
	}
}

func TestHeldScanDoesNotCollideAcrossTargets(t *testing.T) {
	f := scanFixture(t)
	f.cfg.Targets[0].Address = "snmp.example"
	f.cfg.Targets = append(f.cfg.Targets, config.Target{
		Name: "other", Address: "other.example", DownAfter: 1, UpAfter: 1,
	})
	f.resolve = func(_ context.Context, host string) (string, error) {
		switch host {
		case "snmp.example":
			return "192.0.2.1", nil
		case "other.example":
			return "192.0.2.2", nil
		default:
			return "", errors.New("no such host")
		}
	}
	h := f.handler(t)
	csrf := csrfOf(t, editorGet(t, h, "/device/gateway/scan"))
	scanned := postFormCookie(t, h, "/device/gateway/scan", csrf, url.Values{"csrf": {csrf}})
	if scanned.StatusCode != http.StatusOK {
		t.Fatalf("scan %d %s", scanned.StatusCode, readBody(t, scanned))
	}
	if strings.Contains(mustOK(t, h, "/device/other"), `id="last-scan"`) {
		t.Fatal("other target showed gateway scan")
	}
	f.clk.Advance(resolveTTL)
	if strings.Contains(mustOK(t, h, "/device/other"), `id="last-scan"`) {
		t.Fatal("expired cache leaked gateway scan onto other")
	}
	if !strings.Contains(mustOK(t, h, "/device/gateway"), `id="last-scan"`) {
		t.Fatal("gateway lost its scan")
	}
}

func TestScanLookupResolvesStaleHostnamesInParallel(t *testing.T) {
	f := scanFixture(t)
	f.cfg.Targets = nil
	var inflight atomic.Int32
	var maxInflight atomic.Int32
	f.resolve = func(ctx context.Context, host string) (string, error) {
		n := inflight.Add(1)
		for {
			old := maxInflight.Load()
			if n <= old || maxInflight.CompareAndSwap(old, n) {
				break
			}
		}
		defer inflight.Add(-1)
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(150 * time.Millisecond):
		}
		var i int
		if _, err := fmt.Sscanf(host, "h%d.example", &i); err != nil {
			return "", err
		}
		return fmt.Sprintf("192.0.2.%d", i+1), nil
	}
	for i := 0; i < 8; i++ {
		f.cfg.Targets = append(f.cfg.Targets, config.Target{
			Name: fmt.Sprintf("h%d", i), Address: fmt.Sprintf("h%d.example", i), DownAfter: 1, UpAfter: 1,
		})
	}
	h := f.handler(t)
	f.clk.Advance(resolveTTL)
	maxInflight.Store(0)
	begin := time.Now()
	body := mustOK(t, h, "/device/192.0.2.8/scan")
	elapsed := time.Since(begin)
	if !strings.Contains(body, "192.0.2.8") {
		t.Fatalf("missing last target\n%s", body)
	}
	if maxInflight.Load() < 2 {
		t.Fatalf("stale hostname lookup stayed serial, max inflight %d", maxInflight.Load())
	}
	if maxInflight.Load() > resolveParallel {
		t.Fatalf("stale hostname lookup exceeded bound %d: %d", resolveParallel, maxInflight.Load())
	}
	if elapsed > 900*time.Millisecond {
		t.Fatalf("lookup resolved hostnames too slowly: %s", elapsed)
	}
}

func TestScanLookupHonorsCanceledContext(t *testing.T) {
	f := scanFixture(t)
	f.cfg.Targets[0].Address = "snmp.example"
	started := make(chan struct{})
	f.resolve = func(ctx context.Context, host string) (string, error) {
		if host != "snmp.example" {
			return "", errors.New("no such host")
		}
		select {
		case <-started:
		default:
			close(started)
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(2 * time.Second):
			return "192.0.2.1", nil
		}
	}
	_, srv := scanServer(t, f)
	srv.targetKey("snmp.example")
	f.clk.Advance(resolveTTL)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	begin := time.Now()
	_, _, _, _ = srv.lookupScanTarget(ctx, "192.0.2.1")
	if time.Since(begin) > 500*time.Millisecond {
		t.Fatalf("canceled lookup waited %s", time.Since(begin))
	}
	if srv.lastResolved("snmp.example") != "192.0.2.1" {
		t.Fatal("canceled lookup wiped the last successful resolve")
	}
	if _, _, _, ok := srv.lookupScanTarget(context.Background(), "192.0.2.1"); !ok {
		t.Fatal("lookup after cancel failed")
	}
}

func TestSSHPinAppliesAfterResolveCacheExpires(t *testing.T) {
	saved, presented := distinctHostKeys(t)
	resolve := issue307Resolve(map[string]string{
		"nas.example": "192.0.2.20",
	})
	h, path, clk := issue308PinHandler(t, issue307Target("nas", "nas.example", saved), presented, resolve)
	clk.Advance(resolveTTL)
	body := issue307Scan(t, h, "/device/192.0.2.20/scan", "")
	assertPinMismatch(t, body)
	assertSavedPin(t, path, saved)

	h, path, clk = issue308PinHandler(t, issue307Target("nas", "nas.example", saved), presented, resolve)
	clk.Advance(resolveTTL)
	body = issue307Scan(t, h, "/device/nas/scan", "")
	assertPinMismatch(t, body)
	assertSavedPin(t, path, saved)

	presentedMatch := hostSigner(t)
	matchPin := gossh.FingerprintSHA256(presentedMatch.PublicKey())
	savedMismatch, presentedMismatch := distinctHostKeys(t)
	h, path, _ = issue308PinHandler(t, issue307Target("nas", "192.0.2.20", savedMismatch), presentedMismatch, resolve)
	body = issue307Probe(t, h, "nas.example")
	assertPinMismatch(t, body)
	assertSavedPin(t, path, savedMismatch)

	h, path, _ = issue308PinHandler(t, issue307Target("nas", "192.0.2.20", matchPin), presentedMatch, resolve)
	body = issue307Scan(t, h, "/device/nas/scan", "")
	if strings.Contains(body, "does not match pinned") || strings.Contains(body, "confirm the host key fingerprint") {
		t.Fatalf("IP target lost the pin when scanned by name\n%s", body)
	}
	if !strings.Contains(body, "confirmed SHA256:") {
		t.Fatalf("matching pin missing\n%s", body)
	}
	assertSavedPin(t, path, matchPin)
}

func TestSSHPinFailsClosedAfterFailedRefresh(t *testing.T) {
	saved, presented := distinctHostKeys(t)
	var fail atomic.Bool
	resolve := func(_ context.Context, host string) (string, error) {
		if host != "nas.example" {
			return "", errors.New("no such host")
		}
		if fail.Load() {
			return "", errors.New("temporary dns failure")
		}
		return "192.0.2.20", nil
	}
	h, path, clk := issue308PinHandler(t, issue307Target("nas", "nas.example", saved), presented, resolve)
	fail.Store(true)
	clk.Advance(resolveTTL)
	body := issue307Scan(t, h, "/device/192.0.2.20/scan", "")
	assertPinMismatch(t, body)
	assertSavedPin(t, path, saved)
}

func TestScanOutboundStillBlocksMetadataHostname(t *testing.T) {
	f := scanFixture(t)
	f.cfg.Targets[0].Address = "meta.example"
	f.resolve = func(_ context.Context, host string) (string, error) {
		if host == "meta.example" {
			return "169.254.169.254", nil
		}
		return "", errors.New("no such host")
	}
	h := f.handler(t)
	csrf := csrfOf(t, editorGet(t, h, "/device/gateway/scan"))
	scanned := postFormCookie(t, h, "/device/gateway/scan", csrf, url.Values{"csrf": {csrf}})
	body := string(readBody(t, scanned))
	if scanned.StatusCode == http.StatusOK && strings.Contains(body, "reachable") {
		t.Fatalf("metadata hostname scan succeeded\n%s", body)
	}
	if !strings.Contains(body, "outbound host is not allowed") && !strings.Contains(body, "metadata") {
		t.Fatalf("scan was not fail-closed\n%d %s", scanned.StatusCode, body)
	}
}

func TestScanIdentityLookupEdges(t *testing.T) {
	f := scanFixture(t)
	f.cfg.Targets = []config.Target{
		{Name: "blank", Address: "  ", DownAfter: 1, UpAfter: 1},
		{Name: "empty", Address: "", DownAfter: 1, UpAfter: 1},
		{Name: "gw", Address: "snmp.example", DownAfter: 1, UpAfter: 1},
		{Name: "other", Address: "other.example", DownAfter: 1, UpAfter: 1},
	}
	var fail atomic.Bool
	f.resolve = func(ctx context.Context, host string) (string, error) {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		if fail.Load() {
			return "", errors.New("temporary dns failure")
		}
		switch host {
		case "snmp.example":
			return "192.0.2.1", nil
		case "other.example":
			return "192.0.2.2", nil
		default:
			return "", errors.New("no such host")
		}
	}
	_, srv := scanServer(t, f)
	if got := srv.targetKeyContext(context.Background(), "  "); got != "" {
		t.Fatalf("empty target key %q", got)
	}
	if got := srv.resolveAndStoreContext(context.Background(), "snmp.example"); got != "192.0.2.1" {
		t.Fatalf("store %q", got)
	}
	if got := srv.resolveAddresses(context.Background(), []string{"other.example"}); len(got) != 1 || got[0] != "192.0.2.2" {
		t.Fatalf("resolve %v", got)
	}
	if _, _, _, ok := srv.lookupScanTarget(context.Background(), "empty"); ok {
		t.Fatal("empty address matched")
	}
	if _, ok := srv.hostnameTargetForIP(context.Background(), "192.0.2.9"); ok {
		t.Fatal("unknown IP matched")
	}
	fail.Store(true)
	f.clk.Advance(resolveTTL)
	if got := srv.targetKey("snmp.example"); got != "" {
		t.Fatalf("failed refresh key %q", got)
	}
	got, ok := srv.hostnameTargetForIP(context.Background(), "192.0.2.1")
	if !ok || got.Name != "gw" {
		t.Fatalf("last IP match %+v %v", got, ok)
	}
	if _, ok := srv.hostnameTargetForIP(context.Background(), "192.0.2.9"); ok {
		t.Fatal("fresh cache matched unknown IP")
	}

	started := make(chan struct{})
	f.resolve = func(ctx context.Context, host string) (string, error) {
		select {
		case <-started:
		default:
			close(started)
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(time.Second):
			return "192.0.2.1", nil
		}
	}
	srv.resolve = f.resolve
	f.clk.Advance(resolveTTL)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan []string, 1)
	go func() {
		done <- srv.resolveAddresses(ctx, []string{"snmp.example", "other.example"})
	}()
	<-started
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("canceled resolveAddresses hung")
	}
}

func TestLastResolvedAndPinIdentityHelpers(t *testing.T) {
	f := scanFixture(t)
	f.cfg.Targets[0].Address = "snmp.example"
	f.resolve = func(_ context.Context, host string) (string, error) {
		if host == "snmp.example" {
			return "192.0.2.1", nil
		}
		return "", errors.New("no such host")
	}
	_, srv := scanServer(t, f)
	if srv.lastResolved("") != "" || srv.lastResolved("missing.example") != "" {
		t.Fatal("empty lastResolved")
	}
	if got := srv.pinIdentity("192.0.2.1"); got != "192.0.2.1" {
		t.Fatalf("literal pin identity %q", got)
	}
	if got := srv.pinIdentity("snmp.example"); got != "192.0.2.1" {
		t.Fatalf("resolved pin identity %q", got)
	}
	if got := srv.resolveAddresses(context.Background(), nil); len(got) != 0 {
		t.Fatalf("empty resolve %v", got)
	}
	if _, _, _, ok := srv.lookupScanTarget(context.Background(), "missing"); ok {
		t.Fatal("missing target matched")
	}
}

func issue308PinHandler(t *testing.T, cfg config.Config, presented gossh.Signer, resolve func(context.Context, string) (string, error)) (http.Handler, string, interface{ Advance(time.Duration) }) {
	t.Helper()
	runner, _ := passingRunner(t)
	runner.Key = presented.PublicKey()
	mat, err := keystore.Generate("pi")
	if err != nil {
		t.Fatal(err)
	}
	keys := mem.New()
	if err := keys.Put("pi", mat.PrivatePEM); err != nil {
		t.Fatal(err)
	}
	cfg.KeyStore.Keys = []config.KeyRef{{ID: "pi"}}
	path := t.TempDir() + "/config.json"
	if err := config.Save(path, cfg); err != nil {
		t.Fatal(err)
	}
	loaded, err := config.Unmarshal(readFile(t, path))
	if err != nil {
		t.Fatal(err)
	}
	loc, err := timefmt.LoadZone("UTC")
	if err != nil {
		t.Fatal(err)
	}
	f := newFixture(t, time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC))
	srv, err := New(Options{
		Store: f.store, Config: loaded, Clock: f.clk, Location: loc,
		Auth: f.authn, ConfigPath: path, Keys: keys,
		Runner: runner, Resolve: resolve,
		Transport: &probefake.Transport{TCP: map[int]bool{22: true}, Ident: "SSH-2.0-OpenSSH_9.0"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if resolve != nil {
		for _, target := range loaded.Targets {
			if target.Address != "" && target.Address != "192.0.2.20" {
				srv.targetKey(target.Address)
			}
		}
		_ = srv.targetKey("nas.example")
	}
	return srv.Handler(), path, f.clk
}
