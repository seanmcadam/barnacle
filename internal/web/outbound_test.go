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
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/parse"
	"github.com/seanmcadam/barnacle/internal/probe/fake"
)

func TestOutboundPolicyWithFakeTransport(t *testing.T) {
	resolve := func(_ context.Context, host string) (string, error) {
		switch host {
		case "meta.example":
			return "169.254.169.254", nil
		case "listen.example":
			return "127.0.0.1", nil
		case "outside.example":
			return "198.51.100.10", nil
		case "ok.example":
			return "192.0.2.10", nil
		case "empty.example":
			return "", nil
		case "blank.example":
			return "  ", nil
		case "bad.example":
			return "not-an-ip", nil
		case "fail.example":
			return "", errors.New("resolver failed")
		default:
			return "", errors.New("no such host")
		}
	}

	t.Run("hostname that resolves to a metadata IP is denied", func(t *testing.T) {
		s := outboundTestServer(t, config.Default(), resolve)
		err := s.checkOutboundHost(context.Background(), "meta.example")
		if err == nil || !errors.Is(err, errOutboundHost) || !strings.Contains(err.Error(), "metadata address") {
			t.Fatalf("metadata deny: %v", err)
		}
		for _, ip := range []string{"169.254.169.254", "169.254.170.2", "fd00:ec2::254", "100.100.100.200"} {
			if err := s.checkOutboundHost(context.Background(), ip); err == nil || !strings.Contains(err.Error(), "metadata address") {
				t.Fatalf("literal metadata %s: %v", ip, err)
			}
		}
	})

	t.Run("hostname that resolves to the listen address is denied", func(t *testing.T) {
		s := outboundTestServer(t, config.Default(), resolve)
		err := s.checkOutboundHost(context.Background(), "listen.example")
		if err == nil || !strings.Contains(err.Error(), "barnacle listen address") {
			t.Fatalf("listen host deny: %v", err)
		}
		if err := s.checkOutboundHost(context.Background(), "127.0.0.1"); err == nil || !strings.Contains(err.Error(), "barnacle listen address") {
			t.Fatalf("literal listen deny: %v", err)
		}
	})

	t.Run("listen port is denied and a different port on the same address is allowed", func(t *testing.T) {
		s := outboundTestServer(t, config.Default(), resolve)
		err := s.checkOutboundTarget(context.Background(), "listen.example", 8080, false)
		if err == nil || !strings.Contains(err.Error(), "barnacle listen address") {
			t.Fatalf("listen port deny: %v", err)
		}
		if err := s.checkOutboundTarget(context.Background(), "listen.example", 22, false); err != nil {
			t.Fatalf("ssh on listen address: %v", err)
		}
		if err := s.checkOutboundTarget(context.Background(), "127.0.0.1", 8080, false); err == nil {
			t.Fatal("literal listen port was allowed")
		}
		if err := s.checkOutboundTarget(context.Background(), "192.0.2.10", 0, false); err != nil {
			t.Fatalf("port 0 skipped listen-port check: %v", err)
		}
	})

	t.Run("hostname outside probe.allowCidrs is denied", func(t *testing.T) {
		cfg := config.Default()
		cfg.Probe.AllowCIDRs = []string{"192.0.2.0/24"}
		s := outboundTestServer(t, cfg, resolve)
		err := s.checkOutboundHost(context.Background(), "outside.example")
		if err == nil || !strings.Contains(err.Error(), "outside probe.allowCidrs") {
			t.Fatalf("allowCidrs deny: %v", err)
		}
		if err := s.checkOutboundHost(context.Background(), "ok.example"); err != nil {
			t.Fatalf("allowed hostname: %v", err)
		}
	})

	t.Run("resolver error is denied", func(t *testing.T) {
		s := outboundTestServer(t, config.Default(), resolve)
		err := s.checkOutboundHost(context.Background(), "fail.example")
		if err == nil || !strings.Contains(err.Error(), "resolver failed") {
			t.Fatalf("resolver error: %v", err)
		}
	})

	t.Run("empty resolution is denied", func(t *testing.T) {
		s := outboundTestServer(t, config.Default(), resolve)
		for _, host := range []string{"empty.example", "blank.example"} {
			err := s.checkOutboundHost(context.Background(), host)
			if err == nil || !errors.Is(err, errOutboundHost) {
				t.Fatalf("empty resolution %s: %v", host, err)
			}
		}
		err := s.checkOutboundHost(context.Background(), "bad.example")
		if err == nil || !errors.Is(err, errOutboundHost) {
			t.Fatalf("non-IP resolution: %v", err)
		}
	})

	t.Run("allowed hostname succeeds with a fake transport", func(t *testing.T) {
		s := outboundTestServer(t, config.Default(), resolve)
		if err := s.checkOutboundHost(context.Background(), "ok.example"); err != nil {
			t.Fatalf("allowed hostname: %v", err)
		}
		if err := s.checkOutboundHost(context.Background(), "  192.0.2.10  "); err != nil {
			t.Fatalf("trimmed literal: %v", err)
		}
	})
}

func TestOutboundProbeHTTPDeniesWithFakeTransport(t *testing.T) {
	resolve := func(_ context.Context, host string) (string, error) {
		switch host {
		case "meta.example":
			return "169.254.169.254", nil
		case "listen.example":
			return "127.0.0.1", nil
		case "outside.example":
			return "198.51.100.10", nil
		case "ok.example":
			return "192.0.2.10", nil
		case "empty.example":
			return "", nil
		case "fail.example":
			return "", errors.New("resolver failed")
		default:
			return "", errors.New("no such host")
		}
	}
	cfg := config.Default()
	cfg.Probe.AllowCIDRs = []string{"192.0.2.0/24", "127.0.0.1", "169.254.169.254"}
	h := outboundProbeHandler(t, cfg, resolve)

	token := csrfOf(t, editorGet(t, h, "/probe"))
	deny := []string{"meta.example", "listen.example", "outside.example", "empty.example", "fail.example"}
	for _, host := range deny {
		res := postFormCookie(t, h, "/probe", token, url.Values{"csrf": {token}, "host": {host}})
		body := string(readBody(t, res))
		if res.StatusCode == http.StatusOK && strings.Contains(body, "Ping "+host) {
			t.Fatalf("probe of %s succeeded\n%s", host, body)
		}
		if res.StatusCode != http.StatusBadRequest {
			t.Fatalf("probe of %s: %d %s", host, res.StatusCode, body)
		}
	}

	ok := postFormCookie(t, h, "/probe", token, url.Values{"csrf": {token}, "host": {"ok.example"}})
	okBody := string(readBody(t, ok))
	if ok.StatusCode != http.StatusOK || !strings.Contains(okBody, "Ping ok.example") {
		t.Fatalf("allowed probe %d %s", ok.StatusCode, okBody)
	}
}

func TestOutboundDefaultResolverAndGuards(t *testing.T) {
	s := outboundTestServer(t, config.Default(), nil)

	t.Run("nil resolve uses the host resolver and still enforces policy", func(t *testing.T) {
		err := s.checkOutboundHost(context.Background(), "localhost")
		if err == nil || !strings.Contains(err.Error(), "barnacle listen address") {
			t.Fatalf("localhost deny: %v", err)
		}
		canceled, cancel := context.WithCancel(context.Background())
		cancel()
		err = s.checkOutboundHost(canceled, "localhost")
		if err == nil {
			t.Fatal("cancelled resolver lookup was allowed")
		}
	})

	t.Run("empty and invalid hosts are denied", func(t *testing.T) {
		if err := s.checkOutboundHost(context.Background(), ""); err == nil {
			t.Fatal("empty host allowed")
		}
		if err := s.checkOutboundHost(context.Background(), "   "); err == nil {
			t.Fatal("blank host allowed")
		}
		if err := s.checkOutboundHost(context.Background(), "999.1.1.1"); err == nil {
			t.Fatal("invalid IP-shaped host allowed")
		}
	})

	t.Run("outbound slot acquire and release cover nil, busy, cancel, and empty", func(t *testing.T) {
		var bare Server
		if err := bare.acquireOutbound(context.Background()); err != nil {
			t.Fatalf("nil outbound acquire: %v", err)
		}
		bare.releaseOutbound()

		held := outboundTestServer(t, config.Default(), nil)
		for i := 0; i < outboundLimit; i++ {
			if err := held.acquireOutbound(context.Background()); err != nil {
				t.Fatalf("acquire %d: %v", i, err)
			}
		}
		if err := held.acquireOutbound(context.Background()); !errors.Is(err, errOutboundBusy) {
			t.Fatalf("busy: %v", err)
		}
		held.releaseOutbound()
		if err := held.acquireOutbound(context.Background()); err != nil {
			t.Fatalf("reacquire: %v", err)
		}
		for i := 0; i < outboundLimit; i++ {
			held.releaseOutbound()
		}
		held.releaseOutbound()

		canceled, cancel := context.WithCancel(context.Background())
		cancel()
		sawCancel := false
		for i := 0; i < 200; i++ {
			err := held.acquireOutbound(canceled)
			if err == nil {
				held.releaseOutbound()
				continue
			}
			if errors.Is(err, context.Canceled) {
				sawCancel = true
				break
			}
		}
		if !sawCancel {
			t.Fatal("cancelled acquire never returned context.Canceled")
		}
	})
}

func TestOutboundListenAndCIDRHelpers(t *testing.T) {
	s := &Server{cfg: config.Default(), transport: &fake.Transport{}}

	if !s.blockedListen("", net.ParseIP("127.0.0.1")) {
		t.Fatal("default listen should block loopback")
	}
	if !s.blockedListen(":8080", net.ParseIP("::1")) {
		t.Fatal("empty listen host should block IPv6 loopback")
	}
	if !s.blockedListen("0.0.0.0:8080", net.ParseIP("127.0.0.1")) {
		t.Fatal("0.0.0.0 should block loopback")
	}
	if !s.blockedListen("[::]:8080", net.ParseIP("::1")) {
		t.Fatal(":: should block loopback")
	}
	if s.blockedListen("0.0.0.0:8080", net.ParseIP("192.0.2.10")) {
		t.Fatal("0.0.0.0 should not block a remote address")
	}
	if !s.blockedListen("192.0.2.8:8080", net.ParseIP("192.0.2.8")) {
		t.Fatal("specific listen IP should match")
	}
	if s.blockedListen("192.0.2.8:8080", net.ParseIP("192.0.2.9")) {
		t.Fatal("specific listen IP should not match a different address")
	}
	if s.blockedListen("localhost:8080", net.ParseIP("127.0.0.1")) {
		t.Fatal("hostname listen is not treated as a literal IP")
	}
	if s.blockedListen("not-a-listen", net.ParseIP("127.0.0.1")) {
		t.Fatal("unsplit hostname listen should not match")
	}

	if s.blockedListenPort("192.0.2.10:8080", net.ParseIP("192.0.2.11"), 8080) {
		t.Fatal("different IP is not the listen port")
	}
	if !s.blockedListenPort("", net.ParseIP("127.0.0.1"), 8080) {
		t.Fatal("empty listen should use DefaultListen port")
	}
	if s.blockedListenPort("", net.ParseIP("127.0.0.1"), 22) {
		t.Fatal("empty listen should allow a different port")
	}
	if !s.blockedListenPort("127.0.0.1", net.ParseIP("127.0.0.1"), 8080) {
		t.Fatal("listen without a port should fail closed")
	}
	if !s.blockedListenPort("127.0.0.1:http", net.ParseIP("127.0.0.1"), 8080) {
		t.Fatal("non-numeric listen port should fail closed")
	}

	if !allowedByCIDR(nil, net.ParseIP("198.51.100.10")) {
		t.Fatal("empty allow list should permit every address")
	}
	if !allowedByCIDR([]string{"", "  ", "192.0.2.0/24"}, net.ParseIP("192.0.2.10")) {
		t.Fatal("blank CIDR entries should be skipped")
	}
	if !allowedByCIDR([]string{"192.0.2.10"}, net.ParseIP("192.0.2.10")) {
		t.Fatal("literal allow entry should match")
	}
	if allowedByCIDR([]string{"not-a-cidr", "192.0.2.0/24"}, net.ParseIP("198.51.100.10")) {
		t.Fatal("outside address should be denied")
	}
	if allowedByCIDR([]string{"192.0.2.11"}, net.ParseIP("192.0.2.10")) {
		t.Fatal("different literal should be denied")
	}

	if blockedMetadata(net.ParseIP("192.0.2.10")) {
		t.Fatal("documentation address is not metadata")
	}
}

func outboundTestServer(t *testing.T, cfg config.Config, resolve func(context.Context, string) (string, error)) *Server {
	t.Helper()
	f := newFixture(t, time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC))
	srv, err := New(Options{
		Store: f.store, Config: cfg, Clock: f.clk, Auth: f.authn,
		Transport: &fake.Transport{}, Resolve: resolve,
	})
	if err != nil {
		t.Fatal(err)
	}
	return srv
}

func outboundProbeHandler(t *testing.T, cfg config.Config, resolve func(context.Context, string) (string, error)) http.Handler {
	t.Helper()
	f := newFixture(t, time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC))
	srv, err := New(Options{
		Store: f.store, Config: cfg, Clock: f.clk, Auth: f.authn,
		Transport: &fake.Transport{Burst: parse.Burst{Reachable: true, Avg: 4}}, Resolve: resolve,
	})
	if err != nil {
		t.Fatal(err)
	}
	return srv.Handler()
}
