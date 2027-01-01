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
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/model"
	"github.com/seanmcadam/barnacle/internal/storage"
	"github.com/seanmcadam/barnacle/internal/storage/mem"
)

func TestIssue297CmdLeftovers(t *testing.T) {
	inner, cfg := dumpFixture(t)
	if err := writeDump(io.Discard, ifaceOutageFail{Store: inner}, cfg); err == nil {
		t.Fatal("interface outage error ignored")
	}
	if err := writeDump(io.Discard, dumpFailStore{Store: inner, latestSNMP: errors.New("snmp latest")}, cfg); err == nil {
		t.Fatal("snmp latest error ignored")
	}

	hostStore, err := mem.Open()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = hostStore.Close() })
	prevLookup := identityLookup
	t.Cleanup(func() { identityLookup = prevLookup })
	identityLookup = func(context.Context, string, string) ([]net.IP, error) {
		return nil, errors.New("lookup failed")
	}
	hostCfg := config.Default()
	hostCfg.Targets = []config.Target{{
		Name: "gw", Address: "gw.example", DownAfter: 1, UpAfter: 1,
		SNMP: &config.SNMP{Interfaces: []config.Interface{{Name: "eth0"}}},
	}}
	if err := writeDump(io.Discard, &secondListFail{Store: hostStore}, hostCfg); err == nil {
		t.Fatal("hostname readKey error ignored")
	}
	if err := hostStore.AppendSamples(context.Background(), []model.Sample{{
		Series: model.Series{Name: "custom", Labels: []model.Label{{Name: model.LabelTarget, Value: "not-an-ip"}}},
		Time:   time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC),
		Value:  1,
	}}); err != nil {
		t.Fatal(err)
	}
	var dumpOut bytes.Buffer
	if err := writeDump(&dumpOut, hostStore, hostCfg); err != nil {
		t.Fatal(err)
	}

	emptyStore, err := mem.Open()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = emptyStore.Close() })
	listed := extraSeriesStore{Store: emptyStore, extra: model.Series{Name: "lonely"}}
	if err := writeDump(io.Discard, listed, config.Default()); err != nil {
		t.Fatal(err)
	}

	path := t.TempDir() + "/config.json"
	if err := config.Save(path, config.Default()); err != nil {
		t.Fatal(err)
	}
	if code := checkConfig(dumpFailWriter{}, io.Discard, []string{"--print", path}); code != 1 {
		t.Fatalf("print write code %d", code)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hj, ok := w.(http.Hijacker)
		if !ok {
			t.Fatal("no hijack")
		}
		conn, bufrw, err := hj.Hijack()
		if err != nil {
			t.Fatal(err)
		}
		_, _ = bufrw.WriteString("HTTP/1.1 200 OK\r\nContent-Length: 20\r\n\r\nshort")
		_ = bufrw.Flush()
		_ = conn.Close()
	}))
	t.Cleanup(srv.Close)
	if _, err := syslogFromBarnacle(srv.URL, time.Second); err == nil {
		t.Fatal("truncated logs body accepted")
	}
	if _, err := syslogFromBarnacle("http://[::1", time.Second); err == nil {
		t.Fatal("bad capture url accepted")
	}

	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_ = pc.Close()
	if err := pc.SetDeadline(time.Now().Add(time.Second)); err == nil {
		t.Fatal("closed packet conn set a deadline")
	}

	retain, err := newRetentionPolicy(config.Default())
	if err != nil {
		t.Fatal(err)
	}
	rt := sshEngine(t, liveSlots(nil))
	rt.slots = nil
	rt.retain = retain
	next := config.Default()
	next.Retention.Metrics = "48h"
	if _, err := rt.Apply(context.Background(), next); err != nil {
		t.Fatal(err)
	}
	metrics, _ := retain.get()
	if metrics != 48*time.Hour {
		t.Fatalf("retention %s", metrics)
	}
}

type ifaceOutageFail struct{ storage.Store }

func (s ifaceOutageFail) ListOutages(ctx context.Context, target string) ([]model.Outage, error) {
	if strings.Contains(target, "/") {
		return nil, errors.New("iface outages")
	}
	return s.Store.ListOutages(ctx, target)
}

type extraSeriesStore struct {
	storage.Store
	extra model.Series
}

func (s extraSeriesStore) ListSeries(ctx context.Context) ([]model.Series, error) {
	series, err := s.Store.ListSeries(ctx)
	if err != nil {
		return nil, err
	}
	return append(series, s.extra), nil
}

type secondListFail struct {
	storage.Store
	n int
}

func (s *secondListFail) ListSeries(ctx context.Context) ([]model.Series, error) {
	s.n++
	if s.n > 1 {
		return nil, errors.New("series")
	}
	return s.Store.ListSeries(ctx)
}
