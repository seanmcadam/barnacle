// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package probe_test

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/seanmcadam/barnacle/internal/collect/snmp"
	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/probe"
)

func TestLiveHTTPClosesIdleConnections(t *testing.T) {
	var idle, closed atomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("<html><title>ok</title>hello</html>"))
	}))
	srv.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		switch state {
		case http.StateIdle:
			idle.Add(1)
		case http.StateClosed:
			closed.Add(1)
		}
	}
	srv.Start()
	defer srv.Close()

	live := probe.Live{}
	for i := 0; i < 6; i++ {
		got, err := live.HTTP(context.Background(), srv.URL)
		if err != nil {
			t.Fatal(err)
		}
		if got.Status != http.StatusOK || got.Title != "ok" {
			t.Fatalf("facts %+v", got)
		}
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if closed.Load() >= 6 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if idle.Load() != 0 {
		t.Fatalf("idle connections left open: idle=%d closed=%d", idle.Load(), closed.Load())
	}
	if closed.Load() < 6 {
		t.Fatalf("closed=%d, want at least 6", closed.Load())
	}
}

func TestSNMPMalformedWalkOIDsSkipIndexZero(t *testing.T) {
	d := &malformedWalkDialer{}
	facts, err := probe.Live{Dialer: d}.SNMP(context.Background(), "192.0.2.1", 161, config.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if len(facts.Interfaces) != 0 || len(facts.Indexes) != 0 {
		t.Fatalf("malformed walk kept interfaces=%v indexes=%v", facts.Interfaces, facts.Indexes)
	}

	report, err := probe.Run(context.Background(), probe.Options{
		Host:      "192.0.2.1",
		Transport: quietLive{live: probe.Live{Dialer: d}},
	})
	if err != nil {
		t.Fatal(err)
	}
	var sug probe.Suggestion
	for _, item := range report.Suggestions {
		if item.Kind == "snmp" {
			sug = item
			break
		}
	}
	if sug.Target.SNMP == nil {
		t.Fatal("missing SNMP suggestion")
	}
	for _, iface := range sug.Target.SNMP.Interfaces {
		if iface.Name == "lo" || iface.Name == "wan" || iface.Index < 0 {
			t.Fatalf("malformed walk suggested %+v", iface)
		}
		if iface.Index == 0 && iface.Name != "eth0" {
			t.Fatalf("suggestion carried ifIndex 0 for %s", iface.Name)
		}
	}
}

func TestSNMPWalkKeepsValidIndexesBesideMalformedOIDs(t *testing.T) {
	d := &malformedWalkDialer{keepValid: true}
	facts, err := probe.Live{Dialer: d}.SNMP(context.Background(), "192.0.2.1", 161, config.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if len(facts.Interfaces) != 1 || facts.Interfaces[0] != "eth1" || len(facts.Indexes) != 1 || facts.Indexes[0] != 2 {
		t.Fatalf("facts interfaces=%v indexes=%v", facts.Interfaces, facts.Indexes)
	}

	report, err := probe.Run(context.Background(), probe.Options{
		Host:      "192.0.2.1",
		Transport: quietLive{live: probe.Live{Dialer: d}},
	})
	if err != nil {
		t.Fatal(err)
	}
	var sug probe.Suggestion
	for _, item := range report.Suggestions {
		if item.Kind == "snmp" {
			sug = item
			break
		}
	}
	if sug.Target.SNMP == nil || len(sug.Target.SNMP.Interfaces) != 1 {
		t.Fatalf("suggestion %+v", sug.Target.SNMP)
	}
	if sug.Target.SNMP.Interfaces[0].Index != 2 {
		t.Fatalf("suggestion index %+v", sug.Target.SNMP.Interfaces[0])
	}
}

type malformedWalkDialer struct {
	keepValid bool
}

func (d *malformedWalkDialer) Dial(ctx context.Context, target snmp.Target) (snmp.Client, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if target.Community != "public" {
		return nil, fmt.Errorf("snmp: rejected")
	}
	return &malformedWalkClient{keepValid: d.keepValid}, nil
}

type malformedWalkClient struct {
	keepValid bool
}

func (c *malformedWalkClient) Close() error { return nil }

func (c *malformedWalkClient) Get(_ context.Context, oids []string) ([]snmp.Var, error) {
	out := make([]snmp.Var, len(oids))
	for i, oid := range oids {
		out[i] = snmp.Var{OID: oid, Text: "agent", OK: true, IsText: true}
	}
	return out, nil
}

func (c *malformedWalkClient) Walk(_ context.Context, oid string) ([]snmp.Var, error) {
	vars := []snmp.Var{
		{OID: oid + ".not-an-index", Text: "eth0", OK: true, IsText: true},
		{OID: oid + ".0", Text: "lo", OK: true, IsText: true},
		{OID: oid + ".-1", Text: "wan", OK: true, IsText: true},
	}
	if c.keepValid {
		vars = append(vars, snmp.Var{OID: oid + ".2", Text: "eth1", OK: true, IsText: true})
	}
	return vars, nil
}
