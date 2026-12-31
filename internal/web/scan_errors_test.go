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
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/seanmcadam/barnacle/internal/collect/snmp"
	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/model"
	"github.com/seanmcadam/barnacle/internal/parse"
	"github.com/seanmcadam/barnacle/internal/probe"
	"github.com/seanmcadam/barnacle/internal/probe/fake"
)

func TestScanHTTPErrors(t *testing.T) {
	t.Run("scan: POST apply of an unknown target is 404 and oversized forms are 400", func(t *testing.T) {
		f := scanFixture(t)
		h, _ := scanServer(t, f)
		if code, body := get(t, h, "/device/missing/scan"); code != http.StatusNotFound {
			t.Fatalf("get missing %d %s", code, body)
		}
		missing := do(t, h, httptest.NewRequest(http.MethodPost, "/device/missing/scan", strings.NewReader("csrf=x")))
		if missing.StatusCode != http.StatusNotFound {
			t.Fatalf("post missing %d %s", missing.StatusCode, readBody(t, missing))
		}
		_ = missing.Body.Close()
		applyMissing := do(t, h, httptest.NewRequest(http.MethodPost, "/device/missing/scan/apply", strings.NewReader("csrf=x")))
		if applyMissing.StatusCode != http.StatusNotFound {
			t.Fatalf("apply missing %d %s", applyMissing.StatusCode, readBody(t, applyMissing))
		}
		_ = applyMissing.Body.Close()

		token := csrfFromGET(t, h, "/device/192.0.2.1/scan")
		over := httptest.NewRequest(http.MethodPost, "/device/192.0.2.1/scan", strings.NewReader("csrf="+token+"&hostKey="+strings.Repeat("a", maxUpload)))
		over.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		over.AddCookie(&http.Cookie{Name: csrfCookie, Value: token})
		overRes := do(t, h, over)
		if overRes.StatusCode != http.StatusBadRequest {
			t.Fatalf("oversized scan %d %s", overRes.StatusCode, readBody(t, overRes))
		}
		_ = overRes.Body.Close()

		overApply := httptest.NewRequest(http.MethodPost, "/device/192.0.2.1/scan/apply", strings.NewReader("csrf="+token+"&suggestion="+strings.Repeat("a", maxUpload)))
		overApply.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		overApply.AddCookie(&http.Cookie{Name: csrfCookie, Value: token})
		overApplyRes := do(t, h, overApply)
		if overApplyRes.StatusCode != http.StatusBadRequest {
			t.Fatalf("oversized apply %d %s", overApplyRes.StatusCode, readBody(t, overApplyRes))
		}
		_ = overApplyRes.Body.Close()
	})

	t.Run("scan: metadata address, busy outbound, and a cancelled probe are refused", func(t *testing.T) {
		f := scanFixture(t)
		f.cfg.Targets[0].Address = "169.254.169.254"
		h, _ := scanServer(t, f)
		token := csrfFromGET(t, h, "/device/gateway/scan")
		meta := postFormCookie(t, h, "/device/gateway/scan", token, url.Values{"csrf": {token}})
		if meta.StatusCode != http.StatusBadRequest {
			t.Fatalf("metadata %d %s", meta.StatusCode, readBody(t, meta))
		}
		_ = meta.Body.Close()

		okFix := scanFixture(t)
		h, srv := scanServer(t, okFix)
		token = csrfFromGET(t, h, "/device/192.0.2.1/scan")
		for i := 0; i < outboundLimit; i++ {
			srv.outbound <- struct{}{}
		}
		busy := postFormCookie(t, h, "/device/192.0.2.1/scan", token, url.Values{"csrf": {token}})
		if busy.StatusCode != http.StatusBadRequest {
			t.Fatalf("busy %d %s", busy.StatusCode, readBody(t, busy))
		}
		_ = busy.Body.Close()
		for i := 0; i < outboundLimit; i++ {
			<-srv.outbound
		}

		cancelOnly, _ := scanServer(t, scanFixture(t))
		token = csrfFromGET(t, cancelOnly, "/device/192.0.2.1/scan")
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		req := httptest.NewRequest(http.MethodPost, "/device/192.0.2.1/scan", strings.NewReader(url.Values{"csrf": {token}}.Encode()))
		req = req.WithContext(ctx)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.AddCookie(&http.Cookie{Name: csrfCookie, Value: token})
		probeCancel := do(t, cancelOnly, req)
		body := string(readBody(t, probeCancel))
		if probeCancel.StatusCode != http.StatusBadRequest || !strings.Contains(body, "canceled") && !strings.Contains(body, "cancelled") && !strings.Contains(body, "context") {
			t.Fatalf("probe cancel %d %s", probeCancel.StatusCode, body)
		}
	})

	t.Run("scan: sample recording errors stay on the report and do not write series", func(t *testing.T) {
		base := func() *fixture {
			f := scanFixture(t)
			f.transport = snmpCounterTransport()
			return f
		}

		emptyIfaces := base()
		emptyIfaces.transport = &fake.Transport{
			Burst: parse.Burst{Reachable: true, Avg: 4},
			UDP:   map[int]bool{161: true},
			Agent: probe.SNMPFacts{SysDescr: "lab switch", Port: 161, Version: config.SNMPV2c, Community: "s3cret-scan"},
		}
		body := scanOnce(t, emptyIfaces)
		if !strings.Contains(body, "no valid interface names") {
			t.Fatalf("empty ifaces\n%s", body)
		}

		firstErr := base()
		tr := snmpCounterTransport()
		tr.CounterErr = errors.New("counters down")
		firstErr.transport = tr
		body = scanOnce(t, firstErr)
		if !strings.Contains(body, "counters down") {
			t.Fatalf("first counter error\n%s", body)
		}

		emptyFirst := base()
		emptyTr := snmpCounterTransport()
		emptyTr.CounterSnaps = [][]snmp.IfaceCounters{{}}
		emptyFirst.transport = emptyTr
		body = scanOnce(t, emptyFirst)
		if strings.Contains(body, "snmp-rates") && strings.Contains(body, "interfaces:") {
			t.Fatalf("empty counters still sampled\n%s", body)
		}

		waitFail := base()
		waitFailBody, waitStore := scanServerWait(t, waitFail, func(context.Context, time.Duration) error {
			return errors.New("wait stopped")
		})
		if !strings.Contains(waitFailBody, "wait stopped") {
			t.Fatalf("wait error\n%s", waitFailBody)
		}
		assertNoIfaceSamples(t, waitStore)

		secondErr := base()
		secondErr.transport = &secondCounters{Transport: snmpCounterTransport(), err: errors.New("second read")}
		body = scanOnce(t, secondErr)
		if !strings.Contains(body, "second read") {
			t.Fatalf("second counter error\n%s", body)
		}

		emptySecond := base()
		emptySecondTr := snmpCounterTransport()
		emptySecondTr.CounterSnaps = [][]snmp.IfaceCounters{
			{{Name: "eth0", Index: 1, InOctets: 1000, OutOctets: 2000, InWidth: 64, OutWidth: 64, HasIn: true, HasOut: true}},
			{},
		}
		emptySecond.transport = emptySecondTr
		body = scanOnce(t, emptySecond)
		if !strings.Contains(body, "no interface counters") {
			t.Fatalf("empty second\n%s", body)
		}

		appendFail := base()
		appendFail.store = failStore{Store: appendFail.store, appendSamples: errStore}
		h, _ := scanServer(t, appendFail)
		token := csrfFromGET(t, h, "/device/192.0.2.1/scan")
		res := postFormCookie(t, h, "/device/192.0.2.1/scan", token, url.Values{"csrf": {token}})
		got := string(readBody(t, res))
		if res.StatusCode != http.StatusOK || !strings.Contains(got, errStore.Error()) {
			t.Fatalf("append error %d %s", res.StatusCode, got)
		}

		unresolved := scanFixture(t)
		_, srv := scanServer(t, unresolved)
		report := probe.Report{SNMP: &probe.SNMPFacts{
			SysDescr: "lab switch", Interfaces: []string{"eth0"}, Indexes: []int{1},
			Port: 161, Version: config.SNMPV2c, Community: "s3cret-scan",
		}}
		srv.recordScanSamples(context.Background(), "scan-unresolved.example", "scan-unresolved.example", &report)
		if len(report.Steps) != 0 {
			t.Fatalf("non-IP key recorded %+v", report.Steps)
		}
		srv.recordScanSamples(context.Background(), "192.0.2.1", "192.0.2.1", nil)
	})

	t.Run("scan: a later scan uses held counters and port 0 falls back to 161", func(t *testing.T) {
		f := scanFixture(t)
		tr := snmpCounterTransport()
		tr.Agent.Port = 0
		f.transport = tr
		h, _ := scanServer(t, f)
		token := csrfFromGET(t, h, "/device/192.0.2.1/scan")
		first := postFormCookie(t, h, "/device/192.0.2.1/scan", token, url.Values{"csrf": {token}})
		if first.StatusCode != http.StatusOK {
			t.Fatalf("first %d %s", first.StatusCode, readBody(t, first))
		}
		_ = first.Body.Close()
		f.clk.Advance(probe.RateWindow)
		second := postFormCookie(t, h, "/device/192.0.2.1/scan", token, url.Values{"csrf": {token}})
		body := string(readBody(t, second))
		if second.StatusCode != http.StatusOK || !strings.Contains(body, "snmp-rates") {
			t.Fatalf("held counters %d %s", second.StatusCode, body)
		}
		if len(tr.SNMPPorts) == 0 || tr.SNMPPorts[0] != 161 {
			t.Fatalf("ports %v", tr.SNMPPorts)
		}
	})

	t.Run("scan: waitSample cancels and a zero timer returns", func(t *testing.T) {
		f := scanFixture(t)
		_, srv := scanServer(t, f)
		srv.sampleWait = nil
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if err := srv.waitSample(ctx, time.Hour); err == nil {
			t.Fatal("cancelled wait succeeded")
		}
		if err := srv.waitSample(context.Background(), 0); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("scan: helpers skip empty keys, cap interfaces, and keep unmatched targets", func(t *testing.T) {
		var hold scanHold
		hold.put("", probe.Report{}, time.Now())
		if _, ok := hold.get(""); ok {
			t.Fatal("empty put stored")
		}
		if scanRef("", config.Target{Name: "gw"}) != "gw" {
			t.Fatal("scanRef fallback")
		}
		ifaces := make([]string, 70)
		indexes := make([]int, 70)
		for i := range ifaces {
			ifaces[i] = "eth" + strings.Repeat("x", 0) + itoa(i)
			indexes[i] = i + 1
		}
		indexes[1] = indexes[0]
		indexes[2] = 0
		got := scanIfaces(probe.SNMPFacts{Interfaces: ifaces, Indexes: indexes})
		if len(got) == 0 || len(got) > 64 {
			t.Fatalf("capped ifaces %d", len(got))
		}
		attachIfaceLabels(nil, got)
		attachIfaceLabels([]snmp.IfaceRate{{Name: "eth0"}}, nil)
		held := ratesOrHeld([]snmp.IfaceCounters{{Name: "eth0"}})
		if len(held) != 1 || held[0].Name != "eth0" {
			t.Fatalf("held %+v", held)
		}
		cfg := scanProbeConfig(config.Config{Targets: []config.Target{{Name: "gw", Address: "192.0.2.1"}}}, config.Target{Name: "gw", Address: "192.0.2.1"}, "")
		if cfg.Targets[0].Address != "192.0.2.1" {
			t.Fatal("empty host rewrote config")
		}
		unchanged := scanProbeConfig(config.Config{Targets: []config.Target{{Name: "other", Address: "192.0.2.9"}}}, config.Target{Name: "gw", Address: "192.0.2.1"}, "192.0.2.1")
		if unchanged.Targets[0].Address != "192.0.2.9" {
			t.Fatal("unmatched target rewritten")
		}
	})
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [12]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

func snmpCounterTransport() *fake.Transport {
	return &fake.Transport{
		Burst: parse.Burst{Reachable: true, Avg: 4},
		UDP:   map[int]bool{161: true},
		Agent: probe.SNMPFacts{
			SysDescr: "lab switch", Interfaces: []string{"eth0"}, Indexes: []int{1},
			Port: 161, Version: config.SNMPV2c, Community: "s3cret-scan",
		},
		CounterSnaps: [][]snmp.IfaceCounters{
			{{Name: "eth0", Index: 1, InOctets: 1000, OutOctets: 2000, InWidth: 64, OutWidth: 64, InErrors: 1, OutErrors: 2, HasIn: true, HasOut: true, HasInErr: true, HasOutErr: true}},
			{{Name: "eth0", Index: 1, InOctets: 3000, OutOctets: 4000, InWidth: 64, OutWidth: 64, InErrors: 3, OutErrors: 4, HasIn: true, HasOut: true, HasInErr: true, HasOutErr: true}},
		},
	}
}

func scanOnce(t *testing.T, f *fixture) string {
	t.Helper()
	return scanOncePath(t, f, "/device/192.0.2.1/scan")
}

func scanOncePath(t *testing.T, f *fixture, path string) string {
	t.Helper()
	h, _ := scanServer(t, f)
	token := csrfFromGET(t, h, path)
	res := postFormCookie(t, h, path, token, url.Values{"csrf": {token}})
	body := string(readBody(t, res))
	if res.StatusCode != http.StatusOK {
		t.Fatalf("scan %d %s", res.StatusCode, body)
	}
	return body
}

func scanServer(t *testing.T, f *fixture) (http.Handler, *Server) {
	t.Helper()
	loc := time.UTC
	srv, err := New(Options{
		Store: f.store, Config: f.cfg, Clock: f.clk, Location: loc, Auth: f.authn,
		Resolve: f.resolve, Transport: f.transport,
		SampleWait: func(ctx context.Context, d time.Duration) error {
			f.clk.Advance(d)
			return ctx.Err()
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return srv.Handler(), srv
}

func scanServerWait(t *testing.T, f *fixture, wait func(context.Context, time.Duration) error) (string, failStore) {
	t.Helper()
	srv, err := New(Options{
		Store: f.store, Config: f.cfg, Clock: f.clk, Location: time.UTC, Auth: f.authn,
		Resolve: f.resolve, Transport: f.transport, SampleWait: wait,
	})
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()
	token := csrfFromGET(t, h, "/device/192.0.2.1/scan")
	res := postFormCookie(t, h, "/device/192.0.2.1/scan", token, url.Values{"csrf": {token}})
	body := string(readBody(t, res))
	if res.StatusCode != http.StatusOK {
		t.Fatalf("scan %d %s", res.StatusCode, body)
	}
	return body, failStore{Store: f.store}
}

func assertNoIfaceSamples(t *testing.T, store failStore) {
	t.Helper()
	series := snmp.Series(model.MetricIfInOctets, "192.0.2.1", "eth0")
	got, err := store.QuerySamples(context.Background(), series, time.Time{}, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Fatalf("wrote %+v", got)
	}
}

type secondCounters struct {
	*fake.Transport
	n   int
	err error
}

func (s *secondCounters) SNMPCounters(ctx context.Context, host string, port int, facts probe.SNMPFacts, ifaces []snmp.Iface) ([]snmp.IfaceCounters, error) {
	s.n++
	if s.n >= 2 {
		return nil, s.err
	}
	return s.Transport.SNMPCounters(ctx, host, port, facts, ifaces)
}
