// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package web

import (
	"context"
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/seanmcadam/barnacle/internal/config"
)

func TestIssue297WebHelpers(t *testing.T) {
	if navFor(nil) != "" {
		t.Fatal("nil request nav")
	}
	if navFor(&http.Request{}) != "" {
		t.Fatal("nil URL nav")
	}
	req := httptest.NewRequest(http.MethodGet, "/no-such", nil)
	if navFor(req) != "" {
		t.Fatal("unknown nav")
	}
	if applyChrome(42, chrome{}) != 42 {
		t.Fatal("unknown chrome data")
	}

	if configSectionFromRequest(nil) != configSectionGeneral {
		t.Fatal("nil section")
	}
	badSection := httptest.NewRequest(http.MethodGet, "/config?section=nope", nil)
	if configSectionFromRequest(badSection) != configSectionGeneral {
		t.Fatal("unknown section")
	}
	if configSectionFromPath("/config/auth") != configSectionAuth {
		t.Fatal("auth section")
	}

	if pageRange(nil) != "1d" {
		t.Fatal("nil page range")
	}
	year := httptest.NewRequest(http.MethodGet, "/?range=1y", nil)
	if pageRange(year) != "1y" {
		t.Fatal("year range")
	}
	if _, step := rangeWindow("1y"); step != time.Hour {
		t.Fatalf("year step %s", step)
	}

	if safeNext("") != "/" || safeNext("//x") != "/" || safeNext("https://x") != "/" {
		t.Fatal("unsafe next kept")
	}

	if _, _, ok := splitIfacePick("nopath"); ok {
		t.Fatal("bad pick accepted")
	}
	if _, ok := uplinkMetric("nope"); ok {
		t.Fatal("bad uplink metric")
	}
	if _, ok := bandwidthMetric("nope"); ok {
		t.Fatal("bad bandwidth metric")
	}
	if got := bandwidthSeries(config.Config{}, nil); len(got) != 0 {
		t.Fatalf("empty bandwidth series %+v", got)
	}

	if homeIfaceDisplay(config.Target{}, false, "eth0") != "eth0" {
		t.Fatal("missing target display")
	}
	if check, _ := resolveHomeCheck(config.Target{}, false, config.HomeSeries{Check: " web "}); check != "web" {
		t.Fatalf("missing target check %q", check)
	}
	target := config.Target{Name: "gw", Checks: []config.Check{{Name: "web", Kind: config.KindHTTP}}}
	if _, note := resolveHomeCheck(target, true, config.HomeSeries{Target: "gw", Metric: "http_ok", Check: "nope"}); note == "" {
		t.Fatal("missing check note")
	}
	if check, note := resolveHomeCheck(config.Target{Name: "gw"}, true, config.HomeSeries{Metric: "ping_rtt"}); check != "" || note != "" {
		t.Fatalf("no matches %q %q", check, note)
	}
	if homeMatchingChecks(target, "ping_rtt") != nil {
		t.Fatal("non-check metric matched")
	}
	if _, ok := findHomeTarget(nil, ""); ok {
		t.Fatal("empty home target")
	}
	cfg := config.Default()
	cfg.Targets = []config.Target{{Name: "gw", Address: "192.0.2.1"}}
	if _, ok := findHomeTarget(cfg.Targets, "192.0.2.1"); !ok {
		t.Fatal("canonical home target")
	}
	if group, note := pickHomeGroup(nil, nil, nil); group.ID != "" || note != "" {
		t.Fatalf("nil pick %+v %q", group, note)
	}
	if g := defaultHomeGroup(nil, nil); g.ID != "" {
		t.Fatalf("empty default group %+v", g)
	}
	if _, err := seriesHasSamplesEmpty(); err != nil {
		t.Fatal(err)
	}

	pruneHomeGraphs(&config.Config{})
	pick := homeGraphsPickFrom(config.Default(), httptest.NewRequest(http.MethodGet, "/config?target=missing", nil))
	if pick.Empty == "" {
		t.Fatal("missing pick target")
	}

	if decideLight(lightInput{Gated: true}).Detail != "upstream down" {
		t.Fatal("gated empty upstream")
	}
	if checkOnlyLight(lightInput{}).Detail != "no data" {
		t.Fatal("empty checks")
	}
	if checkOnlyLight(lightInput{Checks: []lightCheck{{Known: true}, {Known: false}}}).Detail != "no data" {
		t.Fatal("unknown leftover")
	}
	if checkDetail(lightCheck{Name: "web"}) != "web failing" {
		t.Fatal("name detail")
	}
	if checkDetail(lightCheck{Kind: "http"}) != "http failing" {
		t.Fatal("kind detail")
	}
	if checkDetail(lightCheck{}) != "check failing" {
		t.Fatal("empty detail")
	}
	if staleChecks([]lightCheck{{Known: true}}) {
		t.Fatal("known check treated as stale")
	}
	if formatMS(1.5) == "" {
		t.Fatal("format ms")
	}
	_ = yellowReason(lightInput{}, nil)

	if skipDisabledDepends("a", map[string]string{"a": "b", "b": "a"}) != "" {
		t.Fatal("depends loop")
	}
	if skipDisabledDepends("gone", map[string]string{"gone": ""}) != "" {
		t.Fatal("disabled chain end")
	}
	if anyCheckFailed([]lightCheck{{Known: true, Fail: true}}) != true {
		t.Fatal("failed check missed")
	}
	if upstreamText(time.Now(), time.Time{}) != "upstream down" {
		t.Fatal("zero upstream")
	}

	nowStamp := time.Date(2026, 12, 10, 18, 0, 0, 0, time.UTC)
	if downtime(nil, nowStamp, nowStamp, nowStamp) != 0 {
		t.Fatal("empty window downtime")
	}
	if uptimeText(0, 0) != "0/0" {
		t.Fatal("zero window")
	}
	if uptimeText(time.Hour, -time.Minute) == "" {
		t.Fatal("negative downtime")
	}
	if uptimeText(time.Hour, 2*time.Hour) == "" {
		t.Fatal("downtime past window")
	}
	if uptimeText(90*time.Minute, 0) == "" {
		t.Fatal("percent uptime")
	}

	if _, _, err := evalScalar("1+"); err == nil {
		t.Fatal("truncated scalar accepted")
	}
	if _, _, err := evalScalar("(1"); err == nil {
		t.Fatal("unclosed scalar accepted")
	}
	if _, _, err := evalScalar("."); err == nil {
		t.Fatal("bare dot accepted")
	}
	if _, _, err := evalScalar("1."); err == nil {
		t.Fatal("trailing dot accepted")
	}
	if _, _, err := evalScalar("1e"); err == nil {
		t.Fatal("bare exponent accepted")
	}
	if _, _, err := evalScalar(strings.Repeat("1", maxScalarLen+1)); err == nil {
		t.Fatal("long scalar accepted")
	}
	if _, _, err := evalScalar("1 2"); err == nil {
		t.Fatal("trailing scalar accepted")
	}
	if _, _, err := evalScalar("-"); err == nil {
		t.Fatal("bare minus accepted")
	}
	if _, _, err := evalScalar("1/"); err == nil {
		t.Fatal("truncated divide accepted")
	}
	if _, err := parseSelector(""); err == nil {
		t.Fatal("empty selector accepted")
	}
	if _, err := parseSelector("{"); err == nil {
		t.Fatal("open matcher accepted")
	}
	if _, _, err := ident("1abc", 0); err == nil {
		t.Fatal("digit ident accepted")
	}

	if err := validKeyComment(""); err == nil {
		t.Fatal("empty comment accepted")
	}
	if err := validSSHForm("", "192.0.2.1", "barnacle", 22); err == nil {
		t.Fatal("empty ssh name accepted")
	}
	if _, err := parseSSHFormPort("99999"); err == nil {
		t.Fatal("huge ssh port accepted")
	}

	if ifaceMetric("nope") {
		t.Fatal("unknown iface metric")
	}

	now := time.Date(2026, 12, 10, 18, 0, 0, 0, time.UTC)
	f := newFixture(t, now)
	f.target("gw", "192.0.2.1")
	h := f.handler(t)
	if code, _ := get(t, h, "/graph/nope"); code != http.StatusNotFound {
		t.Fatalf("unknown graph %d", code)
	}
	if code, _ := get(t, h, "/device/missing"); code != http.StatusNotFound && code != http.StatusOK {
		t.Fatalf("missing device %d", code)
	}
	res := postForm(t, h, "/graph/nope", url.Values{})
	_ = res.Body.Close()
	res = postForm(t, h, "/device/gw/home-graph", url.Values{"kind": {"nope"}})
	_ = res.Body.Close()
	res = postForm(t, h, "/device/missing/home-graph", url.Values{"kind": {"uplink"}})
	_ = res.Body.Close()
	res = postForm(t, h, "/device/missing/disabled", url.Values{"disabled": {"1"}})
	_ = res.Body.Close()

	tlsReq := httptest.NewRequest(http.MethodGet, "/", nil)
	tlsReq.TLS = &tls.ConnectionState{}
	srv := &Server{}
	if !srv.cookieSecure(tlsReq) {
		t.Fatal("tls cookie not secure")
	}
	api := httptest.NewRequest(http.MethodPost, "/config", strings.NewReader("{}"))
	api.Header.Set("Content-Type", "application/json")
	if err := checkWriteCSRF(api); err == nil {
		t.Fatal("json csrf accepted")
	}

	fail := failStore{Store: f.store, querySamples: errStore, listSeries: errStore, latestSample: errStore, listOutages: errStore, queryAlerts: errStore}
	f.store = fail
	h = f.handler(t)
	for _, path := range []string{"/", "/status", "/report", "/logs", "/metrics", "/device/gw", "/graph/uplink", "/graph/bandwidth"} {
		code, _ := get(t, h, path)
		if code != http.StatusInternalServerError && code != http.StatusOK && code != http.StatusNotFound {
			t.Fatalf("%s store error %d", path, code)
		}
	}

	s := &Server{store: fail, cfg: f.cfg, clock: f.clk}
	if _, err := s.recordedInterface(context.Background(), "", "eth0"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ifaceHasSamples(context.Background(), "", "eth0", now, now); err != nil {
		t.Fatal(err)
	}
	if _, err := s.seriesHasSamples(context.Background(), seriesView{}, now, now); err != nil {
		t.Fatal(err)
	}
	if _, err := s.monitorUpSince(context.Background(), config.Monitor{}, ""); err != nil {
		t.Fatal(err)
	}
}

func seriesHasSamplesEmpty() (bool, error) {
	s := &Server{}
	return s.seriesHasSamples(context.Background(), seriesView{}, time.Time{}, time.Time{})
}
