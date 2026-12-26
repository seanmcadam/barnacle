// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package web

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/model"
	"github.com/seanmcadam/barnacle/internal/timefmt"
)

func trapOn(f *fixture) {
	on := true
	f.cfg.Traps.Enabled = &on
	f.cfg.Traps.Community = "public"
}

func pingOff() *bool {
	off := false
	return &off
}

func TestTargetPageSections(t *testing.T) {
	now := time.Date(2026, 12, 10, 18, 0, 0, 0, time.UTC)

	t.Run("detail: a ping-only target shows ping series and hides SNMP", func(t *testing.T) {
		f := newFixture(t, now)
		f.target("router", "192.0.2.10")
		f.sample(t, "router", now, 0)
		f.metric(t, "router", model.MetricPingRTTAvg, now, 3.5)
		err := f.store.AppendSamples(context.Background(), []model.Sample{{
			Series: model.Series{Name: model.MetricIfInOctets, Labels: []model.Label{
				{Name: model.LabelTarget, Value: "192.0.2.10"},
				{Name: model.LabelInterface, Value: "eth0"},
			}},
			Time: now, Value: 2048,
		}})
		if err != nil {
			t.Fatal(err)
		}
		body := mustOK(t, f.handler(t), "/device/router")
		for _, part := range []string{`id="section-ping"`, "rtt avg ms", "3.5", `class="state">green<`, "up"} {
			if !strings.Contains(body, part) {
				t.Fatalf("missing %q\n%s", part, body)
			}
		}
		if strings.Contains(body, `id="section-snmp"`) || strings.Contains(body, "in octets/s") {
			t.Fatalf("ping-only page showed SNMP\n%s", body)
		}
		if !strings.Contains(body, `href="/device/192.0.2.10/interface/eth0"`) {
			t.Fatalf("recorded interface missing from ping-only page\n%s", body)
		}
	})

	t.Run("detail: a target with SNMP and traps shows both sections", func(t *testing.T) {
		f := newFixture(t, now)
		trapOn(f)
		f.cfg.Targets = []config.Target{{
			Name: "switch", Address: "192.0.2.20", DownAfter: 1, UpAfter: 1,
			SNMP: &config.SNMP{Community: "public", Interfaces: []config.Interface{{Name: "eth0"}}},
			Checks: []config.Check{{
				Name: "admin", Kind: config.KindHTTP, URL: "https://192.0.2.20/", Timeout: "5s", Status: []int{200},
			}},
		}}
		f.sample(t, "switch", now, 0)
		err := f.store.AppendSamples(context.Background(), []model.Sample{
			{Series: model.Series{Name: model.MetricIfInOctets, Labels: []model.Label{{Name: model.LabelTarget, Value: "192.0.2.20"}, {Name: model.LabelInterface, Value: "eth0"}}}, Time: now, Value: 99},
			{Series: model.Series{Name: model.MetricSNMPOK, Labels: []model.Label{{Name: model.LabelTarget, Value: "192.0.2.20"}, {Name: model.LabelInterface, Value: "eth0"}}}, Time: now, Value: 1},
			{Series: model.Series{Name: model.MetricHTTPOK, Labels: []model.Label{{Name: model.LabelTarget, Value: "192.0.2.20"}, {Name: model.LabelCheck, Value: "admin"}}}, Time: now, Value: 1},
			{Series: model.Series{Name: model.MetricHTTPStatus, Labels: []model.Label{{Name: model.LabelTarget, Value: "192.0.2.20"}, {Name: model.LabelCheck, Value: "admin"}}}, Time: now, Value: 200},
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := f.store.AppendTraps(context.Background(), []model.TrapEvent{
			{Time: now.Add(-time.Minute), Source: "192.0.2.20", OID: "1.3.6.1.6.3.1.1.5.3", Name: "linkDown", VarBinds: []model.VarBind{{OID: "1.3.6.1.2.1.2.2.1.2", Value: "eth0<script>"}}},
			{Time: now, Source: "198.51.100.20", OID: "1.3.6.1.6.3.1.1.5.1", Name: "coldStart"},
		}); err != nil {
			t.Fatal(err)
		}
		body := mustOK(t, f.handler(t), "/device/192.0.2.20")
		for _, part := range []string{
			`id="section-ping"`, `id="section-snmp"`, `id="section-traps"`, `id="section-check-admin"`,
			"in octets/s eth0", "99", "linkDown", "eth0&lt;script&gt;", `id="interfaces"`,
			`href="/device/192.0.2.20/interface/eth0"`, ">eth0<", ">up<",
			"admin (HTTP)", ">pass<",
		} {
			if !strings.Contains(body, part) {
				t.Fatalf("missing %q\n%s", part, body)
			}
		}
		if strings.Contains(body, "coldStart") {
			t.Fatalf("trap from another IP appeared\n%s", body)
		}
		if strings.Contains(body, "public") {
			t.Fatalf("SNMP community rendered\n%s", body)
		}
		if strings.Contains(body, "<script>") {
			t.Fatalf("trap text was not escaped\n%s", body)
		}
	})

	t.Run("detail: GET of the accepted IP URL returns 200", func(t *testing.T) {
		f := newFixture(t, now)
		f.target("router", "192.0.2.10")
		f.sample(t, "router", now, 0)
		h := f.handler(t)
		if code, body := get(t, h, "/device/192.0.2.10"); code != http.StatusOK {
			t.Fatalf("ip url %d %s", code, body)
		}
		if code, body := get(t, h, "/device/router"); code != http.StatusOK {
			t.Fatalf("name url %d %s", code, body)
		}
		ipPage := mustOK(t, h, "/device/192.0.2.10")
		namePage := mustOK(t, h, "/device/router")
		if !strings.Contains(ipPage, "router") || !strings.Contains(namePage, "192.0.2.10") {
			t.Fatalf("url forms diverged\n%s\n%s", ipPage, namePage)
		}
	})

	t.Run("detail: a check-only entry has no ping section", func(t *testing.T) {
		f := newFixture(t, now)
		f.cfg.Targets = []config.Target{{
			Address: "192.0.2.80", Ping: pingOff(),
			Checks: []config.Check{{Name: "wiki", Kind: config.KindHTTP, URL: "https://192.0.2.80/", Timeout: "5s"}},
		}}
		err := f.store.AppendSamples(context.Background(), []model.Sample{
			{Series: model.Series{Name: model.MetricHTTPOK, Labels: []model.Label{{Name: model.LabelTarget, Value: "192.0.2.80"}, {Name: model.LabelCheck, Value: "wiki"}}}, Time: now, Value: 1},
			{Series: model.Series{Name: model.MetricPingUnreachable, Labels: []model.Label{{Name: model.LabelTarget, Value: "192.0.2.80"}}}, Time: now, Value: 0},
		})
		if err != nil {
			t.Fatal(err)
		}
		body := mustOK(t, f.handler(t), "/device/192.0.2.80")
		if strings.Contains(body, `id="section-ping"`) {
			t.Fatalf("check-only page showed ping\n%s", body)
		}
		if !strings.Contains(body, `id="section-check-wiki"`) || !strings.Contains(body, ">pass<") {
			t.Fatalf("check missing\n%s", body)
		}
		if !strings.Contains(body, "192.0.2.80") {
			t.Fatalf("unnamed header missing address\n%s", body)
		}
	})

	t.Run("detail: unnamed target uses the address", func(t *testing.T) {
		f := newFixture(t, now)
		f.cfg.Targets = []config.Target{{Address: "192.0.2.11", DownAfter: 1, UpAfter: 1}}
		f.sample(t, "192.0.2.11", now, 0)
		body := mustOK(t, f.handler(t), "/device/192.0.2.11")
		if !strings.Contains(body, "<h1>192.0.2.11</h1>") {
			t.Fatalf("unnamed header\n%s", body)
		}
	})

	t.Run("detail: configured section with no samples says so", func(t *testing.T) {
		f := newFixture(t, now)
		f.cfg.Targets = []config.Target{{
			Name: "nas", Address: "192.0.2.30", DownAfter: 1, UpAfter: 1,
			SNMP: &config.SNMP{Interfaces: []config.Interface{{Name: "eth0"}}},
		}}
		body := mustOK(t, f.handler(t), "/device/nas")
		if !strings.Contains(body, `id="section-snmp"`) || !strings.Contains(body, noSamples) {
			t.Fatalf("empty snmp section\n%s", body)
		}
	})

	t.Run("detail: leftover series stay hidden when the capability is gone", func(t *testing.T) {
		f := newFixture(t, now)
		f.target("router", "192.0.2.10")
		f.sample(t, "router", now, 0)
		err := f.store.AppendSamples(context.Background(), []model.Sample{{
			Series: model.Series{Name: model.MetricLoad1, Labels: []model.Label{{Name: model.LabelTarget, Value: "192.0.2.10"}}},
			Time:   now, Value: 1.25,
		}})
		if err != nil {
			t.Fatal(err)
		}
		body := mustOK(t, f.handler(t), "/device/router")
		if strings.Contains(body, `id="section-ssh"`) || strings.Contains(body, "1.25") {
			t.Fatalf("leftover SSH series appeared\n%s", body)
		}
	})

	t.Run("detail: ping failure skips SNMP and hides old values", func(t *testing.T) {
		f := newFixture(t, now)
		f.cfg.Targets = []config.Target{{
			Name: "cam", Address: "192.0.2.12", DownAfter: 1, UpAfter: 1,
			SNMP: &config.SNMP{Interfaces: []config.Interface{{Name: "eth0"}}},
			SSH:  &config.SSH{User: "monitor", SMART: &config.SMART{Enabled: true}},
			Checks: []config.Check{{
				Name: "cam-http", Kind: config.KindHTTP, URL: "http://192.0.2.12/", Timeout: "5s",
			}},
		}}
		f.sample(t, "cam", now, 1)
		err := f.store.AppendSamples(context.Background(), []model.Sample{
			{Series: model.Series{Name: model.MetricIfInOctets, Labels: []model.Label{{Name: model.LabelTarget, Value: "192.0.2.12"}, {Name: model.LabelInterface, Value: "eth0"}}}, Time: now.Add(-time.Minute), Value: 777},
			{Series: model.Series{Name: model.MetricLoad1, Labels: []model.Label{{Name: model.LabelTarget, Value: "192.0.2.12"}}}, Time: now.Add(-time.Minute), Value: 2.5},
			{Series: model.Series{Name: model.MetricSmartHealthOK, Labels: []model.Label{{Name: model.LabelTarget, Value: "192.0.2.12"}, {Name: model.LabelDisk, Value: "sda"}}}, Time: now.Add(-time.Minute), Value: 1},
			{Series: model.Series{Name: model.MetricHTTPOK, Labels: []model.Label{{Name: model.LabelTarget, Value: "192.0.2.12"}, {Name: model.LabelCheck, Value: "cam-http"}}}, Time: now, Value: 0},
		})
		if err != nil {
			t.Fatal(err)
		}
		body := mustOK(t, f.handler(t), "/device/cam")
		if !strings.Contains(body, skipPing) {
			t.Fatalf("missing ping skip\n%s", body)
		}
		// CSRF tokens are random hex, so a bare "777" can appear in the
		// hidden input even when the skipped metric stayed off the page.
		page := stableCSRF(body)
		if strings.Contains(page, "777") || strings.Contains(page, "2.5") {
			t.Fatalf("skipped section showed old values\n%s", body)
		}
		if !strings.Contains(body, `id="section-check-cam-http"`) || !strings.Contains(body, ">fail<") {
			t.Fatalf("http check was treated as skipped\n%s", body)
		}
		if strings.Contains(body, "Skipped") && strings.Contains(between(body, `id="section-check-cam-http"`, "</section>"), "Skipped") {
			t.Fatalf("http section claimed skip\n%s", body)
		}
		ifaces := between(body, "<h2>Interfaces</h2>", "<section")
		if !strings.Contains(ifaces, skipPing) || !strings.Contains(ifaces, `href="/device/192.0.2.12/interface/eth0"`) || strings.Contains(ifaces, ">up<") || strings.Contains(ifaces, ">down<") || strings.Contains(ifaces, "no data") {
			t.Fatalf("ping-failed interfaces\n%s", ifaces)
		}
	})

	t.Run("detail: a gated target says so and keeps check results", func(t *testing.T) {
		f := newFixture(t, now)
		f.cfg.Targets = []config.Target{
			{Name: "gateway", Address: "192.0.2.1", DownAfter: 1, UpAfter: 1},
			{
				Name: "camera", Address: "192.0.2.40", DependsOn: "192.0.2.1", DownAfter: 1, UpAfter: 1,
				SNMP: &config.SNMP{Interfaces: []config.Interface{{Name: "eth0"}}},
				Checks: []config.Check{{
					Name: "cam-dns", Kind: config.KindDNS, Server: "192.0.2.40", Query: "example.test", Type: "A", Timeout: "5s",
				}},
			},
		}
		f.sample(t, "gateway", now, 1)
		f.outage(t, model.Outage{Target: "gateway", Start: now.Add(-time.Hour)})
		f.sample(t, "camera", now.Add(-2*time.Minute), 0)
		err := f.store.AppendSamples(context.Background(), []model.Sample{
			{Series: model.Series{Name: model.MetricIfInOctets, Labels: []model.Label{{Name: model.LabelTarget, Value: "192.0.2.40"}, {Name: model.LabelInterface, Value: "eth0"}}}, Time: now.Add(-2 * time.Minute), Value: 555},
			{Series: model.Series{Name: model.MetricDNSOK, Labels: []model.Label{{Name: model.LabelTarget, Value: "192.0.2.40"}, {Name: model.LabelCheck, Value: "cam-dns"}}}, Time: now, Value: 1},
		})
		if err != nil {
			t.Fatal(err)
		}
		body := mustOK(t, f.handler(t), "/device/camera")
		if !strings.Contains(body, "upstream down") || !strings.Contains(body, skipUpstream) {
			t.Fatalf("gated page\n%s", body)
		}
		if strings.Contains(stableCSRF(body), "555") {
			t.Fatalf("gated SNMP showed old values\n%s", body)
		}
		dns := between(body, `id="section-check-cam-dns"`, "</section>")
		if !strings.Contains(dns, ">pass<") || strings.Contains(dns, "Skipped") {
			t.Fatalf("dns check gated\n%s", dns)
		}
		home := mustOK(t, f.handler(t), "/")
		if !strings.Contains(home, `data-reason="upstream"`) || !strings.Contains(body, `light-gated`) {
			t.Fatalf("header and homepage disagree\nhome %s\npage %s", home, body)
		}
		ifaces := between(body, "<h2>Interfaces</h2>", "<section")
		if !strings.Contains(ifaces, skipUpstream) || !strings.Contains(ifaces, `href="/device/192.0.2.40/interface/eth0"`) || strings.Contains(ifaces, ">up<") || strings.Contains(ifaces, ">down<") || strings.Contains(ifaces, "no data") {
			t.Fatalf("gated interfaces\n%s", ifaces)
		}
	})

	t.Run("detail: traps from another IP do not appear", func(t *testing.T) {
		f := newFixture(t, now)
		trapOn(f)
		f.cfg.Targets = []config.Target{{
			Name: "switch", Address: "192.0.2.20", DownAfter: 1, UpAfter: 1,
			SNMP: &config.SNMP{Interfaces: []config.Interface{{Name: "lo"}}},
		}}
		if err := f.store.AppendTraps(context.Background(), []model.TrapEvent{
			{Time: now, Source: "203.0.113.9", OID: "1.3.6.1.6.3.1.1.5.1", Name: "coldStart"},
		}); err != nil {
			t.Fatal(err)
		}
		body := mustOK(t, f.handler(t), "/device/switch")
		if !strings.Contains(body, `id="section-traps"`) || !strings.Contains(body, noTraps) {
			t.Fatalf("trap section\n%s", body)
		}
		if strings.Contains(body, "coldStart") {
			t.Fatalf("foreign trap\n%s", body)
		}
	})

	t.Run("detail: hostname render does not wait on DNS", func(t *testing.T) {
		f := newFixture(t, now)
		f.cfg.Targets = []config.Target{{Name: "edge", Address: "edge.example", DownAfter: 1, UpAfter: 1}}
		f.resolve = func(ctx context.Context, address string) (string, error) {
			select {
			case <-ctx.Done():
				return "", ctx.Err()
			case <-time.After(time.Second):
				return "192.0.2.77", nil
			}
		}
		f.sample(t, "edge", now, 0)
		f.metric(t, "edge", model.MetricPingRTTAvg, now, 3.5)
		loc, err := timefmt.LoadZone(f.cfg.Timezone)
		if err != nil {
			t.Fatal(err)
		}
		srv, err := New(Options{
			Store: f.store, Config: f.cfg, Clock: f.clk, Location: loc, Auth: f.authn, Resolve: f.resolve,
		})
		if err != nil {
			t.Fatal(err)
		}
		h := srv.Handler()
		begin := time.Now()
		code, body := get(t, h, "/device/edge")
		if time.Since(begin) > 500*time.Millisecond {
			t.Fatalf("target page waited on DNS for %s", time.Since(begin))
		}
		if code != http.StatusOK || !strings.Contains(body, "edge") {
			t.Fatalf("page %d\n%s", code, body)
		}
		deadline := time.Now().Add(3 * time.Second)
		for {
			body = mustOK(t, h, "/device/edge")
			if strings.Contains(body, "3.5") && strings.Contains(body, "rtt avg") {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("resolved hostname never showed ping samples\n%s", body)
			}
			time.Sleep(20 * time.Millisecond)
		}
	})

	t.Run("detail: alerts and outages are newest first", func(t *testing.T) {
		f := newFixture(t, now)
		f.target("router", "192.0.2.10")
		f.sample(t, "router", now, 0)
		f.outage(t, model.Outage{Target: "router", Start: now.Add(-3 * time.Hour), End: now.Add(-2 * time.Hour)})
		f.outage(t, model.Outage{Target: "router", Start: now.Add(-time.Hour), End: now.Add(-30 * time.Minute)})
		f.alert(t, model.Alert{Time: now.Add(-2 * time.Hour), Target: "router", Name: "latency", State: model.StateWarn, Message: "older"})
		f.alert(t, model.Alert{Time: now.Add(-time.Minute), Target: "router", Name: "loss", State: model.StateWarn, Message: "newer"})
		body := mustOK(t, f.handler(t), "/device/router")
		out := between(body, "<h2>Outages</h2>", "<h2>Alerts</h2>")
		if strings.Index(out, "17:00:00") > strings.Index(out, "15:00:00") {
			t.Fatalf("outages not newest first\n%s", out)
		}
		alerts := between(body, `<table id="alerts">`, "</table>")
		if strings.Index(alerts, "newer") > strings.Index(alerts, "older") {
			t.Fatalf("alerts not newest first\n%s", alerts)
		}
	})
}

func TestHostAndStarlinkPagesStay(t *testing.T) {
	now := time.Date(2026, 12, 10, 18, 0, 0, 0, time.UTC)
	f := newFixture(t, now)
	f.cfg.Host.Enabled = true
	err := f.store.AppendSamples(context.Background(), []model.Sample{
		{Series: model.Series{Name: model.MetricHostCPU, Labels: []model.Label{{Name: model.LabelTarget, Value: "127.0.0.1"}}}, Time: now, Value: 4},
		{Series: model.Series{Name: model.MetricProbeFail, Labels: []model.Label{{Name: model.LabelTarget, Value: "127.0.0.1"}}}, Time: now, Value: 0},
	})
	if err != nil {
		t.Fatal(err)
	}
	body := mustOK(t, f.handler(t), "/device/host")
	if !strings.Contains(body, `id="metrics-Host"`) || !strings.Contains(body, "cpu percent") {
		t.Fatalf("host page\n%s", body)
	}
}
