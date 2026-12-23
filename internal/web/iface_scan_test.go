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
	"html"
	"net/http"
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

func TestScanInterfaceGraphs(t *testing.T) {
	now := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	slash := "GigabitEthernet1/0/1"

	t.Run("graph: the target page lists a scan-only interface beside configured names", func(t *testing.T) {
		_, h := scanGraphFixture(t)
		page := mustOK(t, h, "/device/192.0.2.1")
		ifaces := between(page, "<h2>Interfaces</h2>", "<section")
		eth := `href="/device/192.0.2.1/interface/eth0"`
		gi := `href="` + interfaceHref("192.0.2.1", slash) + `"`
		if !strings.Contains(ifaces, eth) || !strings.Contains(ifaces, gi) {
			t.Fatalf("missing configured or scan-only link\n%s", ifaces)
		}
		if strings.Count(ifaces, eth) != 1 || strings.Count(ifaces, ">eth0<") != 1 {
			t.Fatalf("configured interface duplicated\n%s", ifaces)
		}
		if strings.Contains(page, "s3cret-scan") {
			t.Fatalf("target page leaked community\n%s", page)
		}
	})

	t.Run("graph: a scan-only interface page graphs bandwidth and errors", func(t *testing.T) {
		f, h := scanGraphFixture(t)
		href := interfaceHref("192.0.2.1", slash)
		body := mustOK(t, h, href)
		plain := html.UnescapeString(body)
		for _, part := range []string{
			`if_in_octets_per_second{interface="GigabitEthernet1/0/1",target="192.0.2.1"}`,
			`if_out_octets_per_second{interface="GigabitEthernet1/0/1",target="192.0.2.1"}`,
			`if_in_errors_per_second{interface="GigabitEthernet1/0/1",target="192.0.2.1"}`,
			`if_out_errors_per_second{interface="GigabitEthernet1/0/1",target="192.0.2.1"}`,
			`id="bandwidth"`, `id="errors"`, "octets/s", "errors/s",
			`href="/device/192.0.2.1"`, `href="/device/192.0.2.1/scan"`,
		} {
			if !strings.Contains(plain, part) && !strings.Contains(body, part) {
				t.Fatalf("missing %q\n%s", part, body)
			}
		}
		if strings.Contains(body, "s3cret-scan") {
			t.Fatalf("interface page leaked community\n%s", body)
		}
		if !strings.Contains(body, ">"+slash+"<") {
			t.Fatalf("slash name missing\n%s", body)
		}
		start := f.now.Add(-time.Minute)
		end := f.clk.Now().Add(time.Second)
		for _, metric := range []string{
			model.MetricIfInOctets, model.MetricIfOutOctets,
			model.MetricIfInErrors, model.MetricIfOutErrors,
		} {
			query := metric + `{interface="GigabitEthernet1/0/1",target="192.0.2.1"}`
			raw := queryRangeBody(t, h, query, start, end)
			if !strings.Contains(raw, `"resultType":"matrix"`) && !strings.Contains(raw, `"resultType": "matrix"`) {
				t.Fatalf("%s query_range\n%s", metric, raw)
			}
			if !strings.Contains(raw, `"values"`) {
				t.Fatalf("%s missed scan samples\n%s", metric, raw)
			}
		}
	})

	t.Run("graph: a ping-only target lists interfaces recorded only in Pebble", func(t *testing.T) {
		f := newFixture(t, now)
		f.target("router", "192.0.2.10")
		f.sample(t, "router", now, 0)
		appendIfaceSamples(t, f, "192.0.2.10", slash, now)
		h := f.handler(t)
		page := mustOK(t, h, "/device/192.0.2.10")
		if strings.Contains(page, `id="section-snmp"`) {
			t.Fatalf("ping-only page showed the SNMP section\n%s", page)
		}
		href := interfaceHref("192.0.2.10", slash)
		if !strings.Contains(page, `href="`+href+`"`) {
			t.Fatalf("scan-only interface missing\n%s", page)
		}
		body := mustOK(t, h, href)
		plain := html.UnescapeString(body)
		if !strings.Contains(plain, `if_in_errors_per_second{interface="GigabitEthernet1/0/1",target="192.0.2.10"}`) {
			t.Fatalf("error graph missing\n%s", body)
		}
		if !strings.Contains(body, "data-chart") {
			t.Fatalf("graphs missing\n%s", body)
		}
	})

	t.Run("graph: a hostname target opens the canonical IP interface page after a scan", func(t *testing.T) {
		f := scanFixture(t)
		f.cfg.Targets[0].Address = "snmp"
		f.cfg.Targets[0].SNMP.Port = 1161
		f.cfg.Targets[0].SNMP.Interfaces = []config.Interface{{Name: "lo"}}
		f.resolve = func(_ context.Context, host string) (string, error) {
			if host == "snmp" {
				return "192.0.2.1", nil
			}
			return "", errors.New("no such host")
		}
		f.sample(t, "gateway", f.now, 0)
		f.transport = &fake.Transport{
			Burst: parse.Burst{Reachable: true, Avg: 4},
			Agent: probe.SNMPFacts{
				SysDescr: "lab switch", Interfaces: []string{"GigabitEthernet1/0/1", "lo"},
				Indexes: []int{7, 1},
				Port:    1161, Version: config.SNMPV2c, Community: "s3cret-scan",
			},
			CounterSnaps: [][]snmp.IfaceCounters{
				{
					{Name: "GigabitEthernet1/0/1", Index: 7, InOctets: 1000, OutOctets: 2000, InWidth: 64, OutWidth: 64, InErrors: 1, OutErrors: 2, HasIn: true, HasOut: true, HasInErr: true, HasOutErr: true},
					{Name: "lo", Index: 1, InOctets: 500, OutOctets: 800, InWidth: 64, OutWidth: 64, InErrors: 0, OutErrors: 1, HasIn: true, HasOut: true, HasInErr: true, HasOutErr: true},
				},
				{
					{Name: "GigabitEthernet1/0/1", Index: 7, InOctets: 3000, OutOctets: 5000, InWidth: 64, OutWidth: 64, InErrors: 3, OutErrors: 6, HasIn: true, HasOut: true, HasInErr: true, HasOutErr: true},
					{Name: "lo", Index: 1, InOctets: 1500, OutOctets: 1800, InWidth: 64, OutWidth: 64, InErrors: 2, OutErrors: 3, HasIn: true, HasOut: true, HasInErr: true, HasOutErr: true},
				},
			},
		}
		h := f.handler(t)
		csrf := csrfOf(t, editorGet(t, h, "/device/gateway/scan"))
		scanned := postFormCookie(t, h, "/device/gateway/scan", csrf, url.Values{"csrf": {csrf}})
		if scanned.StatusCode != http.StatusOK {
			t.Fatalf("scan %d %s", scanned.StatusCode, readBody(t, scanned))
		}
		page := mustOK(t, h, "/device/gateway")
		href := interfaceHref("192.0.2.1", slash)
		if !strings.Contains(page, `href="`+href+`"`) {
			t.Fatalf("hostname target page missing canonical interface link\n%s", page)
		}
		body := mustOK(t, h, href)
		plain := html.UnescapeString(body)
		if !strings.Contains(body, ">"+slash+"<") {
			t.Fatalf("canonical IP interface page\n%s", body)
		}
		if !strings.Contains(plain, `if_in_octets_per_second{interface="GigabitEthernet1/0/1",target="192.0.2.1"}`) {
			t.Fatalf("hostname interface graphs\n%s", body)
		}
		if !strings.Contains(plain, `if_in_errors_per_second{interface="GigabitEthernet1/0/1",target="192.0.2.1"}`) {
			t.Fatalf("hostname error graphs\n%s", body)
		}
		mustOK(t, h, "/device/192.0.2.1/interface/lo")
		if strings.Contains(body, "s3cret-scan") {
			t.Fatalf("hostname interface page leaked community\n%s", body)
		}
	})

	t.Run("graph: invalid and unrecorded interface names stay 404", func(t *testing.T) {
		_, h := scanGraphFixture(t)
		for _, path := range []string{
			"/device/192.0.2.1/interface/eth1",
			"/device/192.0.2.1/interface/eth%200",
			"/device/192.0.2.1/interface/../GigabitEthernet1/0/1",
			"/device/missing/interface/GigabitEthernet1/0/1",
			"/device/192.0.2.1/interface/",
		} {
			code, body := get(t, h, path)
			if code != http.StatusNotFound && code != http.StatusMovedPermanently && code != http.StatusTemporaryRedirect && code != http.StatusPermanentRedirect {
				t.Fatalf("%s: %d %s", path, code, body)
			}
			if code == http.StatusOK {
				t.Fatalf("%s opened\n%s", path, body)
			}
		}
	})
}

func scanGraphFixture(t *testing.T) (*fixture, http.Handler) {
	t.Helper()
	f := scanFixture(t)
	f.sample(t, "gateway", f.now, 0)
	f.transport = &fake.Transport{
		Burst: parse.Burst{Reachable: true, Avg: 4},
		UDP:   map[int]bool{161: true},
		Agent: probe.SNMPFacts{
			SysDescr: "lab switch", Interfaces: []string{"GigabitEthernet1/0/1", "eth0"},
			Indexes: []int{7, 1},
			Port:    161, Version: config.SNMPV2c, Community: "s3cret-scan",
		},
		CounterSnaps: [][]snmp.IfaceCounters{
			{
				{Name: "GigabitEthernet1/0/1", Index: 7, InOctets: 1000, OutOctets: 2000, InWidth: 64, OutWidth: 64, InErrors: 1, OutErrors: 2, HasIn: true, HasOut: true, HasInErr: true, HasOutErr: true},
				{Name: "eth0", Index: 1, InOctets: 500, OutOctets: 800, InWidth: 64, OutWidth: 64, InErrors: 0, OutErrors: 1, HasIn: true, HasOut: true, HasInErr: true, HasOutErr: true},
			},
			{
				{Name: "GigabitEthernet1/0/1", Index: 7, InOctets: 3000, OutOctets: 5000, InWidth: 64, OutWidth: 64, InErrors: 3, OutErrors: 6, HasIn: true, HasOut: true, HasInErr: true, HasOutErr: true},
				{Name: "eth0", Index: 1, InOctets: 1500, OutOctets: 1800, InWidth: 64, OutWidth: 64, InErrors: 2, OutErrors: 3, HasIn: true, HasOut: true, HasInErr: true, HasOutErr: true},
			},
		},
	}
	h := f.handler(t)
	csrf := csrfOf(t, editorGet(t, h, "/device/192.0.2.1/scan"))
	scanned := postFormCookie(t, h, "/device/192.0.2.1/scan", csrf, url.Values{"csrf": {csrf}})
	body := string(readBody(t, scanned))
	if scanned.StatusCode != http.StatusOK {
		t.Fatalf("scan %d %s", scanned.StatusCode, body)
	}
	series := snmp.Series(model.MetricIfInOctets, "192.0.2.1", "GigabitEthernet1/0/1")
	got, err := f.store.QuerySamples(context.Background(), series, time.Time{}, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) == 0 {
		t.Fatalf("scan wrote no samples\n%s", body)
	}
	return f, h
}

func queryRangeBody(t *testing.T, h http.Handler, query string, start, end time.Time) string {
	t.Helper()
	q := url.Values{}
	q.Set("query", query)
	q.Set("start", start.UTC().Format(time.RFC3339Nano))
	q.Set("end", end.UTC().Format(time.RFC3339Nano))
	q.Set("step", "60")
	return mustOK(t, h, "/api/v1/query_range?"+q.Encode())
}
