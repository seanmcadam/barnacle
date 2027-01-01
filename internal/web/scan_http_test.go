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
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/seanmcadam/barnacle/internal/collect/snmp"
	"github.com/seanmcadam/barnacle/internal/collect/ssh"
	sshfake "github.com/seanmcadam/barnacle/internal/collect/ssh/fake"
	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/keystore"
	"github.com/seanmcadam/barnacle/internal/keystore/mem"
	"github.com/seanmcadam/barnacle/internal/model"
	"github.com/seanmcadam/barnacle/internal/parse"
	"github.com/seanmcadam/barnacle/internal/probe"
	"github.com/seanmcadam/barnacle/internal/probe/fake"
	"github.com/seanmcadam/barnacle/internal/timefmt"
	gossh "golang.org/x/crypto/ssh"
)

func scanFixture(t *testing.T) *fixture {
	t.Helper()
	now := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	f := newFixture(t, now)
	f.cfg.Targets = []config.Target{{
		Name: "gateway", Address: "192.0.2.1", DownAfter: 1, UpAfter: 1,
		SNMP: &config.SNMP{
			Version: config.SNMPV2c, Community: "s3cret-scan",
			Interfaces: []config.Interface{{Name: "eth0"}},
		},
		SSH: &config.SSH{User: "monitor", Port: 2222, KeyID: "edge"},
	}}
	f.cfg.Host.Enabled = true
	f.cfg.Starlink = []config.StarlinkDish{{
		Name: "dish", Address: "192.168.100.1:9200", Display: config.DisplayStatus,
		DownAfter: 3, UpAfter: 2, Timeout: "5s",
		StatusInterval: "15s", HistoryInterval: "5m", MapInterval: "1h",
	}}
	f.transport = &fake.Transport{
		Burst: parse.Burst{Reachable: true, Avg: 4},
		TCP:   map[int]bool{2222: true},
		UDP:   map[int]bool{161: true},
		Agent: probe.SNMPFacts{
			SysDescr: "lab switch", Interfaces: []string{"eth0"},
			Port: 161, Version: config.SNMPV2c, Community: "s3cret-scan",
		},
		Ident: "SSH-2.0-OpenSSH_9.0",
	}
	return f
}

func TestTargetScan(t *testing.T) {
	t.Run("probe: a second scan of the same IP inside the rate-limit window is refused", func(t *testing.T) {
		f := scanFixture(t)
		h := f.handler(t)
		csrf := csrfOf(t, editorGet(t, h, "/device/192.0.2.1/scan"))
		first := postFormCookie(t, h, "/device/192.0.2.1/scan", csrf, url.Values{"csrf": {csrf}})
		if first.StatusCode != http.StatusOK {
			t.Fatalf("first scan %d %s", first.StatusCode, readBody(t, first))
		}
		second := postFormCookie(t, h, "/device/gateway/scan", csrf, url.Values{"csrf": {csrf}})
		body := string(readBody(t, second))
		if second.StatusCode != http.StatusTooManyRequests {
			t.Fatalf("second scan %d %s", second.StatusCode, body)
		}
		if !strings.Contains(body, probe.ErrLimited.Error()) {
			t.Fatalf("rate-limit text missing\n%s", body)
		}
		f.clk.Advance(probe.RateWindow)
		third := postFormCookie(t, h, "/device/192.0.2.1/scan", csrf, url.Values{"csrf": {csrf}})
		if third.StatusCode != http.StatusOK {
			t.Fatalf("scan after window %d %s", third.StatusCode, readBody(t, third))
		}
	})

	t.Run("probe: the scan report is attached to the target IP", func(t *testing.T) {
		f := scanFixture(t)
		h := f.handler(t)
		csrf := csrfOf(t, editorGet(t, h, "/device/gateway/scan"))
		scanned := postFormCookie(t, h, "/device/gateway/scan", csrf, url.Values{"csrf": {csrf}})
		body := string(readBody(t, scanned))
		if scanned.StatusCode != http.StatusOK {
			t.Fatalf("scan %d %s", scanned.StatusCode, body)
		}
		if !strings.Contains(body, "192.0.2.1") || !strings.Contains(body, "reachable") {
			t.Fatalf("scan report missing\n%s", body)
		}
		if strings.Contains(body, "s3cret-scan") {
			t.Fatalf("SNMP community leaked\n%s", body)
		}
		page := mustOK(t, h, "/device/192.0.2.1/scan")
		if !strings.Contains(page, "Last scan") || !strings.Contains(page, "reachable") {
			t.Fatalf("scan view lost the report\n%s", page)
		}
		if !strings.Contains(page, "Device unidentified") {
			t.Fatalf("unmatched scan hid the unidentified state\n%s", page)
		}
		target := mustOK(t, h, "/device/gateway")
		if !strings.Contains(target, `id="last-scan"`) || !strings.Contains(target, "reachable") {
			t.Fatalf("target page lost the report\n%s", target)
		}
		if !strings.Contains(target, "Device unidentified") {
			t.Fatalf("target page hid the unidentified state\n%s", target)
		}
		if strings.Contains(target, "s3cret-scan") {
			t.Fatalf("target page leaked community\n%s", target)
		}
		if strings.Contains(body, "Device-specific checks") || strings.Contains(page, "Device-specific checks") {
			t.Fatalf("unidentified scan rendered device-specific checks\n%s", body)
		}
		if strings.Contains(target, "Device-specific checks") {
			t.Fatalf("unidentified target rendered device-specific checks\n%s", target)
		}
		other := scanFixture(t)
		other.cfg.Targets = append(other.cfg.Targets, config.Target{
			Name: "other", Address: "192.0.2.2", DownAfter: 1, UpAfter: 1,
		})
		oh := other.handler(t)
		if strings.Contains(mustOK(t, oh, "/device/192.0.2.2"), `id="last-scan"`) {
			t.Fatal("unscanned target showed a report")
		}
	})

	t.Run("scan: GET and POST of the target scan URL", func(t *testing.T) {
		f := scanFixture(t)
		h := f.handler(t)
		for _, path := range []string{"/device/192.0.2.1/scan", "/device/gateway/scan"} {
			body := mustOK(t, h, path)
			if !strings.Contains(body, "192.0.2.1") || !strings.Contains(body, `action="/device/192.0.2.1/scan"`) {
				t.Fatalf("%s did not lock the canonical IP\n%s", path, body)
			}
			if strings.Contains(body, `name="host"`) {
				t.Fatalf("%s left the host editable\n%s", path, body)
			}
			if strings.Contains(body, "s3cret-scan") || strings.Contains(body, "monitor") {
				t.Fatalf("%s leaked saved credentials\n%s", path, body)
			}
		}
		page := mustOK(t, h, "/device/192.0.2.1")
		if !strings.Contains(page, `href="/device/192.0.2.1/scan"`) || !strings.Contains(page, ">Scan<") {
			t.Fatalf("target page missing Scan\n%s", page)
		}
		named := mustOK(t, h, "/device/gateway")
		if !strings.Contains(named, `href="/device/192.0.2.1/scan"`) {
			t.Fatalf("name URL missing Scan\n%s", named)
		}
	})

	t.Run("scan: a hostname target opens the scan URL that uses its resolved IP", func(t *testing.T) {
		f := scanFixture(t)
		f.cfg.Targets[0].Address = "snmp.example"
		f.resolve = func(_ context.Context, host string) (string, error) {
			if host == "snmp.example" {
				return "192.0.2.1", nil
			}
			return "", errors.New("no such host")
		}
		h := f.handler(t)
		page := mustOK(t, h, "/device/gateway")
		if !strings.Contains(page, `href="/device/192.0.2.1/scan"`) {
			t.Fatalf("hostname target page missing resolved Scan URL\n%s", page)
		}
		body := mustOK(t, h, "/device/192.0.2.1/scan")
		if !strings.Contains(body, "192.0.2.1") || !strings.Contains(body, `action="/device/192.0.2.1/scan"`) {
			t.Fatalf("resolved IP scan page\n%s", body)
		}
		mustOK(t, h, "/device/192.0.2.1")
	})

	t.Run("scan: a held report stays on the target page after the resolve cache expires", func(t *testing.T) {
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
	})

	t.Run("scan: POST without CSRF is refused", func(t *testing.T) {
		f := scanFixture(t)
		h := f.handler(t)
		csrf := csrfOf(t, editorGet(t, h, "/device/192.0.2.1/scan"))
		res := postFormCookie(t, h, "/device/192.0.2.1/scan", csrf, url.Values{
			"csrf": {"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"},
		})
		if res.StatusCode != http.StatusForbidden {
			t.Fatalf("csrf %d %s", res.StatusCode, readBody(t, res))
		}
		missing := do(t, h, httptest.NewRequest(http.MethodPost, "/device/192.0.2.1/scan", strings.NewReader("")))
		if missing.StatusCode != http.StatusForbidden {
			t.Fatalf("missing csrf %d %s", missing.StatusCode, readBody(t, missing))
		}
	})

	t.Run("scan: unknown target is 404", func(t *testing.T) {
		f := scanFixture(t)
		h := f.handler(t)
		if code, body := get(t, h, "/device/missing/scan"); code != http.StatusNotFound {
			t.Fatalf("unknown %d %s", code, body)
		}
	})

	t.Run("scan: host and Starlink pages have no scan entry", func(t *testing.T) {
		f := scanFixture(t)
		h := f.handler(t)
		host := mustOK(t, h, "/device/host")
		if strings.Contains(host, ">Scan<") || strings.Contains(host, "/scan") {
			t.Fatalf("host page offered scan\n%s", host)
		}
		if code, body := get(t, h, "/device/host/scan"); code != http.StatusNotFound {
			t.Fatalf("host scan %d %s", code, body)
		}
		dish := mustOK(t, h, "/device/dish")
		if strings.Contains(dish, ">Scan<") || strings.Contains(dish, "/device/dish/scan") {
			t.Fatalf("starlink page offered scan\n%s", dish)
		}
		if code, body := get(t, h, "/device/dish/scan"); code != http.StatusNotFound {
			t.Fatalf("starlink scan %d %s", code, body)
		}
	})

	t.Run("scan: existing /probe still probes an arbitrary address", func(t *testing.T) {
		f := scanFixture(t)
		h := f.handler(t)
		page := mustOK(t, h, "/probe")
		if !strings.Contains(page, `name="host"`) || !strings.Contains(page, `action="/probe"`) {
			t.Fatalf("probe form changed\n%s", page)
		}
		csrf := csrfOf(t, editorGet(t, h, "/probe"))
		probed := postFormCookie(t, h, "/probe", csrf, url.Values{"csrf": {csrf}, "host": {"192.0.2.99"}})
		body := string(readBody(t, probed))
		if probed.StatusCode != http.StatusOK || !strings.Contains(body, "Ping 192.0.2.99") {
			t.Fatalf("adhoc probe %d %s", probed.StatusCode, body)
		}
	})

	t.Run("scan: identified vendor, model, and type are shown", func(t *testing.T) {
		f := scanFixture(t)
		f.transport = &fake.Transport{
			Burst: parse.Burst{Reachable: true, Avg: 4},
			UDP:   map[int]bool{161: true},
			Agent: probe.SNMPFacts{
				SysDescr:    "Cisco IOS Software, C2960 Software (C2960-LANBASEK9-M), Version 15.0(2)SE11",
				SysObjectID: "1.3.6.1.4.1.9.1.516",
				Interfaces:  []string{"eth0"},
				Port:        161, Version: config.SNMPV2c, Community: "s3cret-scan",
			},
		}
		h := f.handler(t)
		csrf := csrfOf(t, editorGet(t, h, "/device/192.0.2.1/scan"))
		scanned := postFormCookie(t, h, "/device/192.0.2.1/scan", csrf, url.Values{"csrf": {csrf}})
		body := string(readBody(t, scanned))
		if scanned.StatusCode != http.StatusOK {
			t.Fatalf("scan %d %s", scanned.StatusCode, body)
		}
		for _, part := range []string{"Vendor Cisco", "Model C2960", "Type switch"} {
			if !strings.Contains(body, part) {
				t.Fatalf("scan missing %q\n%s", part, body)
			}
		}
		target := mustOK(t, h, "/device/192.0.2.1")
		for _, part := range []string{"Vendor Cisco", "Model C2960", "Type switch"} {
			if !strings.Contains(target, part) {
				t.Fatalf("target missing %q\n%s", part, target)
			}
		}
	})

	t.Run("scan: device-specific checks render without leaking secrets", func(t *testing.T) {
		f := scanFixture(t)
		f.transport = &fake.Transport{
			Burst: parse.Burst{Reachable: true, Avg: 4},
			UDP:   map[int]bool{161: true},
			Agent: probe.SNMPFacts{
				SysDescr:    "Cisco IOS Software, C2960 Software (C2960-LANBASEK9-M), Version 15.0(2)SE11",
				SysObjectID: "1.3.6.1.4.1.9.1.516",
				Interfaces:  []string{"eth0"},
				Port:        161, Version: config.SNMPV2c, Community: "s3cret-scan",
			},
			OIDs: map[string]probe.SNMPValue{
				"1.3.6.1.2.1.1.3.0":               {Uint: 360000, OK: true},
				"1.3.6.1.4.1.9.9.109.1.1.1.1.8.1": {Uint: 9, OK: true},
				"1.3.6.1.2.1.47.1.1.1.1.13.1":     {Text: "C2960", OK: true, IsText: true},
			},
		}
		h := f.handler(t)
		csrf := csrfOf(t, editorGet(t, h, "/device/192.0.2.1/scan"))
		scanned := postFormCookie(t, h, "/device/192.0.2.1/scan", csrf, url.Values{"csrf": {csrf}})
		body := string(readBody(t, scanned))
		if scanned.StatusCode != http.StatusOK {
			t.Fatalf("scan %d %s", scanned.StatusCode, body)
		}
		for _, part := range []string{"Device-specific checks", "cisco", "cpu5min", "C2960"} {
			if !strings.Contains(body, part) {
				t.Fatalf("scan missing %q\n%s", part, body)
			}
		}
		if strings.Contains(body, "s3cret-scan") {
			t.Fatalf("scan leaked community\n%s", body)
		}
		target := mustOK(t, h, "/device/192.0.2.1")
		if !strings.Contains(target, "Device-specific checks") || !strings.Contains(target, "cisco") {
			t.Fatalf("target missing device checks\n%s", target)
		}
		if strings.Contains(target, "s3cret-scan") {
			t.Fatalf("target page leaked community\n%s", target)
		}
	})

	t.Run("scan: POST records interface bandwidth and error samples for the canonical IP", func(t *testing.T) {
		f := scanFixture(t)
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
		if !strings.Contains(body, "snmp-rates") || !strings.Contains(body, "GigabitEthernet1/0/1") {
			t.Fatalf("scan missing interface samples\n%s", body)
		}
		if strings.Contains(body, "s3cret-scan") {
			t.Fatalf("scan leaked community\n%s", body)
		}
		series := snmp.Series(model.MetricIfInOctets, "192.0.2.1", "GigabitEthernet1/0/1")
		got, err := f.store.QuerySamples(context.Background(), series, f.now.Add(-time.Minute), f.now.Add(time.Minute))
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != 1 || got[0].Value != 2000 {
			t.Fatalf("stored inbound %+v", got)
		}
		errSeries := snmp.Series(model.MetricIfOutErrors, "192.0.2.1", "eth0")
		errs, err := f.store.QuerySamples(context.Background(), errSeries, f.now.Add(-time.Minute), f.now.Add(time.Minute))
		if err != nil || len(errs) != 1 || errs[0].Value != 2 {
			t.Fatalf("stored errors %+v err=%v", errs, err)
		}
		named := snmp.Series(model.MetricIfInOctets, "gateway", "GigabitEthernet1/0/1")
		wrong, err := f.store.QuerySamples(context.Background(), named, f.now.Add(-time.Minute), f.now.Add(time.Minute))
		if err != nil {
			t.Fatal(err)
		}
		if len(wrong) != 0 {
			t.Fatalf("series keyed by config name %+v", wrong)
		}
	})

	t.Run("scan: a hostname target still samples SNMP on the saved port", func(t *testing.T) {
		f := scanFixture(t)
		f.cfg.Targets[0].Address = "snmp"
		f.cfg.Targets[0].SNMP.Port = 1161
		f.resolve = func(_ context.Context, host string) (string, error) {
			if host == "snmp" {
				return "192.0.2.1", nil
			}
			return "", errors.New("no such host")
		}
		f.transport = &fake.Transport{
			Burst: parse.Burst{Reachable: true, Avg: 4},
			Agent: probe.SNMPFacts{
				SysDescr: "lab switch", Interfaces: []string{"lo"}, Indexes: []int{1},
				Port: 1161, Version: config.SNMPV2c, Community: "s3cret-scan",
			},
			CounterSnaps: [][]snmp.IfaceCounters{
				{{Name: "lo", Index: 1, InOctets: 1000, OutOctets: 2000, InWidth: 64, OutWidth: 64, InErrors: 1, OutErrors: 2, HasIn: true, HasOut: true, HasInErr: true, HasOutErr: true}},
				{{Name: "lo", Index: 1, InOctets: 2500, OutOctets: 4000, InWidth: 64, OutWidth: 64, InErrors: 3, OutErrors: 4, HasIn: true, HasOut: true, HasInErr: true, HasOutErr: true}},
			},
		}
		h := f.handler(t)
		csrf := csrfOf(t, editorGet(t, h, "/device/gateway/scan"))
		scanned := postFormCookie(t, h, "/device/gateway/scan", csrf, url.Values{"csrf": {csrf}})
		body := string(readBody(t, scanned))
		if scanned.StatusCode != http.StatusOK {
			t.Fatalf("scan %d %s", scanned.StatusCode, body)
		}
		if strings.Contains(body, "<td>snmp</td><td>port closed</td>") || !strings.Contains(body, "snmp-rates") || !strings.Contains(body, "interfaces:") {
			t.Fatalf("hostname target missed saved SNMP port\n%s", body)
		}
		tr := f.transport.(*fake.Transport)
		if len(tr.SNMPPorts) == 0 || tr.SNMPPorts[0] != 1161 {
			t.Fatalf("scan snmp ports %v, want 1161", tr.SNMPPorts)
		}
		series := snmp.Series(model.MetricIfInOctets, "192.0.2.1", "lo")
		got, err := f.store.QuerySamples(context.Background(), series, f.now.Add(-time.Minute), f.now.Add(time.Minute))
		if err != nil || len(got) != 1 || got[0].Value != 1500 {
			t.Fatalf("stored %+v err=%v", got, err)
		}
	})

	t.Run("scan: SNMP absent or failed does not break the scan or write samples", func(t *testing.T) {
		f := scanFixture(t)
		f.transport = &fake.Transport{
			Burst: parse.Burst{Reachable: true, Avg: 4},
		}
		h := f.handler(t)
		csrf := csrfOf(t, editorGet(t, h, "/device/192.0.2.1/scan"))
		scanned := postFormCookie(t, h, "/device/192.0.2.1/scan", csrf, url.Values{"csrf": {csrf}})
		body := string(readBody(t, scanned))
		if scanned.StatusCode != http.StatusOK || !strings.Contains(body, "reachable") {
			t.Fatalf("scan without SNMP %d %s", scanned.StatusCode, body)
		}
		series := snmp.Series(model.MetricIfInOctets, "192.0.2.1", "eth0")
		got, err := f.store.QuerySamples(context.Background(), series, time.Time{}, time.Time{})
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != 0 {
			t.Fatalf("absent SNMP wrote %+v", got)
		}

		failed := scanFixture(t)
		failed.transport = &fake.Transport{
			Burst:    parse.Burst{Reachable: true, Avg: 4},
			UDP:      map[int]bool{161: true},
			AgentErr: errors.New("snmp: timeout"),
		}
		fh := failed.handler(t)
		csrf = csrfOf(t, editorGet(t, fh, "/device/192.0.2.1/scan"))
		scanned = postFormCookie(t, fh, "/device/192.0.2.1/scan", csrf, url.Values{"csrf": {csrf}})
		body = string(readBody(t, scanned))
		if scanned.StatusCode != http.StatusOK || !strings.Contains(body, "reachable") {
			t.Fatalf("scan with SNMP failure %d %s", scanned.StatusCode, body)
		}
		got, err = failed.store.QuerySamples(context.Background(), series, time.Time{}, time.Time{})
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != 0 {
			t.Fatalf("failed SNMP wrote %+v", got)
		}
	})

	t.Run("scan: ad-hoc /probe does not write interface samples", func(t *testing.T) {
		f := scanFixture(t)
		f.transport = &fake.Transport{
			Burst: parse.Burst{Reachable: true, Avg: 4},
			UDP:   map[int]bool{161: true},
			Agent: probe.SNMPFacts{
				SysDescr: "lab switch", Interfaces: []string{"eth0"}, Indexes: []int{1},
				Port: 161, Version: config.SNMPV2c, Community: "s3cret-scan",
			},
			CounterSnaps: [][]snmp.IfaceCounters{
				{{Name: "eth0", Index: 1, InOctets: 1000, OutOctets: 2000, InWidth: 64, OutWidth: 64, HasIn: true, HasOut: true, HasInErr: true, HasOutErr: true}},
				{{Name: "eth0", Index: 1, InOctets: 3000, OutOctets: 4000, InWidth: 64, OutWidth: 64, HasIn: true, HasOut: true, HasInErr: true, HasOutErr: true}},
			},
		}
		h := f.handler(t)
		csrf := csrfOf(t, editorGet(t, h, "/probe"))
		probed := postFormCookie(t, h, "/probe", csrf, url.Values{"csrf": {csrf}, "host": {"192.0.2.1"}})
		if probed.StatusCode != http.StatusOK {
			t.Fatalf("probe %d %s", probed.StatusCode, readBody(t, probed))
		}
		series := snmp.Series(model.MetricIfInOctets, "192.0.2.1", "eth0")
		got, err := f.store.QuerySamples(context.Background(), series, time.Time{}, time.Time{})
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != 0 {
			t.Fatalf("adhoc probe wrote %+v", got)
		}
	})

	t.Run("scan: a target scan uses the saved SSH port", func(t *testing.T) {
		f := scanFixture(t)
		h := f.handler(t)
		csrf := csrfOf(t, editorGet(t, h, "/device/192.0.2.1/scan"))
		scanned := postFormCookie(t, h, "/device/192.0.2.1/scan", csrf, url.Values{"csrf": {csrf}})
		body := string(readBody(t, scanned))
		if scanned.StatusCode != http.StatusOK {
			t.Fatalf("scan %d %s", scanned.StatusCode, body)
		}
		if !strings.Contains(body, "SSH-2.0-OpenSSH_9.0") {
			t.Fatalf("saved SSH port was not used\n%s", body)
		}
	})
}

func TestTargetScanApply(t *testing.T) {
	t.Run("scan: POST apply without CSRF is refused", func(t *testing.T) {
		h, path := scanApplyHandler(t, pingOnlyTarget(), snmpHTTPTransport())
		csrf := csrfOf(t, editorGet(t, h, "/device/192.0.2.1/scan"))
		scanned := postFormCookie(t, h, "/device/192.0.2.1/scan", csrf, url.Values{"csrf": {csrf}})
		if scanned.StatusCode != http.StatusOK {
			t.Fatalf("scan %d %s", scanned.StatusCode, readBody(t, scanned))
		}
		res := postFormCookie(t, h, "/device/192.0.2.1/scan/apply", csrf, url.Values{
			"csrf": {"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}, "suggestion": {"snmp"},
		})
		if res.StatusCode != http.StatusForbidden {
			t.Fatalf("csrf %d %s", res.StatusCode, readBody(t, res))
		}
		missing := do(t, h, httptest.NewRequest(http.MethodPost, "/device/192.0.2.1/scan/apply", strings.NewReader("suggestion=snmp")))
		if missing.StatusCode != http.StatusForbidden {
			t.Fatalf("missing csrf %d %s", missing.StatusCode, readBody(t, missing))
		}
		got := mustConfig(t, readFile(t, path))
		if got.Targets[0].SNMP != nil {
			t.Fatalf("csrf failure wrote config %+v", got.Targets[0])
		}
	})

	t.Run("scan: applying checked SNMP and HTTP saves onto the single IP entry", func(t *testing.T) {
		cfg := pingOnlyTarget()
		cfg.Targets[0].DependsOn = "192.0.2.9"
		cfg.Targets[0].Latency = &config.Threshold{Warn: 12, Critical: 24}
		cfg.Targets = append(cfg.Targets, config.Target{Name: "upstream", Address: "192.0.2.9"})
		h, path := scanApplyHandler(t, cfg, snmpHTTPTransport())
		csrf := csrfOf(t, editorGet(t, h, "/device/gateway/scan"))
		scanned := postFormCookie(t, h, "/device/gateway/scan", csrf, url.Values{"csrf": {csrf}})
		body := string(readBody(t, scanned))
		if scanned.StatusCode != http.StatusOK {
			t.Fatalf("scan %d %s", scanned.StatusCode, body)
		}
		if !strings.Contains(body, `action="/device/192.0.2.1/scan/apply"`) || !strings.Contains(body, `name="suggestion"`) {
			t.Fatalf("apply form missing\n%s", body)
		}
		if strings.Contains(body, "s3cret-scan") {
			t.Fatalf("scan leaked community\n%s", body)
		}
		saved := postFormCookie(t, h, "/device/gateway/scan/apply", csrf, url.Values{
			"csrf": {csrf}, "suggestion": {"snmp", "http-http"},
		})
		savedBody := string(readBody(t, saved))
		if saved.StatusCode != http.StatusOK || !strings.Contains(savedBody, "Saved.") {
			t.Fatalf("apply %d %s", saved.StatusCode, savedBody)
		}
		if strings.Contains(savedBody, "s3cret-scan") {
			t.Fatalf("apply leaked community\n%s", savedBody)
		}
		raw := readFile(t, path)
		if !bytes.Contains(raw, []byte("\n  \"")) || raw[len(raw)-1] != '\n' {
			t.Fatalf("saved file is not pretty JSON\n%s", raw)
		}
		got := mustConfig(t, raw)
		if err := got.Validate(); err != nil {
			t.Fatal(err)
		}
		if len(got.Targets) != 2 {
			t.Fatalf("targets %+v", got.Targets)
		}
		entry := got.Targets[0]
		if entry.Name != "gateway" || entry.Address != "192.0.2.1" || entry.DependsOn != "192.0.2.9" {
			t.Fatalf("entry %+v", entry)
		}
		if entry.Latency == nil || entry.Latency.Warn != 12 {
			t.Fatalf("latency %+v", entry.Latency)
		}
		if entry.SNMP == nil || entry.SNMP.Community != "s3cret-scan" || len(entry.SNMP.Interfaces) != 1 {
			t.Fatalf("snmp %+v", entry.SNMP)
		}
		if len(entry.Checks) != 1 || entry.Checks[0].Kind != config.KindHTTP || entry.Checks[0].URL != "http://192.0.2.1/" {
			t.Fatalf("checks %+v", entry.Checks)
		}
		again, err := config.Marshal(got)
		if err != nil {
			t.Fatal(err)
		}
		loaded, err := config.Unmarshal(again)
		if err != nil {
			t.Fatal(err)
		}
		round, err := config.Marshal(loaded)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(again, round) {
			t.Fatalf("pretty JSON round trip changed")
		}
	})

	t.Run("scan: applying checked SSH saves onto the single IP entry", func(t *testing.T) {
		h, path, pin := scanApplySSHHandler(t)
		csrf := csrfOf(t, editorGet(t, h, "/device/192.0.2.1/scan"))
		scanned := postFormCookie(t, h, "/device/192.0.2.1/scan", csrf, url.Values{"csrf": {csrf}, "hostKey": {pin}})
		body := string(readBody(t, scanned))
		if scanned.StatusCode != http.StatusOK {
			t.Fatalf("scan %d %s", scanned.StatusCode, body)
		}
		saved := postFormCookie(t, h, "/device/192.0.2.1/scan/apply", csrf, url.Values{
			"csrf": {csrf}, "suggestion": {"ssh"},
		})
		if saved.StatusCode != http.StatusOK {
			t.Fatalf("apply %d %s", saved.StatusCode, readBody(t, saved))
		}
		got := mustConfig(t, readFile(t, path))
		if len(got.Targets) != 1 || got.Targets[0].SSH == nil || got.Targets[0].SSH.User != "barnacle" {
			t.Fatalf("ssh %+v", got.Targets)
		}
		if got.Targets[0].SSH.HostKey == "" {
			t.Fatal("host key pin missing")
		}
	})

	t.Run("scan: a blocked suggestion is rejected", func(t *testing.T) {
		h, path := scanApplyHandler(t, pingOnlyTarget(), &fake.Transport{
			Burst: parse.Burst{Reachable: true, Avg: 4},
			TCP:   map[int]bool{22: true},
			Ident: "SSH-2.0-OpenSSH_9.0",
		})
		csrf := csrfOf(t, editorGet(t, h, "/device/192.0.2.1/scan"))
		scanned := postFormCookie(t, h, "/device/192.0.2.1/scan", csrf, url.Values{"csrf": {csrf}})
		body := string(readBody(t, scanned))
		if scanned.StatusCode != http.StatusOK || !strings.Contains(body, "add an SSH key") {
			t.Fatalf("blocked scan %d %s", scanned.StatusCode, body)
		}
		saved := postFormCookie(t, h, "/device/192.0.2.1/scan/apply", csrf, url.Values{
			"csrf": {csrf}, "suggestion": {"ssh"},
		})
		if saved.StatusCode == http.StatusOK {
			t.Fatal("blocked SSH was saved")
		}
		got := mustConfig(t, readFile(t, path))
		if got.Targets[0].SSH != nil {
			t.Fatalf("blocked SSH wrote %+v", got.Targets[0].SSH)
		}
	})

	t.Run("scan: apply without a held report is refused", func(t *testing.T) {
		h, path := scanApplyHandler(t, pingOnlyTarget(), snmpHTTPTransport())
		csrf := csrfOf(t, editorGet(t, h, "/device/192.0.2.1/scan"))
		saved := postFormCookie(t, h, "/device/192.0.2.1/scan/apply", csrf, url.Values{
			"csrf": {csrf}, "suggestion": {"ping"},
		})
		if saved.StatusCode == http.StatusOK {
			t.Fatal("apply without a scan succeeded")
		}
		got := mustConfig(t, readFile(t, path))
		if got.Targets[0].SNMP != nil {
			t.Fatalf("config changed %+v", got.Targets[0])
		}
	})
}

func pingOnlyTarget() config.Config {
	cfg := config.Default()
	cfg.Timezone = "UTC"
	cfg.Targets = []config.Target{{
		Name: "gateway", Address: "192.0.2.1", DownAfter: 1, UpAfter: 1,
	}}
	return cfg
}

func snmpHTTPTransport() *fake.Transport {
	return &fake.Transport{
		Burst: parse.Burst{Reachable: true, Avg: 4},
		TCP:   map[int]bool{80: true},
		UDP:   map[int]bool{161: true},
		Agent: probe.SNMPFacts{
			SysDescr: "lab switch", Interfaces: []string{"eth0"},
			Port: 161, Version: config.SNMPV2c, Community: "s3cret-scan",
		},
		Pages: map[string]probe.HTTPFacts{
			"http://192.0.2.1/": {Status: 200, Server: "lab"},
		},
	}
}

func scanApplyHandler(t *testing.T, cfg config.Config, tr probe.Transport) (http.Handler, string) {
	t.Helper()
	return editorHandlerOpt(t, cfg, nil, tr)
}

func scanApplySSHHandler(t *testing.T) (http.Handler, string, string) {
	t.Helper()
	mat, err := keystore.Generate("pi")
	if err != nil {
		t.Fatal(err)
	}
	keys := mem.New()
	if err := keys.Put("pi", mat.PrivatePEM); err != nil {
		t.Fatal(err)
	}
	_, hostPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	host, err := gossh.NewSignerFromKey(hostPriv)
	if err != nil {
		t.Fatal(err)
	}
	cfg := pingOnlyTarget()
	cfg.KeyStore.Keys = []config.KeyRef{{ID: "pi"}}
	path := filepath.Join(t.TempDir(), "config.json")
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
		Runner:    &sshfake.Runner{Key: host.PublicKey(), Out: scanLinuxOut(t)},
		Transport: &fake.Transport{TCP: map[int]bool{22: true}, Ident: "SSH-2.0-OpenSSH_9.0"},
	})
	if err != nil {
		t.Fatal(err)
	}
	return srv.Handler(), path, gossh.FingerprintSHA256(host.PublicKey())
}

func scanLinuxOut(t *testing.T) map[string][]byte {
	t.Helper()
	sections, err := ssh.PollSections(ssh.ProfileLinux)
	if err != nil {
		t.Fatal(err)
	}
	osCmd, err := ssh.OSCommand(ssh.ProfileLinux)
	if err != nil {
		t.Fatal(err)
	}
	root, err := ssh.RootCommand(ssh.ProfileLinux)
	if err != nil {
		t.Fatal(err)
	}
	bodies := map[string][]byte{
		"loadavg": []byte("0.1 0.2 0.3 1/2 3\n"),
		"stat":    []byte("cpu  1 0 1 10 0 0 0 0\n"),
		"meminfo": []byte("MemTotal: 1000 kB\nMemAvailable: 400 kB\n"),
		"netdev":  []byte("eth0: 1 0 0 0 0 0 0 0 1 0 0 0 0 0 0 0\n"),
		"df":      []byte("Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/sda1 100 40 50 45% /\n"),
	}
	out := map[string][]byte{osCmd: []byte("Linux\n"), root: []byte("1000\n")}
	for _, section := range sections {
		out[section.Command] = bodies[section.Name]
	}
	return out
}
