// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package web

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/model"
	"github.com/seanmcadam/barnacle/internal/testutil"
)

func TestDetailAndReport(t *testing.T) {
	now := time.Date(2026, 12, 10, 18, 0, 0, 0, time.UTC)
	start := time.Date(2026, 12, 10, 16, 0, 0, 0, time.UTC)
	end := time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)
	f := newFixture(t, now)
	f.target("router", "192.0.2.10")
	f.sample(t, "router", now, 0)
	f.outage(t, model.Outage{Target: "router", Start: start, End: end})
	h := f.handler(t)

	t.Run("detail: the outage list shows start, end, and duration", func(t *testing.T) {
		body := mustOK(t, h, "/device/router")
		for _, part := range []string{
			"start",
			"end",
			"duration",
			"2026 12 10 (Thu) 16:00:00",
			"2026 12 10 (Thu) 17:00:00",
			"1h0m0s",
			"Downtime",
			"day 23/24",
		} {
			if !strings.Contains(body, part) {
				t.Fatalf("missing %q\n%s", part, body)
			}
		}
		testutil.Golden(t, filepath.Join("testdata", "detail.html"), []byte(stableCSRF(body)))
		if code, page := get(t, h, "/device/missing"); code != http.StatusNotFound {
			t.Fatalf("missing device %d %s", code, page)
		}
	})

	t.Run("report: a day with a one-hour outage reports 23/24 uptime", func(t *testing.T) {
		body := mustOK(t, h, "/report")
		if !strings.Contains(body, "23/24 uptime") || !strings.Contains(body, "Uptime") {
			t.Fatalf("report\n%s", body)
		}
		if !strings.Contains(body, "2026 12 10 (Thu) 16:00:00") || !strings.Contains(body, "1h0m0s") {
			t.Fatal("report outage list")
		}
		testutil.Golden(t, filepath.Join("testdata", "report.html"), []byte(body))

		code, page := get(t, h, "/report?from=not-a-time&to=also")
		if code != http.StatusBadRequest {
			t.Fatalf("bad range %d %s", code, page)
		}
		body = mustOK(t, h, "/report?from=2026-12-10T16:00:00Z&to=2026-12-10T18:00:00Z")
		if !strings.Contains(body, "1/2") {
			t.Fatalf("custom range\n%s", body)
		}
	})
}

func TestCheckDetailSections(t *testing.T) {
	now := time.Date(2026, 12, 10, 18, 0, 0, 0, time.UTC)
	f := newFixture(t, now)
	f.cfg.SetCheck(config.Check{Name: "resolver", Kind: config.KindDNS, Server: "192.0.2.53", Query: "example.test", Type: "A", Timeout: "5s"})
	f.cfg.SetCheck(config.Check{Name: "wiki", Kind: config.KindHTTP, URL: "https://192.0.2.80/", Timeout: "5s", Status: []int{200}})
	f.cfg.Host.Enabled = true
	err := f.store.AppendSamples(context.Background(), []model.Sample{
		{Series: model.Series{Name: model.MetricDNSLookup, Labels: []model.Label{{Name: model.LabelTarget, Value: "192.0.2.53"}, {Name: model.LabelCheck, Value: "resolver"}}}, Time: now, Value: 4.5},
		{Series: model.Series{Name: model.MetricDNSOK, Labels: []model.Label{{Name: model.LabelTarget, Value: "192.0.2.53"}, {Name: model.LabelCheck, Value: "resolver"}}}, Time: now, Value: 1},
		{Series: model.Series{Name: model.MetricProbeFail, Labels: []model.Label{{Name: model.LabelTarget, Value: "192.0.2.53"}, {Name: model.LabelCheck, Value: "resolver"}}}, Time: now, Value: 0},
		{Series: model.Series{Name: model.MetricHTTPTotal, Labels: []model.Label{{Name: model.LabelTarget, Value: "192.0.2.80"}, {Name: model.LabelCheck, Value: "wiki"}}}, Time: now, Value: 12.5},
		{Series: model.Series{Name: model.MetricHTTPStatus, Labels: []model.Label{{Name: model.LabelTarget, Value: "192.0.2.80"}, {Name: model.LabelCheck, Value: "wiki"}}}, Time: now, Value: 200},
		{Series: model.Series{Name: model.MetricHTTPOK, Labels: []model.Label{{Name: model.LabelTarget, Value: "192.0.2.80"}, {Name: model.LabelCheck, Value: "wiki"}}}, Time: now, Value: 1},
		{Series: model.Series{Name: model.MetricHTTPCertDays, Labels: []model.Label{{Name: model.LabelTarget, Value: "192.0.2.80"}, {Name: model.LabelCheck, Value: "wiki"}}}, Time: now, Value: 30},
		{Series: model.Series{Name: model.MetricHTTPCertValid, Labels: []model.Label{{Name: model.LabelTarget, Value: "192.0.2.80"}, {Name: model.LabelCheck, Value: "wiki"}}}, Time: now, Value: 1},
		{Series: model.Series{Name: model.MetricHostCPU, Labels: []model.Label{{Name: model.LabelTarget, Value: "127.0.0.1"}}}, Time: now, Value: 4},
		{Series: model.Series{Name: model.MetricHostTemp, Labels: []model.Label{{Name: model.LabelTarget, Value: "127.0.0.1"}, {Name: model.LabelZone, Value: "cpu-thermal"}}}, Time: now, Value: 47.5},
		{Series: model.Series{Name: model.MetricHostMemTotal, Labels: []model.Label{{Name: model.LabelTarget, Value: "127.0.0.1"}}}, Time: now, Value: 16777216},
	})
	if err != nil {
		t.Fatal(err)
	}
	h := f.handler(t)
	dnsPage := mustOK(t, h, "/device/resolver")
	for _, part := range []string{`id="section-check-resolver"`, "lookup ms", "4.5", ">pass<"} {
		if !strings.Contains(dnsPage, part) {
			t.Fatalf("dns detail missing %q\n%s", part, dnsPage)
		}
	}
	if strings.Contains(dnsPage, `id="section-ping"`) {
		t.Fatalf("check-only page showed ping\n%s", dnsPage)
	}
	httpPage := mustOK(t, h, "/device/wiki")
	for _, part := range []string{`id="section-check-wiki"`, "total ms", "12.5", "status", "200", "certificate days", "30", ">valid<"} {
		if !strings.Contains(httpPage, part) {
			t.Fatalf("http detail missing %q\n%s", part, httpPage)
		}
	}
	hostPage := mustOK(t, h, "/device/host")
	for _, part := range []string{`id="metrics-Host"`, "cpu percent", ">4<", "temperature celsius cpu-thermal", "47.5", "memory total bytes"} {
		if !strings.Contains(hostPage, part) {
			t.Fatalf("host detail missing %q\n%s", part, hostPage)
		}
	}
}

func TestDeviceCollectorMetrics(t *testing.T) {
	now := time.Date(2026, 12, 10, 18, 0, 0, 0, time.UTC)
	f := newFixture(t, now)
	f.cfg.Targets = []config.Target{{
		Name: "router", Address: "192.0.2.10", Display: config.DisplayGraph,
		DownAfter: 1, UpAfter: 1,
		SNMP: &config.SNMP{Interfaces: []config.Interface{{Name: "eth0"}}},
		SSH:  &config.SSH{User: "monitor", SMART: &config.SMART{Enabled: true}},
	}}
	f.sample(t, "router", now, 0)
	err := f.store.AppendSamples(context.Background(), []model.Sample{
		{Series: model.Series{Name: model.MetricLoad1, Labels: []model.Label{{Name: model.LabelTarget, Value: "192.0.2.10"}}}, Time: now, Value: 1.25},
		{Series: model.Series{Name: model.MetricCPUPercent, Labels: []model.Label{{Name: model.LabelTarget, Value: "192.0.2.10"}}}, Time: now, Value: 37},
		{Series: model.Series{Name: model.MetricMemUsedBytes, Labels: []model.Label{{Name: model.LabelTarget, Value: "192.0.2.10"}}}, Time: now, Value: 4096},
		{Series: model.Series{Name: model.MetricIfInOctets, Labels: []model.Label{{Name: model.LabelTarget, Value: "192.0.2.10"}, {Name: model.LabelInterface, Value: "eth0"}}}, Time: now, Value: 2048},
		{Series: model.Series{Name: model.MetricSmartTemperatureC, Labels: []model.Label{{Name: model.LabelTarget, Value: "192.0.2.10"}, {Name: model.LabelDisk, Value: "sda"}}}, Time: now, Value: 41},
		{Series: model.Series{Name: model.MetricSmartHealthOK, Labels: []model.Label{{Name: model.LabelTarget, Value: "192.0.2.10"}, {Name: model.LabelDisk, Value: "sda"}}}, Time: now, Value: 1},
		{Series: model.Series{Name: model.MetricHostCPU, Labels: []model.Label{{Name: model.LabelTarget, Value: "192.0.2.10"}}}, Time: now, Value: 12},
	})
	if err != nil {
		t.Fatal(err)
	}
	body := mustOK(t, f.handler(t), "/device/router")
	for _, part := range []string{
		`<p class="mode">Graph</p>`,
		`id="section-ssh"`, "load 1m", "1.25", "cpu percent", ">37<", "memory used bytes", "4096",
		`id="section-snmp"`, "in octets/s eth0", "2048",
		`id="section-smart"`, "smart temperature celsius sda", "41", ">pass<",
		`id="section-ping"`,
	} {
		if !strings.Contains(body, part) {
			t.Fatalf("missing %q\n%s", part, body)
		}
	}
	if strings.Contains(body, `<p class="mode">Status</p>`) {
		t.Fatalf("detail hardcoded Status\n%s", body)
	}
	if strings.Contains(body, `id="section-host"`) || strings.Contains(body, ">12<") {
		t.Fatalf("unconfigured host series leaked onto the target page\n%s", body)
	}
}

func TestDetailReadsCanonicalIP(t *testing.T) {
	now := time.Date(2026, 12, 10, 18, 0, 0, 0, time.UTC)
	f := newFixture(t, now)
	f.target("router", "::ffff:192.0.2.10")
	f.sample(t, "router", now, 0)
	f.outage(t, model.Outage{Target: "router", Start: now.Add(-time.Hour), End: now.Add(-30 * time.Minute)})
	err := f.store.AppendSamples(context.Background(), []model.Sample{{
		Series: model.Series{Name: model.MetricPingRTTAvg, Labels: []model.Label{{Name: model.LabelTarget, Value: "router"}}},
		Time:   now,
		Value:  999,
	}, {
		Series: model.Series{Name: model.MetricPingRTTAvg, Labels: []model.Label{{Name: model.LabelTarget, Value: "192.0.2.10"}}},
		Time:   now,
		Value:  3.5,
	}})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.store.PutOutage(context.Background(), model.Outage{Target: "router", Start: now.Add(-2 * time.Hour)}); err != nil {
		t.Fatal(err)
	}
	body := mustOK(t, f.handler(t), "/device/router")
	page := stableCSRF(body)
	if !strings.Contains(page, "3.5") || strings.Contains(page, "999") {
		t.Fatalf("detail did not read the canonical IP\n%s", body)
	}
	if strings.Contains(body, ">open<") {
		t.Fatalf("name-keyed outage leaked onto the detail page\n%s", body)
	}
	if !strings.Contains(body, "30m0s") {
		t.Fatalf("canonical outage missing\n%s", body)
	}
}

func TestOpenOutage(t *testing.T) {
	now := time.Date(2026, 12, 10, 18, 0, 0, 0, time.UTC)
	f := newFixture(t, now)
	f.target("cam", "192.0.2.12")
	f.sample(t, "cam", now, 1)
	f.outage(t, model.Outage{Target: "cam", Start: now.Add(-time.Hour)})
	body := mustOK(t, f.handler(t), "/device/cam")
	row := between(body, "<tbody>", "</tbody>")
	if !strings.Contains(row, ">open<") || !strings.Contains(row, ">1h<") {
		t.Fatalf("open outage %s", row)
	}
}

func TestStoreError(t *testing.T) {
	f := newFixture(t, wireNow())
	f.target("router", "192.0.2.10")
	h := f.handler(t)
	if err := f.store.Close(); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/", "/device/router", "/report", "/status"} {
		code, body := get(t, h, path)
		if code != http.StatusInternalServerError {
			t.Fatalf("%s: %d\n%s", path, code, body)
		}
	}
}

func TestFormatFor(t *testing.T) {
	cases := []struct {
		d    time.Duration
		want string
	}{
		{d: -time.Second, want: "0s"},
		{d: 45 * time.Second, want: "45s"},
		{d: time.Minute + 30*time.Second, want: "1m30s"},
		{d: time.Hour + 30*time.Minute, want: "1h30m"},
	}
	for _, tc := range cases {
		if got := formatFor(tc.d); got != tc.want {
			t.Fatalf("formatFor(%s) = %s, want %s", tc.d, got, tc.want)
		}
	}
}

func TestFavicon(t *testing.T) {
	f := newFixture(t, wireNow())
	code, body := get(t, f.handler(t), "/favicon.ico")
	if code != http.StatusNoContent || body != "" {
		t.Fatalf("favicon %d %q", code, body)
	}
}

func TestUptimeMath(t *testing.T) {
	loc := time.UTC
	now := time.Date(2026, 12, 10, 18, 0, 0, 0, loc)
	start := time.Date(2026, 12, 10, 16, 0, 0, 0, loc)
	end := time.Date(2026, 12, 10, 17, 0, 0, 0, loc)
	outages := []model.Outage{{Target: "router", Start: start, End: end}}
	dayStart, dayEnd := dayWindow(now, loc)
	if got := uptimeText(dayEnd.Sub(dayStart), downtime(outages, dayStart, dayEnd, now)); got != "23/24" {
		t.Fatalf("day %s", got)
	}
	// An outage that crosses midnight counts only the part inside the day.
	cross := []model.Outage{{
		Target: "router",
		Start:  time.Date(2026, 12, 9, 23, 0, 0, 0, loc),
		End:    time.Date(2026, 12, 10, 1, 0, 0, 0, loc),
	}}
	if got := downtime(cross, dayStart, dayEnd, now); got != time.Hour {
		t.Fatalf("clipped %s", got)
	}
	// Overlapping outages merge.
	overlap := []model.Outage{
		{Target: "router", Start: start, End: start.Add(40 * time.Minute)},
		{Target: "router", Start: start.Add(20 * time.Minute), End: start.Add(50 * time.Minute)},
	}
	if got := downtime(overlap, dayStart, dayEnd, now); got != 50*time.Minute {
		t.Fatalf("merged %s", got)
	}
	weekStart, weekEnd := weekWindow(now, loc)
	if weekStart.Weekday() != time.Monday || !weekEnd.Equal(weekStart.AddDate(0, 0, 7)) {
		t.Fatalf("week %s %s", weekStart, weekEnd)
	}
	monthStart, monthEnd := monthWindow(now, loc)
	if monthStart.Day() != 1 || monthEnd.Month() != time.January {
		t.Fatalf("month %s %s", monthStart, monthEnd)
	}
}

func TestStarlinkObstructionPNG(t *testing.T) {
	now := time.Date(2026, 12, 21, 3, 0, 0, 0, time.UTC)
	f := newFixture(t, now)
	f.cfg.Starlink = []config.StarlinkDish{{
		Name: "dish", Address: "192.168.100.1:9200", Display: config.DisplayStatus,
		DownAfter: 3, UpAfter: 2, Timeout: "5s",
		StatusInterval: "15s", HistoryInterval: "5m", MapInterval: "1h",
	}}
	payload, err := json.Marshal(map[string]any{"rows": 2, "cols": 2, "snr": []float32{0, 1, 2, 3}})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.store.PutBlob(context.Background(), model.Blob{
		Target: "192.168.100.1", Kind: model.BlobStarlinkMap, Time: now, Data: payload,
	}); err != nil {
		t.Fatal(err)
	}
	info, err := json.Marshal(map[string]any{"id": "ut", "softwareVersion": "fw", "location": "disabled"})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.store.PutBlob(context.Background(), model.Blob{
		Target: "192.168.100.1", Kind: model.BlobStarlinkInfo, Time: now, Data: info,
	}); err != nil {
		t.Fatal(err)
	}
	h := f.handler(t)
	body := mustOK(t, h, "/device/dish")
	if !strings.Contains(body, "firmware") || !strings.Contains(body, "/device/dish/obstruction.png") {
		t.Fatalf("detail\n%s", body)
	}
	res := do(t, h, httptest.NewRequest(http.MethodGet, "/device/dish/obstruction.png", nil))
	defer func() { _ = res.Body.Close() }()
	got, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	if res.StatusCode != http.StatusOK || res.Header.Get("Content-Type") != "image/png" || len(got) < 8 || string(got[:8]) != "\x89PNG\r\n\x1a\n" {
		t.Fatalf("png status %d type %s len %d", res.StatusCode, res.Header.Get("Content-Type"), len(got))
	}
}

func TestStarlinkDeviceSinceAndOutageTime(t *testing.T) {
	now := time.Date(2026, 12, 23, 18, 0, 0, 0, time.UTC)
	first := now.Add(-3 * time.Hour)
	f := newFixture(t, now)
	f.cfg.Starlink = []config.StarlinkDish{{
		Name: "starlink", Address: "192.168.100.1:9200", Display: config.DisplayStatus,
		DownAfter: 3, UpAfter: 2, Timeout: "5s",
		StatusInterval: "15s", HistoryInterval: "5m", MapInterval: "1h",
	}}
	f.metric(t, "starlink", model.MetricProbeFail, first, 0)
	f.metric(t, "starlink", model.MetricProbeFail, now, 0)
	f.metric(t, "starlink", model.MetricStarlinkUptimeS, now, 325991)
	f.metric(t, "starlink", seriesUnreachable, now, 0)
	outages, err := json.Marshal([]map[string]any{{
		"cause": "NO_PINGS", "start": time.Date(2026, 12, 23, 10, 38, 4, 0, time.UTC), "duration": "880.076164ms",
	}})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.store.PutBlob(context.Background(), model.Blob{
		Target: "192.168.100.1", Kind: model.BlobStarlinkOutages, Time: now, Data: outages,
	}); err != nil {
		t.Fatal(err)
	}

	h := f.handler(t)
	body := mustOK(t, h, "/device/starlink")
	if strings.Contains(body, "up for 0s") {
		t.Fatalf("never-down starlink showed up for 0s\n%s", body)
	}
	if !strings.Contains(body, `<p class="since">up for 3h</p>`) {
		t.Fatalf("since line\n%s", body)
	}
	if !strings.Contains(body, "2026 12 23 (Wed) 10:38:04") {
		t.Fatalf("dish outage start\n%s", body)
	}
	home := mustOK(t, h, "/")
	if !strings.Contains(home, "up for 3h") {
		t.Fatalf("home tile since\n%s", home)
	}

	f.outage(t, model.Outage{
		Target: "starlink",
		Start:  now.Add(-2 * time.Hour),
		End:    now.Add(-time.Hour),
	})
	recovered := mustOK(t, f.handler(t), "/device/starlink")
	if !strings.Contains(recovered, `<p class="since">up for 1h</p>`) {
		t.Fatalf("recovered since should follow the last close\n%s", recovered)
	}
}

func TestClassifyUpSince(t *testing.T) {
	now := time.Date(2026, 12, 23, 18, 0, 0, 0, time.UTC)
	sample := model.Sample{Time: now, Value: 0}
	got := classify("starlink", "192.168.100.1", now, nil, nil, sample, true, now.Add(-3*time.Hour))
	if got.Since != "up for 3h" {
		t.Fatalf("never down = %q", got.Since)
	}
	closed := []model.Outage{{
		Target: "192.168.100.1",
		Start:  now.Add(-2 * time.Hour),
		End:    now.Add(-time.Hour),
	}}
	got = classify("starlink", "192.168.100.1", now, closed, nil, sample, true, now.Add(-3*time.Hour))
	if got.Since != "up for 1h" {
		t.Fatalf("after recovery = %q", got.Since)
	}
}

func TestNewRejects(t *testing.T) {
	if _, err := New(Options{}); err == nil {
		t.Fatal("nil store accepted")
	}
	store := newFixture(t, wireNow()).store
	if _, err := New(Options{Store: store}); err == nil {
		t.Fatal("nil auth accepted")
	}
}

func TestMethodNotAllowed(t *testing.T) {
	f := newFixture(t, wireNow())
	res := do(t, f.handler(t), httptest.NewRequest(http.MethodPost, "/", nil))
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("status %d", res.StatusCode)
	}
}
