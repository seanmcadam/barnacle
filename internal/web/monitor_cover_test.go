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
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/model"
)

func dishCoverFixture(t *testing.T, now time.Time) *fixture {
	t.Helper()
	f := newFixture(t, now)
	f.cfg.Starlink = []config.StarlinkDish{{
		Name: "dish", Address: "192.168.100.1:9200", Display: config.DisplayGraph,
		DownAfter: 3, UpAfter: 2, Timeout: "5s",
		StatusInterval: "15s", HistoryInterval: "5m", MapInterval: "1h",
	}}
	f.metric(t, "dish", model.MetricProbeFail, now, 0)
	return f
}

func putBlob(t *testing.T, f *fixture, target, kind string, data []byte) {
	t.Helper()
	if err := f.store.PutBlob(context.Background(), model.Blob{
		Target: target, Kind: kind, Time: f.now, Data: data,
	}); err != nil {
		t.Fatal(err)
	}
}

func TestStarlinkLocationAndBlobErrors(t *testing.T) {
	now := time.Date(2026, 12, 21, 3, 0, 0, 0, time.UTC)

	t.Run("dish: enabled location shows latitude, longitude, altitude, and source", func(t *testing.T) {
		f := dishCoverFixture(t, now)
		info, err := json.Marshal(map[string]any{
			"id": "ut", "hardwareVersion": "rev3", "softwareVersion": "fw",
			"countryCode": "US", "boardRev": 3, "state": "CONNECTED",
			"location": "enabled", "latitude": 47.6, "longitude": -122.3,
			"altitude": 12.5, "locationSource": "GPS",
		})
		if err != nil {
			t.Fatal(err)
		}
		putBlob(t, f, "192.168.100.1", model.BlobStarlinkInfo, info)
		body := mustOK(t, f.handler(t), "/device/dish")
		for _, part := range []string{
			`<p class="mode">Graph</p>`,
			"latitude", "47.6", "longitude", "-122.3",
			"altitude", "12.5", "location source", "GPS",
		} {
			if !strings.Contains(body, part) {
				t.Fatalf("missing %q\n%s", part, body)
			}
		}
	})

	t.Run("dish: a map blob with no bytes hides the obstruction image", func(t *testing.T) {
		f := dishCoverFixture(t, now)
		putBlob(t, f, "192.168.100.1", model.BlobStarlinkMap, nil)
		body := mustOK(t, f.handler(t), "/device/dish")
		if strings.Contains(body, "obstruction.png") {
			t.Fatalf("empty map still linked\n%s", body)
		}
	})

	t.Run("dish: outages alone still render the dish section", func(t *testing.T) {
		f := dishCoverFixture(t, now)
		outages, err := json.Marshal([]map[string]any{{
			"cause": "NO_PINGS", "start": now.Add(-time.Hour), "duration": "2s",
		}})
		if err != nil {
			t.Fatal(err)
		}
		putBlob(t, f, "192.168.100.1", model.BlobStarlinkOutages, outages)
		body := mustOK(t, f.handler(t), "/device/dish")
		if !strings.Contains(body, "NO_PINGS") || strings.Contains(body, "firmware") {
			t.Fatalf("outage-only dish\n%s", body)
		}
	})

	t.Run("dish: bad info JSON is a storage error", func(t *testing.T) {
		f := dishCoverFixture(t, now)
		putBlob(t, f, "192.168.100.1", model.BlobStarlinkInfo, []byte("{"))
		code, body := get(t, f.handler(t), "/device/dish")
		if code != http.StatusInternalServerError || !strings.Contains(body, "storage") {
			t.Fatalf("bad info %d %s", code, body)
		}
	})

	t.Run("dish: bad outage JSON is a storage error", func(t *testing.T) {
		f := dishCoverFixture(t, now)
		putBlob(t, f, "192.168.100.1", model.BlobStarlinkOutages, []byte("{"))
		code, body := get(t, f.handler(t), "/device/dish")
		if code != http.StatusInternalServerError || !strings.Contains(body, "storage") {
			t.Fatalf("bad outages %d %s", code, body)
		}
	})

	t.Run("dish: LatestBlob errors are 500", func(t *testing.T) {
		f := dishCoverFixture(t, now)
		f.store = failStore{Store: f.store, latestBlob: errStore}
		code, body := get(t, f.handler(t), "/device/dish")
		if code != http.StatusInternalServerError || !strings.Contains(body, "storage") {
			t.Fatalf("blob store %d %s", code, body)
		}
		for _, skip := range []int{1, 2} {
			f = dishCoverFixture(t, now)
			f.store = failStore{Store: f.store, latestBlob: errStore, pass: &failPass{latestBlob: skip}}
			code, body = get(t, f.handler(t), "/device/dish")
			if code != http.StatusInternalServerError || !strings.Contains(body, "storage") {
				t.Fatalf("blob skip %d: %d %s", skip, code, body)
			}
		}
	})
}

func TestObstructionPNGErrors(t *testing.T) {
	now := time.Date(2026, 12, 21, 3, 0, 0, 0, time.UTC)

	t.Run("obstruction: an unknown dish is 404", func(t *testing.T) {
		f := dishCoverFixture(t, now)
		code, _ := get(t, f.handler(t), "/device/missing/obstruction.png")
		if code != http.StatusNotFound {
			t.Fatalf("missing %d", code)
		}
	})

	t.Run("obstruction: a known dish with no map is 404", func(t *testing.T) {
		f := dishCoverFixture(t, now)
		code, _ := get(t, f.handler(t), "/device/dish/obstruction.png")
		if code != http.StatusNotFound {
			t.Fatalf("no map %d", code)
		}
	})

	t.Run("obstruction: LatestBlob errors are 500", func(t *testing.T) {
		f := dishCoverFixture(t, now)
		f.store = failStore{Store: f.store, latestBlob: errStore}
		code, body := get(t, f.handler(t), "/device/dish/obstruction.png")
		if code != http.StatusInternalServerError || !strings.Contains(body, "storage") {
			t.Fatalf("blob store %d %s", code, body)
		}
	})

	t.Run("obstruction: a map that is not JSON is 500", func(t *testing.T) {
		f := dishCoverFixture(t, now)
		putBlob(t, f, "192.168.100.1", model.BlobStarlinkMap, []byte("not-json"))
		code, body := get(t, f.handler(t), "/device/dish/obstruction.png")
		if code != http.StatusInternalServerError || !strings.Contains(body, "storage") {
			t.Fatalf("bad map %d %s", code, body)
		}
	})

	t.Run("obstruction: a target IP still resolves through findMonitor", func(t *testing.T) {
		f := newFixture(t, now)
		f.target("gw", "192.0.2.10")
		code, _ := get(t, f.handler(t), "/device/192.0.2.10/obstruction.png")
		if code != http.StatusNotFound {
			t.Fatalf("target ip map %d", code)
		}
		off := false
		plain := newFixture(t, now)
		plain.cfg.Targets = []config.Target{{
			Address: "192.0.2.11", Ping: &off, DownAfter: 1, UpAfter: 1,
			Checks: []config.Check{{Name: "admin", Kind: config.KindHTTP, URL: "https://192.0.2.11/", DownAfter: 1, UpAfter: 1, Timeout: "5s"}},
		}}
		code, _ = get(t, plain.handler(t), "/device/192.0.2.11/obstruction.png")
		if code != http.StatusNotFound {
			t.Fatalf("check-only ip map %d", code)
		}
		empty := newFixture(t, now)
		empty.cfg.Targets = []config.Target{{
			Address: "192.0.2.12", Ping: &off, DownAfter: 1, UpAfter: 1,
		}}
		code, _ = get(t, empty.handler(t), "/device/192.0.2.12/obstruction.png")
		if code != http.StatusNotFound {
			t.Fatalf("ping-off ip map %d", code)
		}

		two := newFixture(t, now)
		two.target("a", "192.0.2.10")
		two.target("b", "192.0.2.11")
		code, _ = get(t, two.handler(t), "/device/192.0.2.11/obstruction.png")
		if code != http.StatusNotFound {
			t.Fatalf("second target ip map %d", code)
		}
	})
}

func TestLoadDevicePagesAndErrors(t *testing.T) {
	now := time.Date(2026, 12, 21, 3, 0, 0, 0, time.UTC)

	t.Run("host: the detail page loads collector sections", func(t *testing.T) {
		f := newFixture(t, now)
		f.cfg.Host.Enabled = true
		f.metric(t, "host", model.MetricProbeFail, now, 0)
		f.metric(t, "host", model.MetricHostCPU, now, 7)
		body := mustOK(t, f.handler(t), "/device/host")
		if !strings.Contains(body, "cpu percent") || !strings.Contains(body, ">7<") {
			t.Fatalf("host page\n%s", body)
		}
	})

	t.Run("host: store errors on the detail page are 500", func(t *testing.T) {
		base := func() *fixture {
			f := newFixture(t, now)
			f.cfg.Host.Enabled = true
			f.metric(t, "host", model.MetricProbeFail, now, 0)
			return f
		}
		cases := []failStore{
			{listOutages: errStore},
			{queryAlerts: errStore},
			{latestSample: errStore},
			{earliestSample: errStore},
			{listSeries: errStore},
		}
		for _, fail := range cases {
			f := base()
			fail.Store = f.store
			f.store = fail
			code, body := get(t, f.handler(t), "/device/host")
			if code != http.StatusInternalServerError || !strings.Contains(body, "storage") {
				t.Fatalf("host store %+v: %d %s", fail, code, body)
			}
		}
		later := base()
		later.store = failStore{Store: later.store, listOutages: errStore, pass: &failPass{listOutages: 1}}
		code, body := get(t, later.handler(t), "/device/host")
		if code != http.StatusInternalServerError || !strings.Contains(body, "storage") {
			t.Fatalf("host outages after gate %d %s", code, body)
		}
	})

	t.Run("dish: an outage row is listed on the detail page", func(t *testing.T) {
		f := dishCoverFixture(t, now)
		f.outage(t, model.Outage{Target: "dish", Start: now.Add(-time.Hour), End: now.Add(-30 * time.Minute)})
		body := mustOK(t, f.handler(t), "/device/dish")
		if !strings.Contains(body, "30m0s") {
			t.Fatalf("dish outage\n%s", body)
		}
	})

	t.Run("loadDevice: a gated ping monitor shows upstream down", func(t *testing.T) {
		f := newFixture(t, now)
		f.target("gateway", "192.0.2.1")
		f.target("camera", "192.0.2.40")
		f.cfg.Targets[1].DependsOn = "192.0.2.1"
		f.sample(t, "gateway", now, 0)
		f.sample(t, "camera", now, 0)
		f.outage(t, model.Outage{Target: "gateway", Start: now.Add(-3 * time.Minute)})
		_, srv := scanServer(t, f)
		req := httptest.NewRequest(http.MethodGet, "/device/camera", nil)
		view, err := srv.loadDevice(req, "camera")
		if err != nil {
			t.Fatal(err)
		}
		if view.Since != "upstream down for 3m" {
			t.Fatalf("gated since %q", view.Since)
		}

		cycle := newFixture(t, now)
		cycle.target("a", "192.0.2.1")
		cycle.target("b", "192.0.2.2")
		cycle.cfg.Targets[0].DependsOn = "192.0.2.2"
		cycle.cfg.Targets[1].DependsOn = "192.0.2.1"
		_, srv = scanServer(t, cycle)
		view, err = srv.loadDevice(httptest.NewRequest(http.MethodGet, "/device/a", nil), "a")
		if err != nil {
			t.Fatal(err)
		}
		if view.Since != "upstream down" {
			t.Fatalf("cycle since %q", view.Since)
		}
	})

	t.Run("loadDevice: a check monitor with no resolved key still loads", func(t *testing.T) {
		f := newFixture(t, now)
		f.resolve = func(context.Context, string) (string, error) {
			return "", errors.New("no such host")
		}
		f.cfg.SetCheck(config.Check{
			Name: "lookup", Kind: config.KindDNS, Server: "dns.example",
			Query: "example.test", Type: "A", Timeout: "5s", DownAfter: 1, UpAfter: 1,
		})
		_, srv := scanServer(t, f)
		view, err := srv.loadDevice(httptest.NewRequest(http.MethodGet, "/device/lookup", nil), "lookup")
		if err != nil {
			t.Fatal(err)
		}
		if view.Name != "lookup" {
			t.Fatalf("check view %+v", view)
		}
	})

	t.Run("dish: an unresolved hostname still renders and has no obstruction map", func(t *testing.T) {
		f := newFixture(t, now)
		f.resolve = func(context.Context, string) (string, error) {
			return "", errors.New("no such host")
		}
		f.cfg.Starlink = []config.StarlinkDish{{
			Name: "yard", Address: "dish.example:9200", Display: config.DisplayStatus,
			DownAfter: 3, UpAfter: 2, Timeout: "5s",
			StatusInterval: "15s", HistoryInterval: "5m", MapInterval: "1h",
		}}
		h := f.handler(t)
		body := mustOK(t, h, "/device/yard")
		if strings.Contains(body, "obstruction.png") {
			t.Fatalf("unresolved dish linked a map\n%s", body)
		}
		code, _ := get(t, h, "/device/yard/obstruction.png")
		if code != http.StatusNotFound {
			t.Fatalf("unresolved map %d", code)
		}
	})
}

func TestLogsCornersAndStoreErrors(t *testing.T) {
	now := time.Date(2026, 12, 11, 16, 0, 0, 0, time.UTC)

	t.Run("logs: unknown facility, severity, empty trap name, and extra binds", func(t *testing.T) {
		f := newFixture(t, now)
		ctx := context.Background()
		if err := f.store.AppendLogs(ctx, []model.LogEvent{{
			Time: now, Host: "box", Facility: 99, Severity: 99, Message: "odd",
		}}); err != nil {
			t.Fatal(err)
		}
		if err := f.store.AppendTraps(ctx, []model.TrapEvent{{
			Time: now, Source: "192.0.2.9", OID: "1.2.3",
			VarBinds: []model.VarBind{{OID: "1.2", Value: "a"}, {OID: "1.3", Value: "b"}},
		}}); err != nil {
			t.Fatal(err)
		}
		body := mustOK(t, f.handler(t), "/logs")
		for _, part := range []string{"unknown", "odd", ">-<", "1.2=a 1.3=b"} {
			if !strings.Contains(body, part) {
				t.Fatalf("missing %q\n%s", part, body)
			}
		}
	})

	t.Run("logs: more than 200 traps keeps the newest 200", func(t *testing.T) {
		f := newFixture(t, now)
		traps := make([]model.TrapEvent, 0, 201)
		for i := 0; i < 201; i++ {
			traps = append(traps, model.TrapEvent{
				Time:   now.Add(-time.Duration(201-i) * time.Second),
				Source: "192.0.2.9", OID: "1.2.3", Name: "trap",
			})
		}
		if err := f.store.AppendTraps(context.Background(), traps); err != nil {
			t.Fatal(err)
		}
		body := mustOK(t, f.handler(t), "/logs")
		if strings.Count(body, ">trap<") != 200 {
			t.Fatalf("trap rows %d", strings.Count(body, ">trap<"))
		}
	})

	t.Run("logs: store errors are 500", func(t *testing.T) {
		base := func() *fixture {
			f := newFixture(t, now)
			f.cfg.Targets = []config.Target{{
				Name: "switch", Address: "192.0.2.9",
				SNMP: &config.SNMP{Interfaces: []config.Interface{{Name: "lo", Index: 1}}},
			}}
			return f
		}
		cases := []failStore{
			{listLogsTail: errStore},
			{queryTraps: errStore},
			{listOutages: errStore},
			{latestSample: errStore},
			{queryAlerts: errStore},
		}
		for _, fail := range cases {
			f := base()
			fail.Store = f.store
			f.store = fail
			code, body := get(t, f.handler(t), "/logs")
			if code != http.StatusInternalServerError || !strings.Contains(body, "storage") {
				t.Fatalf("logs store %+v: %d %s", fail, code, body)
			}
		}
	})

	t.Run("logs: an unresolved hostname SNMP target is omitted from links", func(t *testing.T) {
		f := newFixture(t, now)
		f.cfg.Targets = []config.Target{{
			Name: "core", Address: "switch.example",
			SNMP: &config.SNMP{Interfaces: []config.Interface{{Name: "lo", Index: 1}}},
		}}
		body := mustOK(t, f.handler(t), "/logs")
		links := between(body, `id="links"`, "</table>")
		if strings.Contains(links, "core") || strings.Contains(links, "switch.example") {
			t.Fatalf("unresolved link listed\n%s", links)
		}
	})

	t.Run("linkRows matches name, schedule name, address, and IP", func(t *testing.T) {
		f := newFixture(t, now)
		f.cfg.Targets = []config.Target{{
			Name: "switch", Address: "192.0.2.9",
			SNMP: &config.SNMP{Interfaces: []config.Interface{{Name: "lo", Index: 1, Label: "loop"}}},
		}}
		_, srv := scanServer(t, f)
		for _, device := range []string{"switch", "192.0.2.9"} {
			rows, err := srv.linkRows(context.Background(), device)
			if err != nil {
				t.Fatal(err)
			}
			if len(rows) != 1 || rows[0].Name != "loop" {
				t.Fatalf("%s rows %+v", device, rows)
			}
		}
		rows, err := srv.linkRows(context.Background(), "other")
		if err != nil {
			t.Fatal(err)
		}
		if len(rows) != 0 {
			t.Fatalf("other %+v", rows)
		}

		unresolved := newFixture(t, now)
		unresolved.cfg.Targets = []config.Target{{
			Name: "core", Address: "switch.example",
			SNMP: &config.SNMP{Interfaces: []config.Interface{{Name: "lo", Index: 1}}},
		}}
		_, srv = scanServer(t, unresolved)
		rows, err = srv.linkRows(context.Background(), "core")
		if err != nil {
			t.Fatal(err)
		}
		if len(rows) != 0 {
			t.Fatalf("unresolved %+v", rows)
		}

		f.store = failStore{Store: f.store, listOutages: errStore}
		_, srv = scanServer(t, f)
		if _, err := srv.linkRows(context.Background(), "switch"); err == nil {
			t.Fatal("linkRows store error ignored")
		}
		state, err := srv.linkState(context.Background(), "192.0.2.9")
		if err == nil || state != "" {
			t.Fatalf("device key state %q %v", state, err)
		}
	})

	t.Run("linkState: a closed outage with a fresh ok sample is up", func(t *testing.T) {
		f := newFixture(t, now)
		f.cfg.Targets = []config.Target{{
			Name: "switch", Address: "192.0.2.9",
			SNMP: &config.SNMP{Interfaces: []config.Interface{{Name: "lo", Index: 1}}},
		}}
		if err := f.store.PutOutage(context.Background(), model.Outage{
			Target: model.LinkTarget("192.0.2.9", "lo"),
			Start:  now.Add(-time.Hour), End: now.Add(-time.Minute),
		}); err != nil {
			t.Fatal(err)
		}
		if err := f.store.AppendSamples(context.Background(), []model.Sample{{
			Series: model.Series{Name: model.MetricSNMPOK, Labels: []model.Label{
				{Name: model.LabelTarget, Value: "192.0.2.9"},
				{Name: model.LabelInterface, Value: "lo"},
			}},
			Time: now, Value: 1,
		}}); err != nil {
			t.Fatal(err)
		}
		body := mustOK(t, f.handler(t), "/logs")
		if !strings.Contains(body, ">up<") {
			t.Fatalf("closed outage\n%s", body)
		}
	})
}

func TestMetricUnitLeftovers(t *testing.T) {
	now := time.Date(2026, 12, 10, 18, 0, 0, 0, time.UTC)
	cases := []struct {
		metric string
		unit   string
	}{
		{model.MetricPingRTTMin, "ms"},
		{model.MetricDNSLookup, "ms"},
		{model.MetricHTTPTotal, "ms"},
		{model.MetricHTTPDNS, "ms"},
		{model.MetricHTTPConnect, "ms"},
		{model.MetricHTTPTLS, "ms"},
		{model.MetricHTTPTTFB, "ms"},
		{model.MetricCPUPercent, "%"},
		{model.MetricHostMemPercent, "%"},
		{model.MetricHostDiskPercent, "%"},
		{model.MetricIfOutOctets, "octets/s"},
		{model.MetricIfInErrors, "errors/s"},
		{model.MetricIfOutErrors, "errors/s"},
		{model.MetricHostNetIn, "bytes/s"},
		{model.MetricHostNetOut, "bytes/s"},
		{model.MetricNetRxBps, "bytes/s"},
		{model.MetricNetTxBps, "bytes/s"},
		{model.MetricMemTotalBytes, "bytes"},
		{model.MetricMemUsedBytes, "bytes"},
		{model.MetricDiskUsedBytes, "bytes"},
		{model.MetricDiskFreeBytes, "bytes"},
		{model.MetricHostMemAvailable, "bytes"},
		{model.MetricHostMemUsed, "bytes"},
		{model.MetricHostDiskTotal, "bytes"},
		{model.MetricHostDiskUsed, "bytes"},
		{model.MetricHostDiskAvail, "bytes"},
		{model.MetricPingUnreachable, "state"},
		{model.MetricDNSOK, "state"},
		{model.MetricHTTPOK, "state"},
		{model.MetricHTTPCertValid, "state"},
		{model.MetricSNMPOK, "state"},
		{model.MetricHTTPStatus, "status"},
		{model.MetricHTTPCertDays, "days"},
		{model.MetricLoad1, "load"},
		{model.MetricLoad5, "load"},
		{model.MetricLoad15, "load"},
		{model.MetricHostLoad1, "load"},
		{model.MetricHostLoad5, "load"},
		{model.MetricHostLoad15, "load"},
		{model.MetricHostTemp, "celsius"},
		{"starlink_uptime_s", "starlink_uptime_s"},
	}
	for _, tc := range cases {
		if got := metricUnit(tc.metric); got != tc.unit {
			t.Fatalf("%s unit %q want %q", tc.metric, got, tc.unit)
		}
	}

	f := newFixture(t, now)
	f.target("gw", "192.0.2.1")
	f.cfg.HomeGraphs = &config.HomeGraphs{Groups: []config.HomeGraphGroup{{
		ID: "home", Title: "Homepage", Order: 1,
		Graphs: []config.HomeGraph{{
			Title: "mixed leftovers",
			Series: []config.HomeSeries{
				{Target: "gw", Metric: model.MetricPingRTTMin},
				{Target: "gw", Metric: model.MetricHTTPCertDays},
				{Target: "gw", Metric: model.MetricLoad1},
				{Target: "gw", Metric: model.MetricIfInErrors, Interface: "eth0"},
			},
		}},
	}}}
	if err := f.store.AppendSamples(context.Background(), []model.Sample{
		{Series: model.Series{Name: model.MetricPingRTTMin, Labels: []model.Label{{Name: model.LabelTarget, Value: "192.0.2.1"}}}, Time: now, Value: 4},
		{Series: model.Series{Name: model.MetricHTTPCertDays, Labels: []model.Label{{Name: model.LabelTarget, Value: "192.0.2.1"}}}, Time: now, Value: 12},
		{Series: model.Series{Name: model.MetricLoad1, Labels: []model.Label{{Name: model.LabelTarget, Value: "192.0.2.1"}}}, Time: now, Value: 0.4},
		{Series: model.Series{Name: model.MetricIfInErrors, Labels: []model.Label{{Name: model.LabelTarget, Value: "192.0.2.1"}, {Name: model.LabelInterface, Value: "eth0"}}}, Time: now, Value: 1},
	}); err != nil {
		t.Fatal(err)
	}
	body := mustOK(t, f.handler(t), "/")
	for _, part := range []string{`class="unit">ms<`, `class="unit">days<`, `class="unit">load<`, `class="unit">errors/s<`} {
		if !strings.Contains(body, part) {
			t.Fatalf("missing %q\n%s", part, body)
		}
	}
}
