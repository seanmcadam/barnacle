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
	"math"
	"net/http"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/model"
	"github.com/seanmcadam/barnacle/internal/testutil"
)

func TestQueryRangeRollup(t *testing.T) {
	t.Run("prom: query_range over a day returns the rollup points", func(t *testing.T) {
		start := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
		f := newFixture(t, start)
		series := model.Series{
			Name: model.MetricIfInOctets,
			Labels: []model.Label{
				{Name: model.LabelInterface, Value: "eth0"},
				{Name: model.LabelTarget, Value: "router"},
			},
		}
		err := f.store.AppendSamples(context.Background(), []model.Sample{
			{Series: series, Time: start, Value: 1},
			{Series: series, Time: start.Add(time.Minute), Value: 3},
			{Series: series, Time: start.Add(12 * time.Hour), Value: 10},
			{Series: series, Time: start.Add(23*time.Hour + 50*time.Minute), Value: 4},
		})
		if err != nil {
			t.Fatal(err)
		}
		end := start.Add(24 * time.Hour)
		q := url.Values{}
		q.Set("query", `if_in_octets_per_second{interface="eth0",target="router"}`)
		q.Set("start", strconv.FormatInt(start.Unix(), 10))
		q.Set("end", strconv.FormatInt(end.Unix(), 10))
		q.Set("step", "300")
		body := mustOK(t, f.handler(t), "/api/v1/query_range?"+q.Encode())
		var parsed struct {
			Status string `json:"status"`
			Data   struct {
				ResultType string `json:"resultType"`
				Result     []struct {
					Metric map[string]string `json:"metric"`
					Values [][]any           `json:"values"`
				} `json:"result"`
			} `json:"data"`
		}
		if err := json.Unmarshal([]byte(body), &parsed); err != nil {
			t.Fatal(err)
		}
		if parsed.Status != "success" || parsed.Data.ResultType != "matrix" || len(parsed.Data.Result) != 1 {
			t.Fatalf("parsed = %+v", parsed)
		}
		got := parsed.Data.Result[0]
		if got.Metric["__name__"] != model.MetricIfInOctets || got.Metric["target"] != "router" || got.Metric["interface"] != "eth0" {
			t.Fatalf("metric = %+v", got.Metric)
		}
		if len(got.Values) != 3 {
			t.Fatalf("values = %+v", got.Values)
		}
		for i, want := range []string{"2", "10", "4"} {
			val, _ := got.Values[i][1].(string)
			if val != want {
				t.Fatalf("point %d = %v", i, got.Values[i])
			}
		}
		testutil.Golden(t, filepath.Join("testdata", "query_range.json"), []byte(body))
	})
}

func TestQueryRangeRollupMinMax(t *testing.T) {
	t.Run("prom: a day-long ping_rtt_min query returns the rollup min, not the bucket average", func(t *testing.T) {
		start := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
		f := newFixture(t, start)
		minSeries := model.Series{
			Name:   model.MetricPingRTTMin,
			Labels: []model.Label{{Name: model.LabelTarget, Value: "gw"}},
		}
		maxSeries := model.Series{
			Name:   model.MetricPingRTTMax,
			Labels: []model.Label{{Name: model.LabelTarget, Value: "gw"}},
		}
		avgSeries := model.Series{
			Name:   model.MetricPingRTTAvg,
			Labels: []model.Label{{Name: model.LabelTarget, Value: "gw"}},
		}
		err := f.store.AppendSamples(context.Background(), []model.Sample{
			{Series: minSeries, Time: start, Value: 10},
			{Series: minSeries, Time: start.Add(time.Minute), Value: 100},
			{Series: maxSeries, Time: start, Value: 10},
			{Series: maxSeries, Time: start.Add(time.Minute), Value: 100},
			{Series: avgSeries, Time: start, Value: 10},
			{Series: avgSeries, Time: start.Add(time.Minute), Value: 100},
		})
		if err != nil {
			t.Fatal(err)
		}
		end := start.Add(24 * time.Hour)
		gotMin := queryRangeValue(t, f.handler(t), `ping_rtt_min_ms{target="gw"}`, start, end, "300")
		if gotMin != "10" {
			t.Fatalf("ping_rtt_min = %q, want rollup min 10 (average would be 55)", gotMin)
		}
		gotMax := queryRangeValue(t, f.handler(t), `ping_rtt_max_ms{target="gw"}`, start, end, "300")
		if gotMax != "100" {
			t.Fatalf("ping_rtt_max = %q, want rollup max 100 (average would be 55)", gotMax)
		}
		gotAvg := queryRangeValue(t, f.handler(t), `ping_rtt_avg_ms{target="gw"}`, start, end, "300")
		if gotAvg != "55" {
			t.Fatalf("ping_rtt_avg = %q, want rollup avg 55", gotAvg)
		}
	})

	t.Run("prom: a week-long ping_rtt_max query returns the one-hour rollup max", func(t *testing.T) {
		start := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
		f := newFixture(t, start)
		series := model.Series{
			Name:   model.MetricPingRTTMax,
			Labels: []model.Label{{Name: model.LabelTarget, Value: "gw"}},
		}
		err := f.store.AppendSamples(context.Background(), []model.Sample{
			{Series: series, Time: start, Value: 12},
			{Series: series, Time: start.Add(10 * time.Minute), Value: 80},
		})
		if err != nil {
			t.Fatal(err)
		}
		end := start.Add(7 * 24 * time.Hour)
		got := queryRangeValue(t, f.handler(t), `ping_rtt_max_ms{target="gw"}`, start, end, "3600")
		if got != "80" {
			t.Fatalf("ping_rtt_max 7d = %q, want rollup max 80 (average would be 46)", got)
		}
	})
}

func queryRangeValue(t *testing.T, h http.Handler, query string, start, end time.Time, step string) string {
	t.Helper()
	q := url.Values{}
	q.Set("query", query)
	q.Set("start", strconv.FormatInt(start.Unix(), 10))
	q.Set("end", strconv.FormatInt(end.Unix(), 10))
	q.Set("step", step)
	body := mustOK(t, h, "/api/v1/query_range?"+q.Encode())
	var parsed struct {
		Status string `json:"status"`
		Data   struct {
			Result []struct {
				Values [][]any `json:"values"`
			} `json:"result"`
		} `json:"data"`
	}
	if err := json.Unmarshal([]byte(body), &parsed); err != nil {
		t.Fatal(err)
	}
	if parsed.Status != "success" || len(parsed.Data.Result) != 1 || len(parsed.Data.Result[0].Values) == 0 {
		t.Fatalf("query_range %s\n%s", query, body)
	}
	val, _ := parsed.Data.Result[0].Values[0][1].(string)
	return val
}

func TestPromInstant(t *testing.T) {
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

	t.Run("prom: 1+1 returns the scalar 2", func(t *testing.T) {
		f := newFixture(t, now)
		body := mustOK(t, f.handler(t), "/api/v1/query?query=1%2B1")
		kind, value := scalarResult(t, body)
		if kind != "scalar" || value != "2" {
			t.Fatalf("result %s %s\n%s", kind, value, body)
		}
		for _, expr := range []struct{ query, want string }{
			{"1", "1"},
			{"1 + 1", "2"},
			{"2*3+1", "7"},
			{"(1+2)*4", "12"},
			{"10/2", "5"},
			{"-1+3", "2"},
		} {
			q := url.Values{}
			q.Set("query", expr.query)
			body = mustOK(t, f.handler(t), "/api/v1/query?"+q.Encode())
			kind, value = scalarResult(t, body)
			if kind != "scalar" || value != expr.want {
				t.Fatalf("%s = %s %s\n%s", expr.query, kind, value, body)
			}
		}
		code, bad := get(t, f.handler(t), "/api/v1/query?query=1%2B")
		if code != http.StatusBadRequest || !strings.Contains(bad, "bad_data") {
			t.Fatalf("bad expression %d %s", code, bad)
		}
		code, empty := get(t, f.handler(t), "/api/v1/query?query=up")
		if code != http.StatusOK || !strings.Contains(empty, `"resultType": "vector"`) || strings.Contains(empty, `"scalar"`) {
			t.Fatalf("selector %d %s", code, empty)
		}
	})

	t.Run("prom: an instant query returns hourly smart_health_ok within the lookback", func(t *testing.T) {
		period, err := time.ParseDuration(config.DefaultSMARTInterval)
		if err != nil {
			t.Fatal(err)
		}
		if instantLookback() != 2*period {
			t.Fatalf("lookback %s, want two %s SMART periods", instantLookback(), period)
		}
		f := newFixture(t, now)
		series := func(disk string) model.Series {
			return model.Series{
				Name: model.MetricSmartHealthOK,
				Labels: []model.Label{
					{Name: model.LabelTarget, Value: "pc"},
					{Name: model.LabelDisk, Value: disk},
				},
			}
		}
		tenMin := now.Add(-10 * time.Minute)
		if !tenMin.After(now.Add(-instantLookback())) {
			t.Fatal("10 minute sample is outside the lookback")
		}
		err = f.store.AppendSamples(context.Background(), []model.Sample{
			{Series: series("sda"), Time: now.Add(-90 * time.Minute), Value: 0},
			{Series: series("sda"), Time: tenMin, Value: 1},
			{Series: series("sdb"), Time: now.Add(-instantLookback()).Add(time.Second), Value: 1},
			{Series: series("sdc"), Time: now.Add(-instantLookback()).Add(-time.Second), Value: 0},
		})
		if err != nil {
			t.Fatal(err)
		}
		body := mustOK(t, f.handler(t), "/api/v1/query?query="+url.QueryEscape(model.MetricSmartHealthOK))
		got := vectorValues(t, body)
		if len(got) != 2 || got["sda"] != "1" || got["sdb"] != "1" {
			t.Fatalf("values = %+v\n%s", got, body)
		}
		if _, stale := got["sdc"]; stale {
			t.Fatalf("stale series returned\n%s", body)
		}
	})

	t.Run("prom: a slower SMART interval keeps its latest sample", func(t *testing.T) {
		write := func(t *testing.T, f *fixture) {
			t.Helper()
			sample := func(disk string, age time.Duration, value float64) model.Sample {
				return model.Sample{
					Series: model.Series{
						Name: model.MetricSmartHealthOK,
						Labels: []model.Label{
							{Name: model.LabelTarget, Value: "pc"},
							{Name: model.LabelDisk, Value: disk},
						},
					},
					Time:  now.Add(-age),
					Value: value,
				}
			}
			err := f.store.AppendSamples(context.Background(), []model.Sample{
				sample("sda", 3*time.Hour, 1),
				sample("sdb", 13*time.Hour, 0),
			})
			if err != nil {
				t.Fatal(err)
			}
		}
		query := "/api/v1/query?query=" + url.QueryEscape(model.MetricSmartHealthOK)
		f := newFixture(t, now)
		f.cfg.Targets = []config.Target{{
			Name: "pc", Address: "192.0.2.10",
			SSH: &config.SSH{SMART: &config.SMART{Enabled: true, Interval: "6h"}},
		}}
		write(t, f)
		got := vectorValues(t, mustOK(t, f.handler(t), query))
		if len(got) != 1 || got["sda"] != "1" {
			t.Fatalf("values = %+v", got)
		}
		plain := newFixture(t, now)
		write(t, plain)
		if got := vectorValues(t, mustOK(t, plain.handler(t), query)); len(got) != 0 {
			t.Fatalf("default lookback returned %+v", got)
		}
		off := newFixture(t, now)
		off.cfg.Targets = []config.Target{{
			Name: "pc", Address: "192.0.2.10",
			SSH: &config.SSH{SMART: &config.SMART{Enabled: false, Interval: "6h"}},
		}}
		write(t, off)
		if got := vectorValues(t, mustOK(t, off.handler(t), query)); len(got) != 0 {
			t.Fatalf("disabled SMART widened the lookback: %+v", got)
		}
	})
}

func TestEvalScalar(t *testing.T) {
	cases := []struct {
		name  string
		query string
		ok    bool
		value float64
		fail  bool
	}{
		{name: "sum", query: "1+1", ok: true, value: 2},
		{name: "literal", query: "1", ok: true, value: 1},
		{name: "spaces", query: "  3 - 1 ", ok: true, value: 2},
		{name: "fraction", query: ".5*4", ok: true, value: 2},
		{name: "exponent", query: "1e1+5", ok: true, value: 15},
		{name: "divide by zero", query: "1/0", ok: true, value: math.Inf(1)},
		{name: "metric", query: "up", ok: false},
		{name: "selector", query: `up{job="a"}`, ok: false},
		{name: "empty", query: "", ok: false},
		{name: "truncated", query: "1+", ok: true, fail: true},
		{name: "empty parens", query: "()", ok: true, fail: true},
		{name: "too deep", query: strings.Repeat("(", 40) + "1" + strings.Repeat(")", 40), ok: true, fail: true},
		{name: "too long", query: strings.Repeat("1+", 600), ok: true, fail: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, ok, err := evalScalar(tc.query)
			if ok != tc.ok || (err != nil) != tc.fail {
				t.Fatalf("ok %v err %v, want ok %v fail %v", ok, err, tc.ok, tc.fail)
			}
			if tc.ok && !tc.fail && got != tc.value && !(math.IsNaN(got) && math.IsNaN(tc.value)) {
				t.Fatalf("value %v, want %v", got, tc.value)
			}
		})
	}
}

func scalarResult(t *testing.T, body string) (string, string) {
	t.Helper()
	var parsed struct {
		Status string `json:"status"`
		Data   struct {
			ResultType string          `json:"resultType"`
			Result     json.RawMessage `json:"result"`
		} `json:"data"`
	}
	if err := json.Unmarshal([]byte(body), &parsed); err != nil {
		t.Fatal(err)
	}
	if parsed.Status != "success" {
		t.Fatalf("status %s", parsed.Status)
	}
	var point []any
	if err := json.Unmarshal(parsed.Data.Result, &point); err != nil {
		t.Fatalf("result %s: %v", parsed.Data.Result, err)
	}
	if len(point) != 2 {
		t.Fatalf("point %+v", point)
	}
	val, _ := point[1].(string)
	return parsed.Data.ResultType, val
}

func vectorValues(t *testing.T, body string) map[string]string {
	t.Helper()
	var parsed struct {
		Status string `json:"status"`
		Data   struct {
			ResultType string `json:"resultType"`
			Result     []struct {
				Metric map[string]string `json:"metric"`
				Value  []any             `json:"value"`
			} `json:"result"`
		} `json:"data"`
	}
	if err := json.Unmarshal([]byte(body), &parsed); err != nil {
		t.Fatal(err)
	}
	if parsed.Status != "success" || parsed.Data.ResultType != "vector" {
		t.Fatalf("parsed %+v", parsed.Data.ResultType)
	}
	out := map[string]string{}
	for _, item := range parsed.Data.Result {
		if len(item.Value) != 2 {
			t.Fatalf("value %+v", item.Value)
		}
		val, _ := item.Value[1].(string)
		out[item.Metric["disk"]] = val
	}
	return out
}

func TestQueryRangeIPLabel(t *testing.T) {
	t.Run("prom: query_range returns the IP label", func(t *testing.T) {
		start := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
		f := newFixture(t, start)
		series := model.Series{
			Name: model.MetricPingRTTAvg,
			Labels: []model.Label{
				{Name: model.LabelTarget, Value: "192.0.2.1"},
			},
		}
		err := f.store.AppendSamples(context.Background(), []model.Sample{
			{Series: series, Time: start, Value: 4.5},
		})
		if err != nil {
			t.Fatal(err)
		}
		end := start.Add(time.Minute)
		body := mustOK(t, f.handler(t), "/api/v1/query_range?"+url.Values{
			"query": {`ping_rtt_avg_ms{target="192.0.2.1"}`},
			"start": {strconv.FormatInt(start.Unix(), 10)},
			"end":   {strconv.FormatInt(end.Unix(), 10)},
			"step":  {"1"},
		}.Encode())
		var parsed struct {
			Status string `json:"status"`
			Data   struct {
				ResultType string `json:"resultType"`
				Result     []struct {
					Metric map[string]string `json:"metric"`
					Values [][]any           `json:"values"`
				} `json:"result"`
			} `json:"data"`
		}
		if err := json.Unmarshal([]byte(body), &parsed); err != nil {
			t.Fatal(err)
		}
		if parsed.Status != "success" || parsed.Data.ResultType != "matrix" || len(parsed.Data.Result) != 1 {
			t.Fatalf("parsed %+v\n%s", parsed, body)
		}
		if parsed.Data.Result[0].Metric["target"] != "192.0.2.1" || parsed.Data.Result[0].Metric["__name__"] != model.MetricPingRTTAvg {
			t.Fatalf("metric %+v", parsed.Data.Result[0].Metric)
		}
		if len(parsed.Data.Result[0].Values) != 1 {
			t.Fatalf("values %+v", parsed.Data.Result[0].Values)
		}
		values := mustOK(t, f.handler(t), "/api/v1/label/target/values")
		if !strings.Contains(values, `"192.0.2.1"`) {
			t.Fatalf("label values %s", values)
		}
		if strings.Contains(values, `"gateway"`) {
			t.Fatalf("label values include a config name\n%s", values)
		}
	})
}

func TestPromLabels(t *testing.T) {
	t.Run("prom: labels returns the label names for a series", func(t *testing.T) {
		now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
		f := newFixture(t, now)
		err := f.store.AppendSamples(context.Background(), []model.Sample{{
			Series: model.Series{
				Name: model.MetricIfInOctets,
				Labels: []model.Label{
					{Name: model.LabelTarget, Value: "router"},
					{Name: model.LabelInterface, Value: "eth0"},
				},
			},
			Time:  now,
			Value: 10,
		}, {
			Series: model.Series{
				Name:   model.MetricPingRTTAvg,
				Labels: []model.Label{{Name: model.LabelTarget, Value: "gw"}},
			},
			Time:  now,
			Value: 5,
		}})
		if err != nil {
			t.Fatal(err)
		}
		q := url.Values{}
		q.Set("match[]", `if_in_octets_per_second{target="router"}`)
		body := mustOK(t, f.handler(t), "/api/v1/labels?"+q.Encode())
		testutil.Golden(t, filepath.Join("testdata", "labels.json"), []byte(body))
		if code, page := get(t, f.handler(t), "/api/v1/status/buildinfo"); code != http.StatusOK || !strings.Contains(page, "success") || !strings.Contains(page, "barnacle") {
			t.Fatalf("buildinfo %d %s", code, page)
		}
	})

	t.Run("prom: query and query_range keep a slash in the interface label", func(t *testing.T) {
		now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
		f := newFixture(t, now)
		series := model.Series{
			Name: model.MetricIfInOctets,
			Labels: []model.Label{
				{Name: model.LabelTarget, Value: "192.0.2.20"},
				{Name: model.LabelInterface, Value: "GigabitEthernet1/0/1"},
			},
		}
		if err := f.store.AppendSamples(context.Background(), []model.Sample{{
			Series: series, Time: now, Value: 42,
		}}); err != nil {
			t.Fatal(err)
		}
		query := `if_in_octets_per_second{interface="GigabitEthernet1/0/1",target="192.0.2.20"}`
		instant := mustOK(t, f.handler(t), "/api/v1/query?query="+url.QueryEscape(query)+"&time="+url.QueryEscape(now.UTC().Format(time.RFC3339Nano)))
		if !strings.Contains(instant, `"interface":"GigabitEthernet1/0/1"`) && !strings.Contains(instant, `"interface": "GigabitEthernet1/0/1"`) {
			t.Fatalf("query\n%s", instant)
		}
		q := url.Values{}
		q.Set("query", query)
		q.Set("start", now.Add(-time.Minute).UTC().Format(time.RFC3339Nano))
		q.Set("end", now.Add(time.Second).UTC().Format(time.RFC3339Nano))
		q.Set("step", "60")
		ranged := mustOK(t, f.handler(t), "/api/v1/query_range?"+q.Encode())
		if !strings.Contains(ranged, "GigabitEthernet1/0/1") || !strings.Contains(ranged, "42") {
			t.Fatalf("query_range\n%s", ranged)
		}
	})
}
