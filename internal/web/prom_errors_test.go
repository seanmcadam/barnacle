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
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/seanmcadam/barnacle/internal/model"
)

func TestPromHTTPErrors(t *testing.T) {
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

	t.Run("prom: query_range rejects bad times, steps, ranges, and selectors", func(t *testing.T) {
		f := newFixture(t, now)
		h := f.handler(t)
		start := strconv.FormatInt(now.Unix(), 10)
		end := strconv.FormatInt(now.Add(time.Minute).Unix(), 10)
		cases := []string{
			"/api/v1/query_range?query=up&end=" + end + "&step=15",
			"/api/v1/query_range?query=up&start=nope&end=" + end + "&step=15",
			"/api/v1/query_range?query=up&start=" + start + "&step=15",
			"/api/v1/query_range?query=up&start=" + start + "&end=nope&step=15",
			"/api/v1/query_range?query=up&start=" + start + "&end=" + end,
			"/api/v1/query_range?query=up&start=" + start + "&end=" + end + "&step=0",
			"/api/v1/query_range?query=up&start=" + start + "&end=" + end + "&step=-1",
			"/api/v1/query_range?query=up&start=" + start + "&end=" + end + "&step=nope",
			"/api/v1/query_range?query=up&start=" + start + "&end=" + end + "&step=NaN",
			"/api/v1/query_range?query=up&start=" + end + "&end=" + start + "&step=15",
			"/api/v1/query_range?query=up&start=" + start + "&end=" + start + "&step=15",
			"/api/v1/query_range?query=&start=" + start + "&end=" + end + "&step=15",
			"/api/v1/query_range?query=up{&start=" + start + "&end=" + end + "&step=15",
			"/api/v1/query_range?query=" + url.QueryEscape(`up{job=}`) + "&start=" + start + "&end=" + end + "&step=15",
			"/api/v1/query_range?query=" + url.QueryEscape(`up{job="a"`) + "&start=" + start + "&end=" + end + "&step=15",
			"/api/v1/query_range?query=" + url.QueryEscape(`up{job=~"["}`) + "&start=" + start + "&end=" + end + "&step=15",
			"/api/v1/query_range?query=" + url.QueryEscape(`up{job="a\q"}`) + "&start=" + start + "&end=" + end + "&step=15",
			"/api/v1/query_range?query=" + url.QueryEscape(`1abc`) + "&start=" + start + "&end=" + end + "&step=15",
		}
		for _, path := range cases {
			code, body := get(t, h, path)
			if code != http.StatusBadRequest || !strings.Contains(body, "bad_data") {
				t.Fatalf("%s -> %d %s", path, code, body)
			}
		}

		tooLong := now.Add(maxCustomWindow + time.Hour)
		code, body := get(t, h, "/api/v1/query_range?query=up&start="+start+"&end="+strconv.FormatInt(tooLong.Unix(), 10)+"&step=3600")
		if code != http.StatusBadRequest || !strings.Contains(body, "range exceeds") {
			t.Fatalf("window %d %s", code, body)
		}
		code, body = get(t, h, "/api/v1/query_range?query=up&start="+start+"&end="+strconv.FormatInt(now.Add(4*time.Hour).Unix(), 10)+"&step=1")
		if code != http.StatusBadRequest || !strings.Contains(body, "too many points") {
			t.Fatalf("points %d %s", code, body)
		}
	})

	t.Run("prom: instant query rejects a bad time and selector, and empty results stay empty", func(t *testing.T) {
		f := newFixture(t, now)
		h := f.handler(t)
		code, body := get(t, h, "/api/v1/query?query=up&time=nope")
		if code != http.StatusBadRequest || !strings.Contains(body, "bad_data") {
			t.Fatalf("bad time %d %s", code, body)
		}
		code, body = get(t, h, "/api/v1/query?query=")
		if code != http.StatusBadRequest {
			t.Fatalf("empty query %d %s", code, body)
		}
		code, body = get(t, h, "/api/v1/query?query=up")
		if code != http.StatusOK || !strings.Contains(body, `"result": []`) && !strings.Contains(body, `"result":[]`) {
			t.Fatalf("empty vector %d %s", code, body)
		}
		code, body = get(t, h, "/api/v1/query_range?query=up&start="+strconv.FormatInt(now.Unix(), 10)+"&end="+strconv.FormatInt(now.Add(time.Minute).Unix(), 10)+"&step=15")
		if code != http.StatusOK || !strings.Contains(body, `"resultType": "matrix"`) {
			t.Fatalf("empty matrix %d %s", code, body)
		}
		rfc := now.UTC().Format(time.RFC3339Nano)
		code, body = get(t, h, "/api/v1/query?query=1%2B1&time="+url.QueryEscape(rfc))
		if code != http.StatusOK || !strings.Contains(body, `"scalar"`) {
			t.Fatalf("rfc scalar %d %s", code, body)
		}
		code, body = get(t, h, "/api/v1/query_range?query=up&start="+url.QueryEscape(rfc)+"&end="+url.QueryEscape(now.Add(time.Minute).UTC().Format(time.RFC3339Nano))+"&step=15s")
		if code != http.StatusOK {
			t.Fatalf("duration step %d %s", code, body)
		}
	})

	t.Run("prom: labels, values, and series honor matchers and empty stores", func(t *testing.T) {
		f := newFixture(t, now)
		h := f.handler(t)
		code, body := get(t, h, "/api/v1/labels")
		if code != http.StatusOK {
			t.Fatalf("empty labels %d %s", code, body)
		}
		code, body = get(t, h, "/api/v1/series")
		if code != http.StatusOK || !strings.Contains(body, `"data": []`) && !strings.Contains(body, `"data":[]`) {
			t.Fatalf("empty series %d %s", code, body)
		}
		code, body = get(t, h, "/api/v1/label/__name__/values")
		if code != http.StatusOK {
			t.Fatalf("empty values %d %s", code, body)
		}
		code, body = get(t, h, "/api/v1/labels?match[]=up{")
		if code != http.StatusBadRequest {
			t.Fatalf("bad match %d %s", code, body)
		}
		code, body = get(t, h, "/api/v1/series?match[]=up{")
		if code != http.StatusBadRequest {
			t.Fatalf("bad series match %d %s", code, body)
		}
		code, body = get(t, h, "/api/v1/label/job/values?match[]=up{")
		if code != http.StatusBadRequest {
			t.Fatalf("bad values match %d %s", code, body)
		}

		series := model.Series{
			Name: model.MetricPingRTTAvg,
			Labels: []model.Label{
				{Name: model.LabelTarget, Value: "gw"},
				{Name: "job", Value: "edge"},
			},
		}
		if err := f.store.AppendSamples(context.Background(), []model.Sample{{Series: series, Time: now, Value: 4}}); err != nil {
			t.Fatal(err)
		}
		h = f.handler(t)
		body = mustOK(t, h, "/api/v1/series?match[]="+url.QueryEscape(`ping_rtt_avg_ms{job="edge"}`))
		if !strings.Contains(body, `"target": "gw"`) && !strings.Contains(body, `"target":"gw"`) {
			t.Fatalf("series match\n%s", body)
		}
		body = mustOK(t, h, "/api/v1/series?match[]="+url.QueryEscape(`{job!="edge"}`))
		if strings.Contains(body, "gw") {
			t.Fatalf("negative match still returned gw\n%s", body)
		}
		body = mustOK(t, h, "/api/v1/label/__name__/values?match[]="+url.QueryEscape(`{job=~"ed.*"}`))
		if !strings.Contains(body, model.MetricPingRTTAvg) {
			t.Fatalf("name values\n%s", body)
		}
		body = mustOK(t, h, "/api/v1/label/job/values?match[]="+url.QueryEscape(`{job!~"nope"}`))
		if !strings.Contains(body, "edge") {
			t.Fatalf("job values\n%s", body)
		}
		body = mustOK(t, h, "/api/v1/labels?match[]="+url.QueryEscape(`{job="edge"}`))
		if !strings.Contains(body, "job") || !strings.Contains(body, "__name__") {
			t.Fatalf("labels\n%s", body)
		}
		body = mustOK(t, h, "/api/v1/query?query="+url.QueryEscape(`ping_rtt_avg_ms{job="edge"}`)+"&time="+strconv.FormatFloat(float64(now.Unix())+0.5, 'f', -1, 64))
		if !strings.Contains(body, `"4"`) {
			t.Fatalf("float time query\n%s", body)
		}
	})

	t.Run("prom: storage errors are 500", func(t *testing.T) {
		now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
		f := newFixture(t, now)
		series := model.Series{Name: model.MetricPingRTTAvg, Labels: []model.Label{{Name: model.LabelTarget, Value: "gw"}}}
		if err := f.store.AppendSamples(context.Background(), []model.Sample{{Series: series, Time: now, Value: 3}}); err != nil {
			t.Fatal(err)
		}

		listFail := newFixture(t, now)
		listFail.store = failStore{Store: f.store, listSeries: errStore}
		assertStorageFail(t, listFail.handler(t), "/api/v1/query?query=ping_rtt_avg_ms")
		assertStorageFail(t, listFail.handler(t), "/api/v1/query_range?query=ping_rtt_avg_ms&start="+strconv.FormatInt(now.Unix(), 10)+"&end="+strconv.FormatInt(now.Add(time.Minute).Unix(), 10)+"&step=15")
		assertStorageFail(t, listFail.handler(t), "/api/v1/labels")
		assertStorageFail(t, listFail.handler(t), "/api/v1/label/target/values")
		assertStorageFail(t, listFail.handler(t), "/api/v1/series")

		sampleFail := newFixture(t, now)
		sampleFail.store = failStore{Store: f.store, querySamples: errStore}
		assertStorageFail(t, sampleFail.handler(t), "/api/v1/query?query=ping_rtt_avg_ms")
		assertStorageFail(t, sampleFail.handler(t), "/api/v1/query_range?query=ping_rtt_avg_ms&start="+strconv.FormatInt(now.Unix(), 10)+"&end="+strconv.FormatInt(now.Add(time.Minute).Unix(), 10)+"&step=15")

		rollupFail := newFixture(t, now)
		rollupFail.store = failStore{Store: f.store, queryRollup: errStore}
		assertStorageFail(t, rollupFail.handler(t), "/api/v1/query_range?query=ping_rtt_avg_ms&start="+strconv.FormatInt(now.Unix(), 10)+"&end="+strconv.FormatInt(now.Add(24*time.Hour).Unix(), 10)+"&step=300")
	})

	t.Run("prom: parse helpers reject NaN, Inf, and a missing fallback", func(t *testing.T) {
		if _, err := parsePromTime("NaN", time.Time{}); err == nil {
			t.Fatal("NaN accepted")
		}
		if _, err := parsePromTime("+Inf", time.Time{}); err == nil {
			t.Fatal("Inf accepted")
		}
		got, err := parsePromTime("", now)
		if err != nil || !got.Equal(now) {
			t.Fatalf("fallback %v %v", got, err)
		}
		if _, err := parseStep("+Inf"); err == nil {
			t.Fatal("inf step accepted")
		}
		d, err := parseStep("1.5")
		if err != nil || d != 1500*time.Millisecond {
			t.Fatalf("float step %v %v", d, err)
		}
		if _, _, err := evalScalar("1/0"); err == nil && !math.IsInf(mustScalar(t, "1/0"), 1) {
			t.Fatal("div0")
		}
	})
}

func assertStorageFail(t *testing.T, h http.Handler, path string) {
	t.Helper()
	code, body := get(t, h, path)
	if code != http.StatusInternalServerError || !strings.Contains(body, "storage") {
		t.Fatalf("%s -> %d %s", path, code, body)
	}
}

func mustScalar(t *testing.T, query string) float64 {
	t.Helper()
	got, ok, err := evalScalar(query)
	if !ok || err != nil {
		t.Fatalf("%s ok=%v err=%v", query, ok, err)
	}
	return got
}

func TestPromSeriesJSON(t *testing.T) {
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	f := newFixture(t, now)
	if err := f.store.AppendSamples(context.Background(), []model.Sample{{
		Series: model.Series{Name: "up", Labels: []model.Label{{Name: "job", Value: "a"}}},
		Time:   now, Value: 1,
	}}); err != nil {
		t.Fatal(err)
	}
	body := mustOK(t, f.handler(t), "/api/v1/series")
	var parsed struct {
		Status string              `json:"status"`
		Data   []map[string]string `json:"data"`
	}
	if err := json.Unmarshal([]byte(body), &parsed); err != nil {
		t.Fatal(err)
	}
	if parsed.Status != "success" || len(parsed.Data) != 1 || parsed.Data[0]["job"] != "a" {
		t.Fatalf("%+v\n%s", parsed, body)
	}
}
