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
	"net/http"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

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
}
