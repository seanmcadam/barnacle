// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package web

import (
	"encoding/json"
	"math"
	"net/http"
	"sort"
	"strconv"
	"time"

	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/model"
	"github.com/seanmcadam/barnacle/internal/storage"
	"github.com/seanmcadam/barnacle/internal/version"
)

// A day or longer, or a step of at least five minutes, is answered from
// rollups. Shorter ranges return the stored samples. A step of at least
// an hour, or a range longer than a week, uses the one-hour rollup.
// ping_rtt_min and ping_rtt_max use the bucket min and max so a long-range
// query still reports the true extremes (requirement 6.1). Other series
// use the bucket average.

type promPoint struct {
	time  time.Time
	value float64
}

func (p promPoint) MarshalJSON() ([]byte, error) {
	ts := strconv.FormatFloat(float64(p.time.UnixNano())/1e9, 'f', -1, 64)
	val := strconv.FormatFloat(p.value, 'f', -1, 64)
	return []byte("[" + ts + "," + strconv.Quote(val) + "]"), nil
}

func (s *Server) promQueryRange(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("query")
	start, err := parsePromTime(r.URL.Query().Get("start"), time.Time{})
	if err != nil {
		promFail(w, err)
		return
	}
	end, err := parsePromTime(r.URL.Query().Get("end"), time.Time{})
	if err != nil {
		promFail(w, err)
		return
	}
	step, err := parseStep(r.URL.Query().Get("step"))
	if err != nil {
		promFail(w, err)
		return
	}
	if err := capQueryRange(start, end, step); err != nil {
		promFail(w, err)
		return
	}
	sel, err := parseSelector(q)
	if err != nil {
		promFail(w, err)
		return
	}
	series, err := s.store.ListSeries(r.Context())
	if err != nil {
		s.fail(w, "query_range", err)
		return
	}
	width, rollup := rollupWidth(start, end, step)
	var result []any
	for _, item := range series {
		if !sel.matches(item) {
			continue
		}
		var points []promPoint
		if rollup {
			buckets, err := s.store.QueryRollup(r.Context(), item, start, end, width)
			if err != nil {
				s.fail(w, "query_range", err)
				return
			}
			for _, bucket := range buckets {
				if bucket.Count == 0 {
					continue
				}
				points = append(points, promPoint{time: bucket.Start, value: rollupValue(item.Name, bucket)})
			}
		} else {
			samples, err := s.store.QuerySamples(r.Context(), item, start, end)
			if err != nil {
				s.fail(w, "query_range", err)
				return
			}
			for _, sample := range samples {
				points = append(points, promPoint{time: sample.Time, value: sample.Value})
			}
		}
		if len(points) == 0 {
			continue
		}
		result = append(result, map[string]any{
			"metric": metricLabels(item),
			"values": points,
		})
	}
	if result == nil {
		result = []any{}
	}
	promOK(w, map[string]any{"resultType": "matrix", "result": result})
}

func (s *Server) promQuery(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("query")
	at := s.now()
	if raw := r.URL.Query().Get("time"); raw != "" {
		parsed, err := parsePromTime(raw, time.Time{})
		if err != nil {
			promFail(w, err)
			return
		}
		at = parsed
	}
	// Grafana's Prometheus health check queries 1+1 and expects the scalar 2.
	// A literal or an arithmetic expression is a scalar, not a series selector.
	if value, ok, err := evalScalar(q); ok {
		if err != nil {
			promFail(w, err)
			return
		}
		promOK(w, map[string]any{
			"resultType": "scalar",
			"result":     promPoint{time: at, value: value},
		})
		return
	}
	sel, err := parseSelector(q)
	if err != nil {
		promFail(w, err)
		return
	}
	series, err := s.store.ListSeries(r.Context())
	if err != nil {
		s.fail(w, "query", err)
		return
	}
	var result []any
	for _, item := range series {
		if !sel.matches(item) {
			continue
		}
		samples, err := s.store.QuerySamples(r.Context(), item, at.Add(-s.instantQueryLookback()), at.Add(time.Second))
		if err != nil {
			s.fail(w, "query", err)
			return
		}
		if len(samples) == 0 {
			continue
		}
		last := samples[len(samples)-1]
		result = append(result, map[string]any{
			"metric": metricLabels(item),
			"value":  promPoint{time: last.Time, value: last.Value},
		})
	}
	if result == nil {
		result = []any{}
	}
	promOK(w, map[string]any{"resultType": "vector", "result": result})
}

func (s *Server) promLabels(w http.ResponseWriter, r *http.Request) {
	selectors, err := parseMatches(r)
	if err != nil {
		promFail(w, err)
		return
	}
	series, err := s.store.ListSeries(r.Context())
	if err != nil {
		s.fail(w, "labels", err)
		return
	}
	names := map[string]struct{}{}
	for _, item := range series {
		if !anyMatch(selectors, item) {
			continue
		}
		names["__name__"] = struct{}{}
		for _, label := range item.Labels {
			names[label.Name] = struct{}{}
		}
	}
	promOK(w, sortedKeys(names))
}

func (s *Server) promLabelValues(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	selectors, err := parseMatches(r)
	if err != nil {
		promFail(w, err)
		return
	}
	series, err := s.store.ListSeries(r.Context())
	if err != nil {
		s.fail(w, "label values", err)
		return
	}
	values := map[string]struct{}{}
	for _, item := range series {
		if !anyMatch(selectors, item) {
			continue
		}
		if name == "__name__" {
			values[item.Name] = struct{}{}
			continue
		}
		for _, label := range item.Labels {
			if label.Name == name {
				values[label.Value] = struct{}{}
			}
		}
	}
	promOK(w, sortedKeys(values))
}

func (s *Server) promSeries(w http.ResponseWriter, r *http.Request) {
	selectors, err := parseMatches(r)
	if err != nil {
		promFail(w, err)
		return
	}
	series, err := s.store.ListSeries(r.Context())
	if err != nil {
		s.fail(w, "series", err)
		return
	}
	var result []any
	for _, item := range series {
		if !anyMatch(selectors, item) {
			continue
		}
		result = append(result, metricLabels(item))
	}
	if result == nil {
		result = []any{}
	}
	promOK(w, result)
}

func (s *Server) promBuildInfo(w http.ResponseWriter, r *http.Request) {
	promOK(w, map[string]any{
		"version":     version.Version,
		"revision":    version.Commit,
		"application": "barnacle",
	})
}

// instantLookback is how far behind the evaluation time an instant query
// still returns a sample when no SMART collector runs slower than the
// default. Prometheus's five-minute lookback hides hourly series such as
// smart_health_ok. Two default SMART periods keep the latest sample
// visible across one late or missed poll.
func instantLookback() time.Duration {
	period, err := time.ParseDuration(config.DefaultSMARTInterval)
	if err != nil || period <= 0 {
		return 2 * time.Hour
	}
	return 2 * period
}

// instantQueryLookback widens instantLookback to two periods of the
// slowest enabled SMART collector. A configured interval longer than the
// one-hour default would otherwise go stale before the next poll.
func (s *Server) instantQueryLookback() time.Duration {
	lookback := instantLookback()
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, target := range s.cfg.Targets {
		if target.SSH == nil || target.SSH.SMART == nil || !target.SSH.SMART.Enabled {
			continue
		}
		period, err := time.ParseDuration(target.SSH.SMART.Interval)
		if err != nil || period <= 0 || 2*period <= lookback {
			continue
		}
		lookback = 2 * period
	}
	return lookback
}

func rollupValue(name string, bucket storage.Rollup) float64 {
	switch name {
	case model.MetricPingRTTMin:
		return bucket.Min
	case model.MetricPingRTTMax:
		return bucket.Max
	default:
		return bucket.Avg
	}
}

func rollupWidth(start, end time.Time, step time.Duration) (time.Duration, bool) {
	span := end.Sub(start)
	switch {
	case step >= time.Hour || span > 7*24*time.Hour:
		return storage.Rollup1h, true
	case step >= 5*time.Minute || span >= 24*time.Hour:
		return storage.Rollup5m, true
	default:
		return 0, false
	}
}

func metricLabels(series model.Series) map[string]string {
	out := map[string]string{"__name__": series.Name}
	for _, label := range series.Labels {
		out[label.Name] = label.Value
	}
	return out
}

func parseMatches(r *http.Request) ([]selector, error) {
	raw := r.URL.Query()["match[]"]
	var out []selector
	for _, q := range raw {
		sel, err := parseSelector(q)
		if err != nil {
			return nil, err
		}
		out = append(out, sel)
	}
	return out, nil
}

func parsePromTime(raw string, fallback time.Time) (time.Time, error) {
	if raw == "" {
		if fallback.IsZero() {
			return time.Time{}, errPromData("missing time")
		}
		return fallback, nil
	}
	if f, err := strconv.ParseFloat(raw, 64); err == nil && !math.IsNaN(f) && !math.IsInf(f, 0) {
		sec, frac := math.Modf(f)
		return time.Unix(int64(sec), int64(frac*1e9)).UTC(), nil
	}
	if t, err := time.Parse(time.RFC3339Nano, raw); err == nil {
		return t, nil
	}
	return time.Time{}, errPromData("bad time")
}

const maxPromPoints = 11000

func capQueryRange(start, end time.Time, step time.Duration) error {
	if start.IsZero() || end.IsZero() || !start.Before(end) {
		return errPromData("bad range")
	}
	span := end.Sub(start)
	if span > maxCustomWindow {
		return errPromData("range exceeds maximum window")
	}
	if step > 0 {
		points := int(span/step) + 1
		if points > maxPromPoints {
			return errPromData("too many points")
		}
	}
	return nil
}

func parseStep(raw string) (time.Duration, error) {
	if raw == "" {
		return 0, errPromData("missing step")
	}
	if d, err := time.ParseDuration(raw); err == nil && d > 0 {
		return d, nil
	}
	f, err := strconv.ParseFloat(raw, 64)
	if err != nil || f <= 0 || math.IsNaN(f) || math.IsInf(f, 0) {
		return 0, errPromData("bad step")
	}
	return time.Duration(f * float64(time.Second)), nil
}

type promDataError struct{ msg string }

func (e promDataError) Error() string { return e.msg }

func errPromData(msg string) error { return promDataError{msg: msg} }

func promFail(w http.ResponseWriter, err error) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusBadRequest)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"status":    "error",
		"errorType": "bad_data",
		"error":     err.Error(),
	})
}

func promOK(w http.ResponseWriter, data any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	_ = enc.Encode(map[string]any{"status": "success", "data": data})
}

func sortedKeys(set map[string]struct{}) []string {
	out := make([]string, 0, len(set))
	for key := range set {
		out = append(out, key)
	}
	sort.Strings(out)
	return out
}
