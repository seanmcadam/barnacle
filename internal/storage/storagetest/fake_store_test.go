// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package storagetest

import (
	"context"
	"errors"
	"math"
	"sort"
	"sync"
	"time"

	"github.com/seanmcadam/barnacle/internal/model"
	"github.com/seanmcadam/barnacle/internal/storage"
)

// fakeStore is an in-memory Store used to drive helper failure branches.
// sabotage names the first result the helper should see as wrong.
type fakeStore struct {
	mu       sync.Mutex
	sabotage string

	nextID  storage.SeriesID
	ids     map[string]storage.SeriesID
	series  map[storage.SeriesID]model.Series
	samples map[storage.SeriesID][]model.Sample
	logs    []model.LogEvent
	alerts  []model.Alert
	traps   []model.TrapEvent
	outages []model.Outage
	blobs   []model.Blob
	meta    map[string]model.TargetMeta
}

func newFakeStore(sabotage string) *fakeStore {
	return &fakeStore{
		sabotage: sabotage,
		nextID:   1,
		ids:      map[string]storage.SeriesID{},
		series:   map[storage.SeriesID]model.Series{},
		samples:  map[storage.SeriesID][]model.Sample{},
		meta:     map[string]model.TargetMeta{},
	}
}

func seriesKey(s model.Series) string {
	labels := s.CanonicalLabels()
	key := s.Name
	for _, label := range labels {
		key += "\x00" + label.Name + "\x00" + label.Value
	}
	return key
}

func canonTarget(target string) string {
	if ip, err := model.CanonicalIP(target); err == nil {
		return ip
	}
	if device, check, ok := model.SplitCheckTarget(target); ok {
		if ip, err := model.CanonicalIP(device); err == nil {
			return model.CheckTarget(ip, check)
		}
		return target
	}
	device, iface, ok := model.SplitLinkTarget(target)
	if !ok {
		return target
	}
	if ip, err := model.CanonicalIP(device); err == nil {
		return model.LinkTarget(ip, iface)
	}
	return target
}

func canonSource(source string) string {
	if ip, err := model.CanonicalIP(source); err == nil {
		return ip
	}
	return source
}

func inHalfOpen(ts, start, end time.Time) bool {
	if !start.IsZero() && ts.Before(start) {
		return false
	}
	if !end.IsZero() && !ts.Before(end) {
		return false
	}
	return true
}

func (s *fakeStore) SeriesID(ctx context.Context, series model.Series) (storage.SeriesID, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.sabotage == "series-id-error" {
		return 0, errors.New("series id")
	}
	key := seriesKey(series)
	if id, ok := s.ids[key]; ok {
		if s.sabotage == "series-id-changed" {
			return id + 1, nil
		}
		return id, nil
	}
	id := s.nextID
	s.nextID++
	if s.sabotage == "series-id-zero" {
		return 0, nil
	}
	if s.sabotage == "series-id-collide" {
		id = 1
	}
	s.ids[key] = id
	s.series[id] = series
	return id, nil
}

func (s *fakeStore) ListSeries(ctx context.Context) ([]model.Series, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.sabotage == "list-series-error" {
		return nil, errors.New("list series")
	}
	if s.sabotage == "list-series-empty" {
		return nil, nil
	}
	out := make([]model.Series, 0, len(s.series))
	for _, series := range s.series {
		out = append(out, series)
	}
	return out, nil
}

func (s *fakeStore) AppendSamples(ctx context.Context, samples []model.Sample) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.sabotage == "append-samples-error" {
		return errors.New("append samples")
	}
	if s.sabotage == "append-samples-drop" {
		return nil
	}
	for _, sample := range samples {
		key := seriesKey(sample.Series)
		id, ok := s.ids[key]
		if !ok {
			id = s.nextID
			s.nextID++
			s.ids[key] = id
			s.series[id] = sample.Series
		}
		replaced := false
		cur := s.samples[id]
		for i := range cur {
			if cur[i].Time.Equal(sample.Time) {
				cur[i] = sample
				replaced = true
				break
			}
		}
		if !replaced {
			cur = append(cur, sample)
		}
		sort.Slice(cur, func(i, j int) bool { return cur[i].Time.Before(cur[j].Time) })
		s.samples[id] = cur
	}
	return nil
}

func (s *fakeStore) QuerySamples(ctx context.Context, series model.Series, start, end time.Time) ([]model.Sample, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.sabotage == "query-samples-error" {
		return nil, errors.New("query samples")
	}
	if s.sabotage == "query-samples-empty" {
		return nil, nil
	}
	id, ok := s.ids[seriesKey(series)]
	if !ok {
		return nil, nil
	}
	var out []model.Sample
	for _, sample := range s.samples[id] {
		if inHalfOpen(sample.Time, start, end) {
			if s.sabotage == "query-samples-wrong" {
				sample.Value = sample.Value + 1
			}
			out = append(out, sample)
		}
	}
	return out, nil
}

func (s *fakeStore) LatestSample(ctx context.Context, series model.Series, end time.Time) (model.Sample, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.sabotage == "latest-error" {
		return model.Sample{}, false, errors.New("latest")
	}
	id, ok := s.ids[seriesKey(series)]
	if !ok {
		if s.sabotage == "latest-missing-present" {
			return model.Sample{Series: series, Value: 1}, true, nil
		}
		return model.Sample{}, false, nil
	}
	var best model.Sample
	found := false
	for _, sample := range s.samples[id] {
		if !end.IsZero() && !sample.Time.Before(end) {
			continue
		}
		if !found || sample.Time.After(best.Time) {
			best = sample
			found = true
		}
	}
	if s.sabotage == "latest-wrong" && found {
		best.Value++
		return best, true, nil
	}
	if s.sabotage == "latest-absent" {
		return model.Sample{}, false, nil
	}
	return best, found, nil
}

func (s *fakeStore) EarliestSample(ctx context.Context, series model.Series) (model.Sample, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.sabotage == "earliest-error" {
		return model.Sample{}, false, errors.New("earliest")
	}
	id, ok := s.ids[seriesKey(series)]
	if !ok {
		if s.sabotage == "earliest-missing-present" {
			return model.Sample{Series: series, Value: 1}, true, nil
		}
		return model.Sample{}, false, nil
	}
	samples := s.samples[id]
	if len(samples) == 0 {
		return model.Sample{}, false, nil
	}
	best := samples[0]
	for _, sample := range samples[1:] {
		if sample.Time.Before(best.Time) {
			best = sample
		}
	}
	if s.sabotage == "earliest-wrong" {
		best.Value++
	}
	return best, true, nil
}

func (s *fakeStore) QueryRollup(ctx context.Context, series model.Series, start, end time.Time, width time.Duration) ([]storage.Rollup, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if width != storage.Rollup5m && width != storage.Rollup1h {
		return nil, errors.New("bad width")
	}
	if s.sabotage == "rollup-error" {
		return nil, errors.New("rollup")
	}
	if s.sabotage == "rollup-width-ok" {
		return nil, nil
	}
	id, ok := s.ids[seriesKey(series)]
	if !ok {
		return nil, nil
	}
	type acc struct {
		min, max, sum float64
		count         int
	}
	buckets := map[int64]*acc{}
	for _, sample := range s.samples[id] {
		if math.IsNaN(sample.Value) {
			continue
		}
		bucket := sample.Time.UTC().Truncate(width)
		bucketEnd := bucket.Add(width)
		if !start.IsZero() && !bucketEnd.After(start) {
			continue
		}
		if !end.IsZero() && !bucket.Before(end) {
			continue
		}
		a := buckets[bucket.UnixNano()]
		if a == nil {
			a = &acc{min: sample.Value, max: sample.Value}
			buckets[bucket.UnixNano()] = a
		}
		if sample.Value < a.min {
			a.min = sample.Value
		}
		if sample.Value > a.max {
			a.max = sample.Value
		}
		a.sum += sample.Value
		a.count++
	}
	var out []storage.Rollup
	for nano, a := range buckets {
		startAt := time.Unix(0, nano).UTC()
		avg := a.sum / float64(a.count)
		if s.sabotage == "rollup-wrong" {
			avg++
		}
		out = append(out, storage.Rollup{
			Start: startAt, End: startAt.Add(width),
			Min: a.min, Avg: avg, Max: a.max, Count: a.count,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Start.Before(out[j].Start) })
	if s.sabotage == "rollup-empty" {
		return nil, nil
	}
	if s.sabotage == "rollup-nan-kept" && len(out) == 0 {
		return []storage.Rollup{{Start: start, End: start.Add(width), Count: 1}}, nil
	}
	return out, nil
}

func (s *fakeStore) DeleteRange(ctx context.Context, horizon time.Time) error {
	return s.Retain(ctx, horizon, horizon)
}

func (s *fakeStore) Retain(ctx context.Context, samplesHorizon, eventsHorizon time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.sabotage == "retain-error" {
		return errors.New("retain")
	}
	if s.sabotage == "retain-noop" {
		return nil
	}
	for id, samples := range s.samples {
		var kept []model.Sample
		for _, sample := range samples {
			if !sample.Time.Before(samplesHorizon) {
				kept = append(kept, sample)
			}
		}
		s.samples[id] = kept
	}
	var logs []model.LogEvent
	for _, event := range s.logs {
		if !event.Time.Before(eventsHorizon) {
			logs = append(logs, event)
		}
	}
	s.logs = logs
	var alerts []model.Alert
	for _, alert := range s.alerts {
		if !alert.Time.Before(eventsHorizon) {
			alerts = append(alerts, alert)
		}
	}
	s.alerts = alerts
	var traps []model.TrapEvent
	for _, trap := range s.traps {
		if !trap.Time.Before(eventsHorizon) {
			traps = append(traps, trap)
		}
	}
	s.traps = traps
	var outages []model.Outage
	for _, outage := range s.outages {
		if outage.End.IsZero() || !outage.End.Before(samplesHorizon) {
			outages = append(outages, outage)
		}
	}
	s.outages = outages
	var blobs []model.Blob
	for _, blob := range s.blobs {
		if !blob.Time.Before(samplesHorizon) {
			blobs = append(blobs, blob)
		}
	}
	s.blobs = blobs
	return nil
}

func (s *fakeStore) AppendLogs(ctx context.Context, events []model.LogEvent) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.sabotage == "append-logs-error" {
		return errors.New("append logs")
	}
	s.logs = append(s.logs, events...)
	sort.Slice(s.logs, func(i, j int) bool { return s.logs[i].Time.Before(s.logs[j].Time) })
	return nil
}

func (s *fakeStore) QueryLogs(ctx context.Context, host string, severity int, start, end time.Time) ([]model.LogEvent, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.sabotage == "query-logs-error" {
		return nil, errors.New("query logs")
	}
	var out []model.LogEvent
	for _, event := range s.logs {
		if event.Host == host && event.Severity == severity && inHalfOpen(event.Time, start, end) {
			out = append(out, event)
		}
	}
	if s.sabotage == "query-logs-wrong" {
		return nil, nil
	}
	return out, nil
}

func (s *fakeStore) ListLogs(ctx context.Context, start, end time.Time) ([]model.LogEvent, error) {
	return s.ListLogsTail(ctx, start, end, 0)
}

func (s *fakeStore) ListLogsTail(ctx context.Context, start, end time.Time, limit int) ([]model.LogEvent, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.sabotage == "list-logs-error" {
		return nil, errors.New("list logs")
	}
	var out []model.LogEvent
	for _, event := range s.logs {
		if inHalfOpen(event.Time, start, end) {
			out = append(out, event)
		}
	}
	if limit > 0 && len(out) > limit {
		out = out[len(out)-limit:]
	}
	if s.sabotage == "list-logs-wrong" {
		return nil, nil
	}
	return out, nil
}

func (s *fakeStore) ScanLogs(ctx context.Context, start, end time.Time, fn func(model.LogEvent) error) error {
	if fn == nil {
		return errors.New("nil scan")
	}
	s.mu.Lock()
	events := append([]model.LogEvent(nil), s.logs...)
	s.mu.Unlock()
	if s.sabotage == "scan-logs-error" {
		return errors.New("scan logs")
	}
	if s.sabotage == "scan-logs-ignore-stop" {
		for _, event := range events {
			if inHalfOpen(event.Time, start, end) {
				_ = fn(event)
			}
		}
		return nil
	}
	for _, event := range events {
		if !inHalfOpen(event.Time, start, end) {
			continue
		}
		if err := fn(event); err != nil {
			return err
		}
	}
	return nil
}

func (s *fakeStore) PutOutage(ctx context.Context, outage model.Outage) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.sabotage == "put-outage-error" {
		return errors.New("put outage")
	}
	outage.Target = canonTarget(outage.Target)
	for i, existing := range s.outages {
		if existing.Target == outage.Target && existing.Start.Equal(outage.Start) {
			s.outages[i] = outage
			return nil
		}
	}
	s.outages = append(s.outages, outage)
	return nil
}

func (s *fakeStore) ListOutages(ctx context.Context, target string) ([]model.Outage, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.sabotage == "list-outages-error" {
		return nil, errors.New("list outages")
	}
	target = canonTarget(target)
	var out []model.Outage
	for _, outage := range s.outages {
		if outage.Target == target {
			if s.sabotage == "list-outages-wrong" {
				outage.Target = "wrong"
				outage.End = outage.Start
			}
			out = append(out, outage)
		}
	}
	if s.sabotage == "list-outages-empty" {
		return nil, nil
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Start.Before(out[j].Start) })
	return out, nil
}

func (s *fakeStore) AppendAlerts(ctx context.Context, alerts []model.Alert) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.sabotage == "append-alerts-error" {
		return errors.New("append alerts")
	}
	for _, alert := range alerts {
		alert.Target = canonSource(alert.Target)
		s.alerts = append(s.alerts, alert)
	}
	return nil
}

func (s *fakeStore) QueryAlerts(ctx context.Context, start, end time.Time) ([]model.Alert, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.sabotage == "query-alerts-error" {
		return nil, errors.New("query alerts")
	}
	var out []model.Alert
	for _, alert := range s.alerts {
		if inHalfOpen(alert.Time, start, end) {
			out = append(out, alert)
		}
	}
	if s.sabotage == "query-alerts-wrong" {
		return nil, nil
	}
	return out, nil
}

func (s *fakeStore) ScanAlerts(ctx context.Context, start, end time.Time, fn func(model.Alert) error) error {
	if fn == nil {
		if s.sabotage == "nil-scan-ok" {
			return nil
		}
		return errors.New("nil scan")
	}
	s.mu.Lock()
	alerts := append([]model.Alert(nil), s.alerts...)
	s.mu.Unlock()
	if s.sabotage == "scan-alerts-wrong" {
		return nil
	}
	for _, alert := range alerts {
		if !inHalfOpen(alert.Time, start, end) {
			continue
		}
		if err := fn(alert); err != nil {
			return err
		}
	}
	return nil
}

func (s *fakeStore) AppendTraps(ctx context.Context, traps []model.TrapEvent) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.sabotage == "append-traps-error" {
		return errors.New("append traps")
	}
	for _, trap := range traps {
		trap.Source = canonSource(trap.Source)
		s.traps = append(s.traps, trap)
	}
	sort.Slice(s.traps, func(i, j int) bool { return s.traps[i].Time.Before(s.traps[j].Time) })
	return nil
}

func (s *fakeStore) QueryTraps(ctx context.Context, start, end time.Time) ([]model.TrapEvent, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.sabotage == "query-traps-error" {
		return nil, errors.New("query traps")
	}
	var out []model.TrapEvent
	for _, trap := range s.traps {
		if inHalfOpen(trap.Time, start, end) {
			out = append(out, trap)
		}
	}
	if s.sabotage == "query-traps-wrong" {
		return nil, nil
	}
	return out, nil
}

func (s *fakeStore) QueryTrapsBySource(ctx context.Context, source string, start, end time.Time, limit int) ([]model.TrapEvent, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.sabotage == "traps-by-source-error" {
		return nil, errors.New("traps by source")
	}
	source = canonSource(source)
	var matched []model.TrapEvent
	for _, trap := range s.traps {
		if trap.Source == source && inHalfOpen(trap.Time, start, end) {
			matched = append(matched, trap)
		}
	}
	sort.Slice(matched, func(i, j int) bool { return matched[i].Time.After(matched[j].Time) })
	if limit > 0 && len(matched) > limit {
		matched = matched[:limit]
	}
	if s.sabotage == "traps-by-source-wrong" {
		return nil, nil
	}
	return matched, nil
}

func (s *fakeStore) ScanTraps(ctx context.Context, start, end time.Time, fn func(model.TrapEvent) error) error {
	if fn == nil {
		if s.sabotage == "nil-scan-ok" {
			return nil
		}
		return errors.New("nil scan")
	}
	s.mu.Lock()
	traps := append([]model.TrapEvent(nil), s.traps...)
	s.mu.Unlock()
	if s.sabotage == "scan-traps-wrong" {
		return nil
	}
	for _, trap := range traps {
		if !inHalfOpen(trap.Time, start, end) {
			continue
		}
		if err := fn(trap); err != nil {
			return err
		}
	}
	return nil
}

func (s *fakeStore) PutBlob(ctx context.Context, blob model.Blob) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.sabotage == "put-blob-error" {
		return errors.New("put blob")
	}
	blob.Target = canonSource(blob.Target)
	s.blobs = append(s.blobs, blob)
	return nil
}

func (s *fakeStore) LatestBlob(ctx context.Context, target, kind string) (model.Blob, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.sabotage == "latest-blob-error" {
		return model.Blob{}, false, errors.New("latest blob")
	}
	target = canonSource(target)
	var best model.Blob
	found := false
	for _, blob := range s.blobs {
		if blob.Target == target && blob.Kind == kind {
			if !found || blob.Time.After(best.Time) {
				best = blob
				found = true
			}
		}
	}
	if s.sabotage == "latest-blob-wrong" && found {
		best.Data = []byte("wrong")
	}
	if s.sabotage == "latest-blob-kept" {
		return model.Blob{Data: []byte("old")}, true, nil
	}
	return best, found, nil
}

func (s *fakeStore) SchemaVersion(ctx context.Context) (string, error) {
	if s.sabotage == "schema-error" {
		return "", errors.New("schema")
	}
	if s.sabotage == "schema-wrong" {
		return "v0", nil
	}
	return storage.SchemaVersion, nil
}

func (s *fakeStore) PutTargetMeta(ctx context.Context, meta model.TargetMeta) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.sabotage == "put-meta-error" {
		return errors.New("put meta")
	}
	ip, err := model.CanonicalIP(meta.IP)
	if err != nil {
		if s.sabotage == "put-meta-hostname-ok" {
			return nil
		}
		return err
	}
	meta.IP = ip
	s.meta[ip] = meta
	return nil
}

func (s *fakeStore) GetTargetMeta(ctx context.Context, ip string) (model.TargetMeta, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.sabotage == "get-meta-error" {
		return model.TargetMeta{}, false, errors.New("get meta")
	}
	canon, err := model.CanonicalIP(ip)
	if err != nil {
		return model.TargetMeta{}, false, err
	}
	meta, ok := s.meta[canon]
	if s.sabotage == "get-meta-wrong" && ok {
		meta.Name = "wrong"
	}
	return meta, ok, nil
}

func (s *fakeStore) Close() error {
	if s.sabotage == "close-error" {
		return errors.New("close")
	}
	return nil
}
