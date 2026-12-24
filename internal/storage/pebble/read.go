// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package pebble

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/cockroachdb/pebble/v2"
	"github.com/seanmcadam/barnacle/internal/model"
	"github.com/seanmcadam/barnacle/internal/storage"
)

var errNilScan = errors.New("storage: nil scan")

// SeriesID returns the stable id for series, creating it when needed.
func (d *DB) SeriesID(ctx context.Context, series model.Series) (storage.SeriesID, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if err := d.usable(); err != nil {
		return 0, err
	}
	id, key, found, err := d.lookupSeries(series)
	if err != nil || found {
		return storage.SeriesID(id), err
	}
	b := d.pdb.NewBatch()
	next, err := d.readCounter(metaSeries)
	if err != nil {
		_ = b.Close()
		return 0, err
	}
	next++
	if err := b.Set(key, encodeU64(next), nil); err != nil {
		_ = b.Close()
		return 0, err
	}
	body := append([]byte(nil), key[1:]...)
	if err := b.Set(seriesRevKey(next), body, nil); err != nil {
		_ = b.Close()
		return 0, err
	}
	if err := b.Set(metaKey(metaSeries), encodeU64(next), nil); err != nil {
		_ = b.Close()
		return 0, err
	}
	if err := d.apply(b, true); err != nil {
		return 0, err
	}
	return storage.SeriesID(next), nil
}

// ListSeries returns every series that has been assigned an id.
func (d *DB) ListSeries(ctx context.Context) ([]model.Series, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := d.usable(); err != nil {
		return nil, err
	}
	prefix := []byte{prefixSeriesID}
	var out []model.Series
	err := d.forEach(prefix, prefixSuccessor(prefix), func(k, v []byte) error {
		if _, err := parseSeriesRevKey(k); err != nil {
			return err
		}
		series, err := parseSeriesBody(v)
		if err != nil {
			return err
		}
		out = append(out, series)
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		ai := out[i].CanonicalLabels()
		aj := out[j].CanonicalLabels()
		n := len(ai)
		if len(aj) < n {
			n = len(aj)
		}
		for k := 0; k < n; k++ {
			if ai[k].Name != aj[k].Name {
				return ai[k].Name < aj[k].Name
			}
			if ai[k].Value != aj[k].Value {
				return ai[k].Value < aj[k].Value
			}
		}
		return len(ai) < len(aj)
	})
	return out, nil
}

// QuerySamples returns samples for series in the half-open range.
func (d *DB) QuerySamples(ctx context.Context, series model.Series, start, end time.Time) ([]model.Sample, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := d.usable(); err != nil {
		return nil, err
	}
	if !start.IsZero() && !end.IsZero() && !start.Before(end) {
		return nil, nil
	}
	id, _, found, err := d.lookupSeries(series)
	if err != nil || !found {
		return nil, err
	}
	lower := idPrefix(prefixSample, id)
	upper := prefixSuccessor(lower)
	if !start.IsZero() {
		lower = sampleKey(id, chunkStart(start.UnixNano()))
	}
	if !end.IsZero() {
		upper = sampleKey(id, end.UnixNano())
	}
	var out []model.Sample
	err = d.forEach(lower, upper, func(_, v []byte) error {
		pts, err := decodeChunk(v)
		if err != nil {
			return err
		}
		for _, p := range pts {
			ts := instant(p.t)
			if !inRange(ts, start, end) {
				continue
			}
			out = append(out, model.Sample{Series: series, Time: ts, Value: p.v})
		}
		return nil
	})
	return out, err
}

// LatestSample returns the newest sample strictly before end.
// A zero end is unbounded. ok is false when the series has no such sample.
// The iterator starts at the newest chunk that can hold that point and
// stops at the first chunk with a qualifying sample.
func (d *DB) LatestSample(ctx context.Context, series model.Series, end time.Time) (model.Sample, bool, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return model.Sample{}, false, err
	}
	if err := d.usable(); err != nil {
		return model.Sample{}, false, err
	}
	id, _, found, err := d.lookupSeries(series)
	if err != nil || !found {
		return model.Sample{}, false, err
	}
	pt, ok, _, err := d.latestPoint(id, end)
	if err != nil || !ok {
		return model.Sample{}, false, err
	}
	return model.Sample{Series: series, Time: instant(pt.t), Value: pt.v}, true, nil
}

// EarliestSample returns the oldest sample in series. ok is false when
// the series has no sample. The iterator starts at the oldest chunk and
// stops at the first chunk with a point.
func (d *DB) EarliestSample(ctx context.Context, series model.Series) (model.Sample, bool, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return model.Sample{}, false, err
	}
	if err := d.usable(); err != nil {
		return model.Sample{}, false, err
	}
	id, _, found, err := d.lookupSeries(series)
	if err != nil || !found {
		return model.Sample{}, false, err
	}
	pt, ok, _, err := d.earliestPoint(id)
	if err != nil || !ok {
		return model.Sample{}, false, err
	}
	return model.Sample{Series: series, Time: instant(pt.t), Value: pt.v}, true, nil
}

// latestPoint reads backward from the newest chunk that can contain a
// sample before end. chunks is how many chunks were decoded.
func (d *DB) latestPoint(id uint64, end time.Time) (pt point, ok bool, chunks int, err error) {
	lower := idPrefix(prefixSample, id)
	upper := prefixSuccessor(lower)
	unbounded := end.IsZero()
	if !unbounded {
		upper = sampleKey(id, end.UnixNano())
	}
	iter, err := d.pdb.NewIter(&pebble.IterOptions{
		LowerBound: lower,
		UpperBound: upper,
	})
	if err != nil {
		return point{}, false, 0, fmt.Errorf("storage: iter: %w", err)
	}
	defer func() {
		cerr := iter.Close()
		if err == nil && cerr != nil {
			err = fmt.Errorf("storage: iter: %w", cerr)
		}
	}()
	if !iter.Last() {
		if err = iter.Error(); err != nil {
			return point{}, false, 0, fmt.Errorf("storage: iter: %w", err)
		}
		return point{}, false, 0, nil
	}
	var limit int64
	if !unbounded {
		limit = end.UnixNano()
	}
	for {
		chunks++
		val := append([]byte(nil), iter.Value()...)
		pts, decErr := decodeChunk(val)
		if decErr != nil {
			return point{}, false, chunks, decErr
		}
		if best, found := newestPoint(pts, limit, unbounded); found {
			return best, true, chunks, nil
		}
		if !iter.Prev() {
			break
		}
	}
	if err = iter.Error(); err != nil {
		return point{}, false, chunks, fmt.Errorf("storage: iter: %w", err)
	}
	return point{}, false, chunks, nil
}

// earliestPoint reads forward from the oldest chunk. chunks is how many
// chunks were decoded.
func (d *DB) earliestPoint(id uint64) (pt point, ok bool, chunks int, err error) {
	lower := idPrefix(prefixSample, id)
	upper := prefixSuccessor(lower)
	iter, err := d.pdb.NewIter(&pebble.IterOptions{
		LowerBound: lower,
		UpperBound: upper,
	})
	if err != nil {
		return point{}, false, 0, fmt.Errorf("storage: iter: %w", err)
	}
	defer func() {
		cerr := iter.Close()
		if err == nil && cerr != nil {
			err = fmt.Errorf("storage: iter: %w", cerr)
		}
	}()
	for valid := iter.First(); valid; valid = iter.Next() {
		chunks++
		val := append([]byte(nil), iter.Value()...)
		pts, decErr := decodeChunk(val)
		if decErr != nil {
			return point{}, false, chunks, decErr
		}
		if best, found := oldestPoint(pts); found {
			return best, true, chunks, nil
		}
	}
	if err = iter.Error(); err != nil {
		return point{}, false, chunks, fmt.Errorf("storage: iter: %w", err)
	}
	return point{}, false, chunks, nil
}

// oldestPoint is the earliest point in pts.
func oldestPoint(pts []point) (point, bool) {
	var best point
	found := false
	for _, p := range pts {
		if !found || p.t < best.t {
			best = p
			found = true
		}
	}
	return best, found
}

// newestPoint is the latest point in pts. When unbounded is false, points
// at or after limit are excluded, matching QuerySamples' half-open end.
func newestPoint(pts []point, limit int64, unbounded bool) (point, bool) {
	var best point
	found := false
	for _, p := range pts {
		if !unbounded && p.t >= limit {
			continue
		}
		if !found || p.t >= best.t {
			best = p
			found = true
		}
	}
	return best, found
}

// QueryRollup returns min/avg/max buckets of width that overlap the range.
func (d *DB) QueryRollup(ctx context.Context, series model.Series, start, end time.Time, width time.Duration) ([]storage.Rollup, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := d.usable(); err != nil {
		return nil, err
	}
	kind, widthNS, err := rollupKind(width)
	if err != nil {
		return nil, err
	}
	if !start.IsZero() && !end.IsZero() && !start.Before(end) {
		return nil, nil
	}
	id, _, found, err := d.lookupSeries(series)
	if err != nil || !found {
		return nil, err
	}
	lower := idPrefix(kind, id)
	upper := prefixSuccessor(lower)
	if !start.IsZero() {
		lower = rollupKey(kind, id, alignDown(start.UnixNano(), widthNS))
	}
	if !end.IsZero() {
		upper = rollupKey(kind, id, end.UnixNano())
	}
	var out []storage.Rollup
	err = d.forEach(lower, upper, func(k, v []byte) error {
		_, _, bucket, err := parseRollupKey(k)
		if err != nil {
			return err
		}
		bStart := instant(bucket)
		bEnd := bStart.Add(time.Duration(widthNS))
		min, max, sum, count, err := decodeRollup(v)
		if err != nil {
			return err
		}
		out = append(out, storage.Rollup{
			Start: bStart,
			End:   bEnd,
			Min:   min,
			Avg:   sum / float64(count),
			Max:   max,
			Count: int(count),
		})
		return nil
	})
	return out, err
}

func rollupKind(width time.Duration) (byte, int64, error) {
	switch width {
	case storage.Rollup5m:
		return prefixRollup5m, int64(storage.Rollup5m), nil
	case storage.Rollup1h:
		return prefixRollup1h, int64(storage.Rollup1h), nil
	default:
		return 0, 0, fmt.Errorf("storage: rollup width %s", width)
	}
}

// ListLogs returns events in the time range, ordered by time.
func (d *DB) ListLogs(ctx context.Context, start, end time.Time) ([]model.LogEvent, error) {
	return d.ListLogsTail(ctx, start, end, 0)
}

// ListLogsTail returns the newest limit events in the time range, ordered
// by time. The walk starts at the end of the range and stops at limit.
func (d *DB) ListLogsTail(ctx context.Context, start, end time.Time, limit int) ([]model.LogEvent, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := d.usable(); err != nil {
		return nil, err
	}
	if !start.IsZero() && !end.IsZero() && !start.Before(end) {
		return nil, nil
	}
	lower := []byte{prefixLog}
	upper := prefixSuccessor(lower)
	var err error
	if !start.IsZero() {
		lower = keyTimeSeq(prefixLog, start.UnixNano(), 0)
	}
	if !end.IsZero() {
		upper = keyTimeSeq(prefixLog, end.UnixNano(), 0)
	}
	iter, err := d.pdb.NewIter(&pebble.IterOptions{LowerBound: lower, UpperBound: upper})
	if err != nil {
		return nil, fmt.Errorf("storage: iter: %w", err)
	}
	defer func() { _ = iter.Close() }()
	var rev []model.LogEvent
	for valid := iter.Last(); valid; valid = iter.Prev() {
		ts, _, err := parseTimeSeq(prefixLog, iter.Key())
		if err != nil {
			return nil, err
		}
		event, err := decodeLog(iter.Value(), instant(ts))
		if err != nil {
			return nil, err
		}
		rev = append(rev, event)
		if limit > 0 && len(rev) == limit {
			break
		}
	}
	if err := iter.Error(); err != nil {
		return nil, fmt.Errorf("storage: iter: %w", err)
	}
	out := make([]model.LogEvent, len(rev))
	for i := range rev {
		out[len(rev)-1-i] = rev[i]
	}
	return out, nil
}

// ScanLogs calls fn for each event in the time range, ordered by time.
func (d *DB) ScanLogs(ctx context.Context, start, end time.Time, fn func(model.LogEvent) error) error {
	if fn == nil {
		return errNilScan
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.queryTimed(ctx, prefixLog, start, end, func(ts int64, v []byte) error {
		event, err := decodeLog(v, instant(ts))
		if err != nil {
			return err
		}
		return fn(event)
	})
}

// QueryLogs returns events for host and severity, ordered by time.
func (d *DB) QueryLogs(ctx context.Context, host string, severity int, start, end time.Time) ([]model.LogEvent, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := d.usable(); err != nil {
		return nil, err
	}
	if !start.IsZero() && !end.IsZero() && !start.Before(end) {
		return nil, nil
	}
	sev, err := fitInt32(severity)
	if err != nil {
		return nil, err
	}
	lower, err := logIndexPrefix(host, sev)
	if err != nil {
		return nil, err
	}
	upper := prefixSuccessor(lower)
	if !start.IsZero() {
		lower, err = logIndexKey(host, sev, start.UnixNano(), 0)
		if err != nil {
			return nil, err
		}
	}
	if !end.IsZero() {
		upper, err = logIndexKey(host, sev, end.UnixNano(), 0)
		if err != nil {
			return nil, err
		}
	}
	var out []model.LogEvent
	err = d.forEach(lower, upper, func(k, v []byte) error {
		_, _, ts, _, err := parseLogIndexKey(k)
		if err != nil {
			return err
		}
		event, err := decodeLog(v, instant(ts))
		if err != nil {
			return err
		}
		out = append(out, event)
		return nil
	})
	return out, err
}

// ListOutages returns outages for target, ordered by start.
func (d *DB) ListOutages(ctx context.Context, target string) ([]model.Outage, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := d.usable(); err != nil {
		return nil, err
	}
	target = canonicalStoreTarget(target)
	ip, iface := splitOutageTarget(target)
	prefix, err := outagePrefix(ip, iface)
	if err != nil {
		return nil, err
	}
	var out []model.Outage
	err = d.forEach(prefix, prefixSuccessor(prefix), func(k, v []byte) error {
		got, start, err := parseOutageKey(k)
		if err != nil {
			return err
		}
		if got != target {
			return nil
		}
		end, err := decodeOutageEnd(v)
		if err != nil {
			return err
		}
		out = append(out, model.Outage{Target: target, Start: instant(start), End: end})
		return nil
	})
	return out, err
}

// QueryAlerts returns alerts in the time range, ordered by time.
func (d *DB) QueryAlerts(ctx context.Context, start, end time.Time) ([]model.Alert, error) {
	var out []model.Alert
	err := d.ScanAlerts(ctx, start, end, func(alert model.Alert) error {
		out = append(out, alert)
		return nil
	})
	return out, err
}

// ScanAlerts calls fn for each alert in the time range, ordered by time.
func (d *DB) ScanAlerts(ctx context.Context, start, end time.Time, fn func(model.Alert) error) error {
	if fn == nil {
		return errNilScan
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.queryTimed(ctx, prefixAlert, start, end, func(ts int64, v []byte) error {
		alert, err := decodeAlert(v, instant(ts))
		if err != nil {
			return err
		}
		return fn(alert)
	})
}

// QueryTraps returns traps in the time range, ordered by time.
func (d *DB) QueryTraps(ctx context.Context, start, end time.Time) ([]model.TrapEvent, error) {
	var out []model.TrapEvent
	err := d.ScanTraps(ctx, start, end, func(trap model.TrapEvent) error {
		out = append(out, trap)
		return nil
	})
	return out, err
}

// ScanTraps calls fn for each trap in the time range, ordered by time.
func (d *DB) ScanTraps(ctx context.Context, start, end time.Time, fn func(model.TrapEvent) error) error {
	if fn == nil {
		return errNilScan
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.queryTimed(ctx, prefixTrap, start, end, func(ts int64, v []byte) error {
		trap, err := decodeTrap(v, instant(ts))
		if err != nil {
			return err
		}
		return fn(trap)
	})
}

func (d *DB) queryTimed(ctx context.Context, kind byte, start, end time.Time, fn func(ts int64, v []byte) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := d.usable(); err != nil {
		return err
	}
	if !start.IsZero() && !end.IsZero() && !start.Before(end) {
		return nil
	}
	lower := []byte{kind}
	upper := prefixSuccessor(lower)
	if !start.IsZero() {
		lower = keyTimeSeq(kind, start.UnixNano(), 0)
	}
	if !end.IsZero() {
		upper = keyTimeSeq(kind, end.UnixNano(), 0)
	}
	return d.forEach(lower, upper, func(k, v []byte) error {
		ts, _, err := parseTimeSeq(kind, k)
		if err != nil {
			return err
		}
		return fn(ts, v)
	})
}
