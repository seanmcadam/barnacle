// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package pebble

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"math"
	"time"

	"github.com/cockroachdb/pebble/v2"
	"github.com/seanmcadam/barnacle/internal/model"
	"github.com/seanmcadam/barnacle/internal/storage"
)

// AppendSamples writes every sample in one batch and syncs it.
func (d *DB) AppendSamples(ctx context.Context, samples []model.Sample) error {
	return d.appendSamples(ctx, samples, true)
}

// appendSamples is AppendSamples with an explicit sync. The crash test
// passes false so the batch stays in the process and is absent after a
// simulated power loss. Callers must hold no lock; this method takes it.
func (d *DB) appendSamples(ctx context.Context, samples []model.Sample, sync bool) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := d.usable(); err != nil {
		return err
	}
	if len(samples) == 0 {
		return nil
	}
	order, by, err := d.groupSamples(samples)
	if err != nil {
		return err
	}
	b := d.pdb.NewBatch()
	next, err := d.readCounter(metaSeries)
	if err != nil {
		_ = b.Close()
		return err
	}
	fresh := 0
	for _, ks := range order {
		acc := by[ks]
		if acc.fresh {
			fresh++
			next++
			acc.id = next
			if err := b.Set(acc.key, encodeU64(acc.id), nil); err != nil {
				_ = b.Close()
				return err
			}
			body := append([]byte(nil), acc.key[1:]...)
			if err := b.Set(seriesRevKey(acc.id), body, nil); err != nil {
				_ = b.Close()
				return err
			}
		}
		if err := d.writeChunks(b, acc); err != nil {
			_ = b.Close()
			return err
		}
	}
	if fresh > 0 {
		if err := b.Set(metaKey(metaSeries), encodeU64(next), nil); err != nil {
			_ = b.Close()
			return err
		}
	}
	return d.apply(b, sync)
}

type seriesAcc struct {
	id       uint64
	key      []byte
	fresh    bool
	incoming map[int64][]point
}

func (d *DB) groupSamples(samples []model.Sample) ([]string, map[string]*seriesAcc, error) {
	var order []string
	by := make(map[string]*seriesAcc)
	for _, sample := range samples {
		key, err := seriesIndexKey(sample.Series)
		if err != nil {
			return nil, nil, err
		}
		ks := string(key)
		acc, ok := by[ks]
		if !ok {
			id, found, err := d.lookupID(key)
			if err != nil {
				return nil, nil, err
			}
			acc = &seriesAcc{key: key, incoming: map[int64][]point{}}
			if found {
				acc.id = id
			} else {
				acc.fresh = true
			}
			by[ks] = acc
			order = append(order, ks)
		}
		ts := sample.Time.UnixNano()
		acc.incoming[chunkStart(ts)] = append(acc.incoming[chunkStart(ts)], point{t: ts, v: sample.Value})
	}
	return order, by, nil
}

func (d *DB) lookupID(key []byte) (uint64, bool, error) {
	val, err := d.get(key)
	if err != nil || val == nil {
		return 0, false, err
	}
	id, err := decodeU64(val)
	if err != nil {
		return 0, false, err
	}
	return id, true, nil
}

func (d *DB) lookupSeries(series model.Series) (uint64, []byte, bool, error) {
	key, err := seriesIndexKey(series)
	if err != nil {
		return 0, nil, false, err
	}
	id, found, err := d.lookupID(key)
	return id, key, found, err
}

type bucketKey struct {
	kind  byte
	start int64
}

func (d *DB) writeChunks(b *pebble.Batch, acc *seriesAcc) error {
	mergedAt := make(map[int64][]point, len(acc.incoming))
	touched := make(map[bucketKey]struct{})
	for cs, incoming := range acc.incoming {
		existing, oldKeys, err := d.windowChunks(acc.id, cs)
		if err != nil {
			return err
		}
		merged := mergePoints(existing, incoming)
		if err := d.putWindow(b, acc.id, cs, merged, oldKeys); err != nil {
			return err
		}
		mergedAt[cs] = merged
		for _, p := range incoming {
			for _, spec := range rollupSpecs {
				touched[bucketKey{spec.kind, alignDown(p.t, spec.width)}] = struct{}{}
			}
		}
	}
	for bk := range touched {
		pts := mergedAt[chunkStart(bk.start)]
		min, max, sum, count, ok := rollupOf(pts, bk.start, specWidth(bk.kind))
		key := rollupKey(bk.kind, acc.id, bk.start)
		if !ok {
			if err := b.Delete(key, nil); err != nil {
				return err
			}
			continue
		}
		if err := b.Set(key, encodeRollup(min, max, sum, count), nil); err != nil {
			return err
		}
	}
	return nil
}

type rollupSpec struct {
	kind  byte
	width int64
}

var rollupSpecs = []rollupSpec{
	{prefixRollup5m, int64(storage.Rollup5m)},
	{prefixRollup1h, int64(storage.Rollup1h)},
}

func specWidth(kind byte) int64 {
	if kind == prefixRollup1h {
		return int64(storage.Rollup1h)
	}
	return int64(storage.Rollup5m)
}

// rollupOf aggregates points in [start, start+width). p.t-start is used
// instead of start+width so a bucket near the end of int64 does not overflow.
func rollupOf(points []point, start, width int64) (min, max, sum float64, count uint32, ok bool) {
	first := true
	for _, p := range points {
		if p.t < start || p.t-start >= width {
			continue
		}
		if math.IsNaN(p.v) {
			continue
		}
		if first || p.v < min {
			min = p.v
		}
		if first || p.v > max {
			max = p.v
		}
		sum += p.v
		count++
		first = false
	}
	return min, max, sum, count, count > 0
}

// DeleteRange removes samples, rollups, logs, alerts, and traps strictly
// before horizon, and closed outages that ended before horizon.
func (d *DB) DeleteRange(ctx context.Context, horizon time.Time) error {
	return d.Retain(ctx, horizon, horizon)
}

// Retain removes samples and rollups strictly before samplesHorizon,
// logs, alerts, and traps strictly before eventsHorizon, and closed
// outages that ended before samplesHorizon.
func (d *DB) Retain(ctx context.Context, samplesHorizon, eventsHorizon time.Time) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := d.usable(); err != nil {
		return err
	}
	eh := eventsHorizon.UnixNano()
	// Primary log and trap keys are deleted with their index rows in the
	// same batch so QueryLogs and QueryTrapsBySource cannot lose events
	// that ListLogs and ScanTraps still return.
	if err := d.deleteExpiredLogs(eh); err != nil {
		return err
	}
	if err := d.deleteExpiredTraps(eh); err != nil {
		return err
	}
	// Drop index rows whose primary event is already gone.
	if err := d.deleteLogIndex(eh); err != nil {
		return err
	}
	if err := d.deleteTrapIndex(eh); err != nil {
		return err
	}
	b := d.pdb.NewBatch()
	if err := d.deleteSamples(b, samplesHorizon.UnixNano()); err != nil {
		_ = b.Close()
		return err
	}
	if err := deleteTimePrefix(b, prefixAlert, eh); err != nil {
		_ = b.Close()
		return err
	}
	if err := d.deleteOutages(b, samplesHorizon.UnixNano()); err != nil {
		_ = b.Close()
		return err
	}
	if err := d.deleteBlobs(b, samplesHorizon.UnixNano()); err != nil {
		_ = b.Close()
		return err
	}
	// Intermediate log, trap, and leftover-index batches commit without
	// sync. This final commit fsyncs the WAL, including those writes.
	return d.apply(b, true)
}

func deleteTimePrefix(b *pebble.Batch, kind byte, horizon int64) error {
	lower := keyTimeSeq(kind, math.MinInt64, 0)
	upper := keyTimeSeq(kind, horizon, 0)
	if bytes.Compare(lower, upper) >= 0 {
		return nil
	}
	return b.DeleteRange(lower, upper, nil)
}

func (d *DB) deleteSamples(b *pebble.Batch, h int64) error {
	ids, err := d.seriesIDs()
	if err != nil {
		return err
	}
	cstart := chunkStart(h)
	for _, id := range ids {
		lower := sampleKey(id, math.MinInt64)
		upper := sampleKey(id, cstart)
		if bytes.Compare(lower, upper) < 0 {
			if err := b.DeleteRange(lower, upper, nil); err != nil {
				return err
			}
		}
		var kept []point
		if h > cstart {
			pts, oldKeys, err := d.windowChunks(id, cstart)
			if err != nil {
				return err
			}
			kept = make([]point, 0, len(pts))
			for _, p := range pts {
				if p.t >= h {
					kept = append(kept, p)
				}
			}
			if len(kept) != len(pts) {
				if err := d.putWindow(b, id, cstart, kept, oldKeys); err != nil {
					return err
				}
			}
		}
		if err := d.rebuildBoundary(b, id, h, kept); err != nil {
			return err
		}
	}
	return nil
}

func (d *DB) windowChunks(id uint64, window int64) ([]point, [][]byte, error) {
	lower := sampleKey(id, window)
	upper := sampleKey(id, window+chunkNanos())
	var pts []point
	var keys [][]byte
	err := d.forEach(lower, upper, func(k, v []byte) error {
		keys = append(keys, append([]byte(nil), k...))
		decoded, err := decodeChunk(v)
		if err != nil {
			return err
		}
		pts = append(pts, decoded...)
		return nil
	})
	return pts, keys, err
}

func splitPoints(pts []point) [][]point {
	if len(pts) == 0 {
		return nil
	}
	var out [][]point
	for len(pts) > maxPoints {
		out = append(out, pts[:maxPoints])
		pts = pts[maxPoints:]
	}
	return append(out, pts)
}

func chunkPartKey(id uint64, window int64, part int, pts []point) []byte {
	if part == 0 {
		return sampleKey(id, window)
	}
	return sampleKey(id, pts[0].t)
}

func (d *DB) putWindow(b *pebble.Batch, id uint64, window int64, pts []point, oldKeys [][]byte) error {
	keep := make(map[string]struct{})
	for i, part := range splitPoints(pts) {
		key := chunkPartKey(id, window, i, part)
		keep[string(key)] = struct{}{}
		enc, err := encodeChunk(part)
		if err != nil {
			return err
		}
		if err := b.Set(key, enc, nil); err != nil {
			return err
		}
	}
	for _, key := range oldKeys {
		if _, ok := keep[string(key)]; ok {
			continue
		}
		if err := b.Delete(key, nil); err != nil {
			return err
		}
	}
	return nil
}

func (d *DB) rebuildBoundary(b *pebble.Batch, id uint64, h int64, kept []point) error {
	for _, spec := range rollupSpecs {
		bucket := alignDown(h, spec.width)
		lower := rollupKey(spec.kind, id, math.MinInt64)
		upper := rollupKey(spec.kind, id, bucket)
		if bytes.Compare(lower, upper) < 0 {
			if err := b.DeleteRange(lower, upper, nil); err != nil {
				return err
			}
		}
		if h <= bucket {
			continue
		}
		min, max, sum, count, ok := rollupOf(kept, bucket, spec.width)
		key := rollupKey(spec.kind, id, bucket)
		if !ok {
			if err := b.Delete(key, nil); err != nil {
				return err
			}
			continue
		}
		if err := b.Set(key, encodeRollup(min, max, sum, count), nil); err != nil {
			return err
		}
	}
	return nil
}

func (d *DB) seriesIDs() ([]uint64, error) {
	prefix := []byte{prefixSeriesID}
	var ids []uint64
	err := d.forEach(prefix, prefixSuccessor(prefix), func(k, _ []byte) error {
		id, err := parseSeriesRevKey(k)
		if err != nil {
			return err
		}
		ids = append(ids, id)
		return nil
	})
	return ids, err
}

// logIndexDeleteBatch is how many expired index keys one delete pass holds.
const logIndexDeleteBatch = 4096

func (d *DB) deleteExpiredLogs(h int64) error {
	return d.deleteExpiredIndexed(prefixLog, h, func(k, v []byte) ([]byte, error) {
		ts, seq, err := parseTimeSeq(prefixLog, k)
		if err != nil {
			return nil, err
		}
		event, err := decodeLog(v, instant(ts))
		if err != nil {
			return nil, err
		}
		sev, err := fitInt32(event.Severity)
		if err != nil {
			return nil, err
		}
		return logIndexKey(event.Host, sev, ts, seq)
	})
}

func (d *DB) deleteExpiredTraps(h int64) error {
	return d.deleteExpiredIndexed(prefixTrap, h, func(k, v []byte) ([]byte, error) {
		ts, seq, err := parseTimeSeq(prefixTrap, k)
		if err != nil {
			return nil, err
		}
		trap, err := decodeTrap(v, instant(ts))
		if err != nil {
			return nil, err
		}
		return trapIndexKey(canonicalIPOrKeep(trap.Source), ts, seq)
	})
}

// deleteExpiredIndexed removes primary keys strictly before h together
// with the matching index key. Each batch commits both deletes together,
// so a crash leaves both views of an event or neither. An expired primary
// whose value cannot be decoded is still deleted; its index key cannot be
// rebuilt from the value, so the leftover-index sweep removes any matching
// index row. Retain syncs once after the last batch.
func (d *DB) deleteExpiredIndexed(kind byte, h int64, indexKey func(k, v []byte) ([]byte, error)) error {
	lower := []byte{kind}
	upper := keyTimeSeq(kind, h, 0)
	corrupt := 0
	for {
		iter, err := d.pebbleIter(&pebble.IterOptions{LowerBound: lower, UpperBound: upper})
		if err != nil {
			return fmt.Errorf("storage: iter: %w", err)
		}
		type pair struct {
			primary []byte
			index   []byte
		}
		var doomed []pair
		for valid := iter.First(); valid; valid = iter.Next() {
			primary := append([]byte(nil), iter.Key()...)
			value := append([]byte(nil), iter.Value()...)
			index, err := indexKey(primary, value)
			if err != nil {
				if _, _, kerr := parseTimeSeq(kind, primary); kerr != nil {
					_ = iter.Close()
					return err
				}
				corrupt++
				doomed = append(doomed, pair{primary: primary})
			} else {
				doomed = append(doomed, pair{primary: primary, index: index})
			}
			if len(doomed) == logIndexDeleteBatch {
				break
			}
		}
		if err := iter.Error(); err != nil {
			_ = iter.Close()
			return fmt.Errorf("storage: iter: %w", err)
		}
		if err := iter.Close(); err != nil {
			return fmt.Errorf("storage: iter: %w", err)
		}
		if len(doomed) == 0 {
			if corrupt > 0 {
				log.Printf("pebble: retention skipped %d corrupt expired rows", corrupt)
			}
			return nil
		}
		b := d.pdb.NewBatch()
		for _, item := range doomed {
			if err := b.Delete(item.primary, nil); err != nil {
				_ = b.Close()
				return err
			}
			if item.index == nil {
				continue
			}
			if err := b.Delete(item.index, nil); err != nil {
				_ = b.Close()
				return err
			}
		}
		if err := d.apply(b, false); err != nil {
			return err
		}
		if len(doomed) < logIndexDeleteBatch {
			if corrupt > 0 {
				log.Printf("pebble: retention skipped %d corrupt expired rows", corrupt)
			}
			return nil
		}
	}
}

func (d *DB) deleteLogIndex(h int64) error {
	return d.deleteExpiredIndex(prefixLogIdx, h, func(key []byte) (int64, error) {
		_, _, ts, _, err := parseLogIndexKey(key)
		return ts, err
	})
}

// deleteExpiredIndex paginates prefix and batch-deletes keys whose
// timestamp is before h. Log and trap indexes are not time-ordered, so
// retention cannot DeleteRange the whole prefix.
func (d *DB) deleteExpiredIndex(kind byte, h int64, parseTS func([]byte) (int64, error)) error {
	var after []byte
	for {
		doomed, last, done, err := d.nextExpiredIndex(kind, h, after, logIndexDeleteBatch, parseTS)
		if err != nil {
			return err
		}
		if len(doomed) > 0 {
			b := d.pdb.NewBatch()
			for _, k := range doomed {
				if err := b.Delete(k, nil); err != nil {
					_ = b.Close()
					return err
				}
			}
			if err := d.apply(b, false); err != nil {
				return err
			}
		}
		if done {
			return nil
		}
		after = last
	}
}

func (d *DB) nextExpiredIndex(kind byte, h int64, after []byte, limit int, parseTS func([]byte) (int64, error)) ([][]byte, []byte, bool, error) {
	prefix := []byte{kind}
	lower := prefix
	if len(after) > 0 {
		lower = prefixSuccessor(after)
		if lower == nil {
			return nil, nil, true, nil
		}
	}
	upper := prefixSuccessor(prefix)
	iter, err := d.pebbleIter(&pebble.IterOptions{
		LowerBound: lower,
		UpperBound: upper,
	})
	if err != nil {
		return nil, nil, false, err
	}
	defer func() { _ = iter.Close() }()
	var doomed [][]byte
	var last []byte
	for valid := iter.First(); valid; valid = iter.Next() {
		last = append(last[:0], iter.Key()...)
		ts, err := parseTS(iter.Key())
		if err != nil {
			return nil, nil, false, err
		}
		if ts < h {
			doomed = append(doomed, append([]byte(nil), iter.Key()...))
			if len(doomed) == limit {
				if err := iter.Error(); err != nil {
					return nil, nil, false, err
				}
				return doomed, append([]byte(nil), last...), false, nil
			}
		}
	}
	if err := iter.Error(); err != nil {
		return nil, nil, false, err
	}
	return doomed, append([]byte(nil), last...), true, nil
}

func (d *DB) deleteOutages(b *pebble.Batch, h int64) error {
	prefix := []byte{prefixOutage}
	var doomed [][]byte
	err := d.forEach(prefix, prefixSuccessor(prefix), func(k, v []byte) error {
		end, err := decodeOutageEnd(v)
		if err != nil {
			return err
		}
		if !end.IsZero() && end.UnixNano() < h {
			doomed = append(doomed, append([]byte(nil), k...))
		}
		return nil
	})
	if err != nil {
		return err
	}
	for _, k := range doomed {
		if err := b.Delete(k, nil); err != nil {
			return err
		}
	}
	return nil
}

// AppendLogs stores events. The primary key is ts|seq and the same value
// is indexed by host and severity.
func (d *DB) AppendLogs(ctx context.Context, events []model.LogEvent) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := d.usable(); err != nil {
		return err
	}
	if len(events) == 0 {
		return nil
	}
	b := d.pdb.NewBatch()
	seq, err := d.allocSeq(b, metaLog, len(events))
	if err != nil {
		_ = b.Close()
		return err
	}
	for i, event := range events {
		if err := putLog(b, event, seq+uint64(i)); err != nil {
			_ = b.Close()
			return err
		}
	}
	return d.apply(b, true)
}

func putLog(b *pebble.Batch, event model.LogEvent, seq uint64) error {
	val, err := encodeLog(event)
	if err != nil {
		return err
	}
	ts := event.Time.UnixNano()
	if err := b.Set(logKey(ts, seq), val, nil); err != nil {
		return err
	}
	sev, err := fitInt32(event.Severity)
	if err != nil {
		return err
	}
	idx, err := logIndexKey(event.Host, sev, ts, seq)
	if err != nil {
		return err
	}
	return b.Set(idx, append([]byte(nil), val...), nil)
}

// PutOutage inserts or replaces the outage identified by target and start.
func (d *DB) PutOutage(ctx context.Context, outage model.Outage) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := d.usable(); err != nil {
		return err
	}
	if outage.Target == "" || outage.Start.IsZero() {
		return errors.New("storage: outage needs a target and a start")
	}
	if !outage.End.IsZero() && outage.End.Before(outage.Start) {
		return errors.New("storage: outage ends before it starts")
	}
	key, err := outageKey(canonicalStoreTarget(outage.Target), outage.Start.UnixNano())
	if err != nil {
		return err
	}
	b := d.pdb.NewBatch()
	if err := b.Set(key, encodeOutageEnd(outage.End), nil); err != nil {
		_ = b.Close()
		return err
	}
	return d.apply(b, true)
}

// AppendAlerts stores alerts. A recovery is an alert with a recovered state.
func (d *DB) AppendAlerts(ctx context.Context, alerts []model.Alert) error {
	return d.appendTimed(ctx, metaAlert, len(alerts), func(b *pebble.Batch, seq uint64) error {
		for i, alert := range alerts {
			alert.Target = canonicalIPOrKeep(alert.Target)
			val, err := encodeAlert(alert)
			if err != nil {
				return err
			}
			if err := b.Set(alertKey(alert.Time.UnixNano(), seq+uint64(i)), val, nil); err != nil {
				return err
			}
		}
		return nil
	})
}

// AppendTraps stores traps. The name, when set, is stored as given.
func (d *DB) AppendTraps(ctx context.Context, traps []model.TrapEvent) error {
	return d.appendTimed(ctx, metaTrap, len(traps), func(b *pebble.Batch, seq uint64) error {
		for i, trap := range traps {
			trap.Source = canonicalIPOrKeep(trap.Source)
			val, err := encodeTrap(trap)
			if err != nil {
				return err
			}
			ts := trap.Time.UnixNano()
			nseq := seq + uint64(i)
			if err := b.Set(trapKey(ts, nseq), val, nil); err != nil {
				return err
			}
			idx, err := trapIndexKey(trap.Source, ts, nseq)
			if err != nil {
				return err
			}
			if err := b.Set(idx, append([]byte(nil), val...), nil); err != nil {
				return err
			}
		}
		return nil
	})
}

func (d *DB) appendTimed(ctx context.Context, counter string, n int, fill func(*pebble.Batch, uint64) error) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := d.usable(); err != nil {
		return err
	}
	if n == 0 {
		return nil
	}
	b := d.pdb.NewBatch()
	seq, err := d.allocSeq(b, counter, n)
	if err != nil {
		_ = b.Close()
		return err
	}
	if err := fill(b, seq); err != nil {
		_ = b.Close()
		return err
	}
	return d.apply(b, true)
}
