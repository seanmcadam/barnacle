// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

// Package storage is the Store interface collectors write and pages read.
//
// mem and pebble are the two backends. Both open Pebble. The conformance
// suite in storagetest is the test a replacement backend has to pass
// (requirement 3.4). An empty storage path is ephemeral (requirement 3.2).
// This package does not open a database and does not import a backend.
package storage

import (
	"context"
	"time"

	"github.com/seanmcadam/barnacle/internal/model"
)

const (
	// Rollup5m is the short rollup width. Each bucket stores the min, avg,
	// and max of the samples that fell in that five minutes (requirement 6.1).
	Rollup5m = 5 * time.Minute
	// Rollup1h is the long rollup width, with the same min, avg, and max.
	Rollup1h = time.Hour

	// SchemaVersion is the marker a new IP-keyed store writes on create.
	// Open refuses a directory whose marker is missing or different, so a
	// pre-v0.3.0 data directory is not read as the new layout.
	// Development directories written before DNS and HTTP series carried
	// a check label used "v0.3.0". Those shared series must not mix with
	// the per-check layout, so the marker changed and there is no
	// migration. v0.3.0 itself is unreleased.
	SchemaVersion = "v0.3.0-checks"
)

// SeriesID is the stable id of one series. It is assigned from the metric
// name and the canonical labels, and it does not change for the life of the
// store. Zero is never a valid id.
type SeriesID uint64

// Rollup is one min/avg/max bucket. Avg is the arithmetic mean of the
// sample values in [Start, End). Count is the number of those samples.
type Rollup struct {
	Start time.Time
	End   time.Time
	Min   float64
	Avg   float64
	Max   float64
	Count int
}

// Store is the only storage API the scheduler and the web handlers use.
//
// Times are instants. A stored sample comes back as the same instant in
// UTC; the location is not kept. A zero time.Time used as a range bound
// means that side is unbounded. A set bound is half-open: start is
// inclusive and end is exclusive.
//
// Implementations are safe for concurrent use. AppendSamples, AppendLogs,
// AppendAlerts, AppendTraps, PutOutage, DeleteRange, and Retain are durable
// when they return a nil error.
type Store interface {
	// SeriesID returns the id for series, creating it if this store has
	// not seen that name and label set before. Label order does not matter.
	SeriesID(ctx context.Context, series model.Series) (SeriesID, error)

	// ListSeries returns every series that has been assigned an id.
	// The order is the metric name, then the canonical labels.
	ListSeries(ctx context.Context) ([]model.Series, error)

	// AppendSamples writes samples. One timestamp keeps one value per
	// series; a later sample replaces the earlier one and the rollups
	// for that bucket are recomputed.
	AppendSamples(ctx context.Context, samples []model.Sample) error

	// QuerySamples returns samples for series in the time range, ordered
	// by time.
	QuerySamples(ctx context.Context, series model.Series, start, end time.Time) ([]model.Sample, error)

	// LatestSample returns the newest sample strictly before end.
	// A zero end is unbounded. ok is false when the series has no such
	// sample. The read is the newest chunk that can hold that point, not
	// every earlier point in the series.
	LatestSample(ctx context.Context, series model.Series, end time.Time) (model.Sample, bool, error)

	// EarliestSample returns the oldest sample in series. ok is false
	// when the series has no sample. The read is the oldest chunk that
	// holds a point, not every later point in the series.
	EarliestSample(ctx context.Context, series model.Series) (model.Sample, bool, error)

	// QueryRollup returns buckets of width Rollup5m or Rollup1h that
	// overlap the time range, ordered by start.
	QueryRollup(ctx context.Context, series model.Series, start, end time.Time, width time.Duration) ([]Rollup, error)

	// DeleteRange removes samples, rollup buckets, logs, alerts, and traps
	// strictly before horizon, and closed outages that ended before
	// horizon. An open outage is kept. The removal is a Pebble DeleteRange
	// on each time-ordered prefix, plus a rewrite of the one chunk or
	// bucket that straddles horizon.
	DeleteRange(ctx context.Context, horizon time.Time) error

	// Retain removes samples and rollup buckets strictly before
	// samplesHorizon, logs, alerts, and traps strictly before
	// eventsHorizon, and closed outages that ended before samplesHorizon.
	// An open outage is kept. DeleteRange is Retain with one horizon.
	Retain(ctx context.Context, samplesHorizon, eventsHorizon time.Time) error

	// AppendLogs stores syslog events. The primary key is ts|seq.
	AppendLogs(ctx context.Context, events []model.LogEvent) error

	// QueryLogs returns events for one host and severity, ordered by time.
	QueryLogs(ctx context.Context, host string, severity int, start, end time.Time) ([]model.LogEvent, error)

	// ListLogs returns events in the time range, ordered by time, for every
	// host and severity. The host/severity index is QueryLogs.
	ListLogs(ctx context.Context, start, end time.Time) ([]model.LogEvent, error)

	// ListLogsTail returns the newest limit events in the time range,
	// ordered by time. limit <= 0 means no count bound.
	ListLogsTail(ctx context.Context, start, end time.Time, limit int) ([]model.LogEvent, error)

	// ScanLogs calls fn for each event in the time range, ordered by time.
	// The scan holds one event at a time.
	ScanLogs(ctx context.Context, start, end time.Time, fn func(model.LogEvent) error) error

	// PutOutage inserts or replaces the outage for this target and start.
	// End may be zero while the outage is open. An IP literal, or a
	// LinkTarget whose device is an IP literal, is stored under the
	// canonical IP.
	PutOutage(ctx context.Context, outage model.Outage) error

	// ListOutages returns outages for target, ordered by start.
	// target is canonicalized the same way as PutOutage.
	ListOutages(ctx context.Context, target string) ([]model.Outage, error)

	// AppendAlerts stores alerts and recoveries.
	AppendAlerts(ctx context.Context, alerts []model.Alert) error

	// QueryAlerts returns alerts in the time range, ordered by time.
	QueryAlerts(ctx context.Context, start, end time.Time) ([]model.Alert, error)

	// ScanAlerts calls fn for each alert in the time range, ordered by time.
	// The scan holds one alert at a time.
	ScanAlerts(ctx context.Context, start, end time.Time, fn func(model.Alert) error) error

	// AppendTraps stores SNMP traps. Name may be empty; the standard-name
	// map is applied by the trap parser, not here.
	AppendTraps(ctx context.Context, traps []model.TrapEvent) error

	// QueryTraps returns traps in the time range, ordered by time.
	QueryTraps(ctx context.Context, start, end time.Time) ([]model.TrapEvent, error)

	// QueryTrapsBySource returns traps whose canonical source is source,
	// newest first. start and end bound time the same way as QueryTraps.
	// limit <= 0 means no count bound. The read walks the source index
	// and does not scan traps from other sources.
	QueryTrapsBySource(ctx context.Context, source string, start, end time.Time, limit int) ([]model.TrapEvent, error)

	// ScanTraps calls fn for each trap in the time range, ordered by time.
	// The scan holds one trap at a time.
	ScanTraps(ctx context.Context, start, end time.Time, fn func(model.TrapEvent) error) error

	// PutBlob stores one named payload for a target. A later blob of the
	// same target, kind, and time replaces the earlier one.
	PutBlob(ctx context.Context, blob model.Blob) error

	// LatestBlob returns the newest blob for target and kind. ok is false
	// when none has been stored.
	LatestBlob(ctx context.Context, target, kind string) (model.Blob, bool, error)

	// SchemaVersion is the marker written when this store was created.
	// A successful open always returns SchemaVersion.
	SchemaVersion(ctx context.Context) (string, error)

	// PutTargetMeta inserts or replaces the metadata for one canonical IP.
	// A rename updates this row. Series ids stay unchanged.
	PutTargetMeta(ctx context.Context, meta model.TargetMeta) error

	// GetTargetMeta returns metadata for ip. ok is false when none has
	// been stored. ip is canonicalized before the lookup.
	GetTargetMeta(ctx context.Context, ip string) (model.TargetMeta, bool, error)

	// Close releases the database. A second Close is a no-op.
	Close() error
}
