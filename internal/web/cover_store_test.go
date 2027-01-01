// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package web

import (
	"context"
	"errors"
	"time"

	"github.com/seanmcadam/barnacle/internal/model"
	"github.com/seanmcadam/barnacle/internal/storage"
)

var errStore = errors.New("store failed")

// failStore wraps a real store and fails selected reads or writes.
// Handlers keep using storage.Store; tests do not add a production seam.
type failStore struct {
	storage.Store
	listSeries         error
	appendSamples      error
	querySamples       error
	queryRollup        error
	listOutages        error
	queryAlerts        error
	latestSample       error
	earliestSample     error
	latestBlob         error
	listLogsTail       error
	queryTraps         error
	queryTrapsBySource error
	queryLogs          error
	scanTraps          error
	pass               *failPass
}

// failPass lets the first N matching reads succeed so a later error path
// on the same page can run. The pointer is shared across failStore copies.
type failPass struct {
	queryAlerts  int
	listOutages  int
	latestSample int
	latestBlob   int
}

func (p *failPass) skip(n *int) bool {
	if p == nil || n == nil || *n <= 0 {
		return false
	}
	*n--
	return true
}

func (s failStore) ListSeries(ctx context.Context) ([]model.Series, error) {
	if s.listSeries != nil {
		return nil, s.listSeries
	}
	return s.Store.ListSeries(ctx)
}

func (s failStore) AppendSamples(ctx context.Context, samples []model.Sample) error {
	if s.appendSamples != nil {
		return s.appendSamples
	}
	return s.Store.AppendSamples(ctx, samples)
}

func (s failStore) QuerySamples(ctx context.Context, series model.Series, start, end time.Time) ([]model.Sample, error) {
	if s.querySamples != nil {
		return nil, s.querySamples
	}
	return s.Store.QuerySamples(ctx, series, start, end)
}

func (s failStore) QueryRollup(ctx context.Context, series model.Series, start, end time.Time, width time.Duration) ([]storage.Rollup, error) {
	if s.queryRollup != nil {
		return nil, s.queryRollup
	}
	return s.Store.QueryRollup(ctx, series, start, end, width)
}

func (s failStore) ListOutages(ctx context.Context, target string) ([]model.Outage, error) {
	if s.listOutages != nil && (s.pass == nil || !s.pass.skip(&s.pass.listOutages)) {
		return nil, s.listOutages
	}
	return s.Store.ListOutages(ctx, target)
}

func (s failStore) QueryAlerts(ctx context.Context, start, end time.Time) ([]model.Alert, error) {
	if s.queryAlerts != nil && (s.pass == nil || !s.pass.skip(&s.pass.queryAlerts)) {
		return nil, s.queryAlerts
	}
	return s.Store.QueryAlerts(ctx, start, end)
}

func (s failStore) LatestSample(ctx context.Context, series model.Series, end time.Time) (model.Sample, bool, error) {
	if s.latestSample != nil && (s.pass == nil || !s.pass.skip(&s.pass.latestSample)) {
		return model.Sample{}, false, s.latestSample
	}
	return s.Store.LatestSample(ctx, series, end)
}

func (s failStore) EarliestSample(ctx context.Context, series model.Series) (model.Sample, bool, error) {
	if s.earliestSample != nil {
		return model.Sample{}, false, s.earliestSample
	}
	return s.Store.EarliestSample(ctx, series)
}

func (s failStore) LatestBlob(ctx context.Context, target, kind string) (model.Blob, bool, error) {
	if s.latestBlob != nil && (s.pass == nil || !s.pass.skip(&s.pass.latestBlob)) {
		return model.Blob{}, false, s.latestBlob
	}
	return s.Store.LatestBlob(ctx, target, kind)
}

func (s failStore) ListLogsTail(ctx context.Context, start, end time.Time, limit int) ([]model.LogEvent, error) {
	if s.listLogsTail != nil {
		return nil, s.listLogsTail
	}
	return s.Store.ListLogsTail(ctx, start, end, limit)
}

func (s failStore) QueryTraps(ctx context.Context, start, end time.Time) ([]model.TrapEvent, error) {
	if s.queryTraps != nil {
		return nil, s.queryTraps
	}
	return s.Store.QueryTraps(ctx, start, end)
}

func (s failStore) QueryTrapsBySource(ctx context.Context, source string, start, end time.Time, limit int) ([]model.TrapEvent, error) {
	if s.queryTrapsBySource != nil {
		return nil, s.queryTrapsBySource
	}
	return s.Store.QueryTrapsBySource(ctx, source, start, end, limit)
}

func (s failStore) QueryLogs(ctx context.Context, host string, severity int, start, end time.Time) ([]model.LogEvent, error) {
	if s.queryLogs != nil {
		return nil, s.queryLogs
	}
	return s.Store.QueryLogs(ctx, host, severity, start, end)
}

func (s failStore) ScanTraps(ctx context.Context, start, end time.Time, fn func(model.TrapEvent) error) error {
	if s.scanTraps != nil {
		return s.scanTraps
	}
	return s.Store.ScanTraps(ctx, start, end, fn)
}
