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
	listSeries    error
	appendSamples error
	querySamples  error
	queryRollup   error
	listOutages   error
	queryAlerts   error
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
	if s.listOutages != nil {
		return nil, s.listOutages
	}
	return s.Store.ListOutages(ctx, target)
}

func (s failStore) QueryAlerts(ctx context.Context, start, end time.Time) ([]model.Alert, error) {
	if s.queryAlerts != nil {
		return nil, s.queryAlerts
	}
	return s.Store.QueryAlerts(ctx, start, end)
}
