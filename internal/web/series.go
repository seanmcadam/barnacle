// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package web

import (
	"context"
	"time"

	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/model"
)

// latestSample reads one series for a canonical target IP.
// target is the store key, for example 192.0.2.1, not the config name.
func (s *Server) latestSample(ctx context.Context, target, series string, start, end time.Time) (model.Sample, bool, error) {
	sample, ok, err := s.store.LatestSample(ctx, model.Series{
		Name:   series,
		Labels: []model.Label{{Name: labelTarget, Value: target}},
	}, end)
	if err != nil || !ok {
		return model.Sample{}, false, err
	}
	if !start.IsZero() && sample.Time.Before(start) {
		return model.Sample{}, false, nil
	}
	return sample, true, nil
}

// latestCheckSample reads one DNS or HTTP series for a canonical IP and
// check identity. Ping and host series stay on latestSample.
func (s *Server) latestCheckSample(ctx context.Context, target, check, series string, start, end time.Time) (model.Sample, bool, error) {
	if target == "" {
		target = check
	}
	sample, ok, err := s.store.LatestSample(ctx, model.Series{
		Name: series,
		Labels: []model.Label{
			{Name: labelTarget, Value: target},
			{Name: model.LabelCheck, Value: check},
		},
	}, end)
	if err != nil || !ok {
		return model.Sample{}, false, err
	}
	if !start.IsZero() && sample.Time.Before(start) {
		return model.Sample{}, false, nil
	}
	return sample, true, nil
}

func (s *Server) latestMonitorSample(ctx context.Context, monitor config.Monitor, key string, start, end time.Time) (model.Sample, bool, error) {
	if monitor.Check == "" {
		return s.latestSample(ctx, key, failSeries(monitor.Kind), start, end)
	}
	device, check, ok := model.SplitCheckTarget(key)
	if !ok {
		device, check = key, monitor.Check
	}
	return s.latestCheckSample(ctx, device, check, model.MetricProbeFail, start, end)
}

// monitorUpSince is the first stored liveness sample for monitor.
// classify uses it as "up since" when the target has never closed an outage.
func (s *Server) monitorUpSince(ctx context.Context, monitor config.Monitor, key string) (time.Time, error) {
	if key == "" {
		return time.Time{}, nil
	}
	sample, ok, err := s.earliestMonitorSample(ctx, monitor, key)
	if err != nil || !ok {
		return time.Time{}, err
	}
	return sample.Time, nil
}

func (s *Server) earliestMonitorSample(ctx context.Context, monitor config.Monitor, key string) (model.Sample, bool, error) {
	if monitor.Check == "" {
		return s.earliestSample(ctx, key, failSeries(monitor.Kind))
	}
	device, check, ok := model.SplitCheckTarget(key)
	if !ok {
		device, check = key, monitor.Check
	}
	return s.earliestCheckSample(ctx, device, check, model.MetricProbeFail)
}

func (s *Server) earliestSample(ctx context.Context, target, series string) (model.Sample, bool, error) {
	return s.store.EarliestSample(ctx, model.Series{
		Name:   series,
		Labels: []model.Label{{Name: labelTarget, Value: target}},
	})
}

func (s *Server) earliestCheckSample(ctx context.Context, target, check, series string) (model.Sample, bool, error) {
	if target == "" {
		target = check
	}
	return s.store.EarliestSample(ctx, model.Series{
		Name: series,
		Labels: []model.Label{
			{Name: labelTarget, Value: target},
			{Name: model.LabelCheck, Value: check},
		},
	})
}

// latestIfaceSample reads one SNMP series for a canonical IP and interface.
func (s *Server) latestIfaceSample(ctx context.Context, target, iface, series string, start, end time.Time) (model.Sample, bool, error) {
	sample, ok, err := s.store.LatestSample(ctx, model.Series{
		Name: series,
		Labels: []model.Label{
			{Name: labelTarget, Value: target},
			{Name: model.LabelInterface, Value: iface},
		},
	}, end)
	if err != nil || !ok {
		return model.Sample{}, false, err
	}
	if !start.IsZero() && sample.Time.Before(start) {
		return model.Sample{}, false, nil
	}
	return sample, true, nil
}

func failSeries(kind string) string {
	if kind == "ping" {
		return seriesUnreachable
	}
	return model.MetricProbeFail
}
