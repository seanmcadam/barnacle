// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package web

import (
	"context"
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/model"
)

func (s *Server) metricSection(ctx context.Context, name, kind string, start, end time.Time) (sectionView, error) {
	series, err := s.store.ListSeries(ctx)
	if err != nil {
		return sectionView{}, err
	}
	rows := make([]metricRow, 0, len(series))
	for _, item := range series {
		if !wantMetric(kind, item.Name) || labelValue(item, model.LabelTarget) != name {
			continue
		}
		samples, err := s.store.QuerySamples(ctx, item, start, end)
		if err != nil {
			return sectionView{}, err
		}
		if len(samples) == 0 {
			continue
		}
		rows = append(rows, metricRow{
			Name:  metricLabel(item),
			Value: formatMetric(item.Name, samples[len(samples)-1].Value),
		})
	}
	return sectionView{Title: sectionTitle(kind), Rows: rows}, nil
}

func findMonitor(cfg config.Config, name string) (config.Monitor, bool) {
	for _, monitor := range cfg.Monitors() {
		if monitor.Name == name {
			return monitor, true
		}
	}
	return config.Monitor{}, false
}

func wantMetric(kind, name string) bool {
	switch kind {
	case config.KindPing:
		return strings.HasPrefix(name, "ping_")
	case config.KindDNS:
		return strings.HasPrefix(name, "dns_")
	case config.KindHTTP:
		return strings.HasPrefix(name, "http_")
	case config.KindHost:
		return strings.HasPrefix(name, "host_")
	default:
		return false
	}
}

func sectionTitle(kind string) string {
	switch kind {
	case config.KindDNS:
		return "DNS"
	case config.KindHTTP:
		return "HTTP"
	case config.KindHost:
		return "Host"
	default:
		return "Ping"
	}
}

func labelValue(series model.Series, name string) string {
	for _, label := range series.Labels {
		if label.Name == name {
			return label.Value
		}
	}
	return ""
}

func metricLabel(series model.Series) string {
	title := metricTitles[series.Name]
	if title == "" {
		title = series.Name
	}
	for _, label := range series.CanonicalLabels() {
		if label.Name == model.LabelTarget {
			continue
		}
		title += " " + label.Value
	}
	return title
}

func formatMetric(name string, value float64) string {
	switch name {
	case model.MetricHTTPOK, model.MetricDNSOK:
		if value >= 1 {
			return "pass"
		}
		return "fail"
	case model.MetricHTTPCertValid:
		if value >= 1 {
			return "valid"
		}
		return "invalid"
	case model.MetricHTTPStatus, model.MetricProbeFail:
		return strconv.FormatInt(int64(value), 10)
	default:
		if !math.IsNaN(value) && !math.IsInf(value, 0) && value == math.Trunc(value) && math.Abs(value) < 1e15 {
			return strconv.FormatFloat(value, 'f', 0, 64)
		}
		return strconv.FormatFloat(value, 'f', -1, 64)
	}
}

var metricTitles = map[string]string{
	model.MetricPingRTTMin:       "rtt min ms",
	model.MetricPingRTTAvg:       "rtt avg ms",
	model.MetricPingRTTMax:       "rtt max ms",
	model.MetricPingLoss:         "loss percent",
	model.MetricPingUnreachable:  "unreachable",
	model.MetricDNSLookup:        "lookup ms",
	model.MetricDNSOK:            "result",
	model.MetricHTTPTotal:        "total ms",
	model.MetricHTTPDNS:          "dns ms",
	model.MetricHTTPConnect:      "connect ms",
	model.MetricHTTPTLS:          "tls ms",
	model.MetricHTTPTTFB:         "ttfb ms",
	model.MetricHTTPStatus:       "status",
	model.MetricHTTPOK:           "result",
	model.MetricHTTPCertDays:     "certificate days",
	model.MetricHTTPCertValid:    "certificate",
	model.MetricHostCPU:          "cpu percent",
	model.MetricHostLoad1:        "load 1m",
	model.MetricHostLoad5:        "load 5m",
	model.MetricHostLoad15:       "load 15m",
	model.MetricHostMemTotal:     "memory total bytes",
	model.MetricHostMemAvailable: "memory available bytes",
	model.MetricHostMemUsed:      "memory used bytes",
	model.MetricHostMemPercent:   "memory used percent",
	model.MetricHostDiskTotal:    "disk total bytes",
	model.MetricHostDiskUsed:     "disk used bytes",
	model.MetricHostDiskAvail:    "disk available bytes",
	model.MetricHostDiskPercent:  "disk used percent",
	model.MetricHostNetIn:        "net in bytes/s",
	model.MetricHostNetOut:       "net out bytes/s",
	model.MetricHostTemp:         "temperature celsius",
}
