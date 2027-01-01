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

	"github.com/seanmcadam/barnacle/internal/collect"
	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/model"
)

// metricFamilyOrder is the detail-page section order. A target can collect
// more than one family; Kind on the monitor is only the liveness probe.
var metricFamilyOrder = []string{"Ping", "DNS", "HTTP", "Host", "SSH", "SMART", "SNMP", "Starlink"}

// metricSections lists fresh samples whose target label is the canonical IP.
func (s *Server) metricSections(ctx context.Context, target string, start, end time.Time) ([]sectionView, error) {
	series, err := s.store.ListSeries(ctx)
	if err != nil {
		return nil, err
	}
	grouped := make(map[string][]metricRow)
	for _, item := range series {
		title, ok := metricFamily(item.Name)
		if !ok || labelValue(item, model.LabelTarget) == "" || labelValue(item, model.LabelTarget) != target {
			continue
		}
		sample, ok, err := s.store.LatestSample(ctx, item, end)
		if err != nil {
			return nil, err
		}
		if !ok || (!start.IsZero() && sample.Time.Before(start)) {
			continue
		}
		grouped[title] = append(grouped[title], metricRow{
			Name:  metricLabel(item),
			Value: formatMetric(item.Name, sample.Value),
		})
	}
	out := make([]sectionView, 0, len(grouped))
	for _, title := range metricFamilyOrder {
		rows := grouped[title]
		if len(rows) == 0 {
			continue
		}
		out = append(out, sectionView{Title: title, Rows: rows})
	}
	return out, nil
}

func findMonitor(cfg config.Config, name string) (config.Monitor, bool) {
	for _, monitor := range cfg.Monitors() {
		if monitor.Name == name {
			return monitor, true
		}
	}
	if ip := collect.LiteralIdentity(name); ip != "" {
		for _, target := range cfg.Targets {
			if collect.LiteralIdentity(target.Address) != ip {
				continue
			}
			display := target.Display
			if display == "" {
				display = config.DisplayStatus
			}
			kind := config.KindPing
			if !target.Pinged() {
				kind = config.KindHTTP
				if len(target.Checks) > 0 {
					kind = target.Checks[0].Kind
				}
			}
			return config.Monitor{Name: target.ScheduleName(), Display: display, Kind: kind, Address: target.Address, DependsOn: target.DependsOn}, true
		}
	}
	return config.Monitor{}, false
}

func modeLabel(display string) string {
	if display == config.DisplayGraph {
		return "Graph"
	}
	return "Status"
}

// metricFamily is the detail section for a stored metric name.
// SSH, SMART, and SNMP samples are not named with the host_ or ping_
// prefix, and a ping target still collects them.
func metricFamily(name string) (string, bool) {
	switch {
	case strings.HasPrefix(name, "ping_"):
		return "Ping", true
	case strings.HasPrefix(name, "dns_"):
		return "DNS", true
	case strings.HasPrefix(name, "http_"):
		return "HTTP", true
	case strings.HasPrefix(name, "host_"):
		return "Host", true
	case strings.HasPrefix(name, "smart_"):
		return "SMART", true
	case strings.HasPrefix(name, "if_"), name == model.MetricSNMPOK:
		return "SNMP", true
	case strings.HasPrefix(name, "starlink_"):
		return "Starlink", true
	case sshMetric(name):
		return "SSH", true
	default:
		return "", false
	}
}

func sshMetric(name string) bool {
	switch name {
	case model.MetricLoad1, model.MetricLoad5, model.MetricLoad15, model.MetricCPUPercent:
		return true
	default:
		return strings.HasPrefix(name, "mem_") || strings.HasPrefix(name, "disk_") || strings.HasPrefix(name, "net_")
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

// emptyTarget reports a leftover series written before resolve failures
// carried a stable target label. Pages, graphs, and Prometheus skip it.
func emptyTarget(series model.Series) bool {
	for _, label := range series.Labels {
		if label.Name == model.LabelTarget {
			return label.Value == ""
		}
	}
	return false
}

func metricLabel(series model.Series) string {
	title := metricTitles[series.Name]
	if title == "" {
		title = series.Name
	}
	for _, label := range series.CanonicalLabels() {
		if label.Name == model.LabelTarget || label.Name == model.LabelCheck {
			continue
		}
		title += " " + label.Value
	}
	return title
}

func formatMetric(name string, value float64) string {
	switch name {
	case model.MetricHTTPOK, model.MetricDNSOK, model.MetricSNMPOK, model.MetricSmartHealthOK, model.MetricSmartSelfTestOK:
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

	model.MetricLoad1:         "load 1m",
	model.MetricLoad5:         "load 5m",
	model.MetricLoad15:        "load 15m",
	model.MetricCPUPercent:    "cpu percent",
	model.MetricMemTotalBytes: "memory total bytes",
	model.MetricMemUsedBytes:  "memory used bytes",
	model.MetricDiskUsedBytes: "disk used bytes",
	model.MetricDiskFreeBytes: "disk free bytes",
	model.MetricNetRxBytes:    "net rx bytes",
	model.MetricNetTxBytes:    "net tx bytes",
	model.MetricNetRxBps:      "net rx bytes/s",
	model.MetricNetTxBps:      "net tx bytes/s",

	model.MetricIfInOctets:  "in octets/s",
	model.MetricIfOutOctets: "out octets/s",
	model.MetricIfInErrors:  "in errors/s",
	model.MetricIfOutErrors: "out errors/s",
	model.MetricSNMPOK:      "snmp",

	model.MetricSmartHealthOK:             "smart health",
	model.MetricSmartTemperatureC:         "smart temperature celsius",
	model.MetricSmartPowerOnHours:         "power on hours",
	model.MetricSmartReallocated:          "reallocated sectors",
	model.MetricSmartReportedUncorrect:    "reported uncorrectable",
	model.MetricSmartCommandTimeout:       "command timeout",
	model.MetricSmartPending:              "pending sectors",
	model.MetricSmartOfflineUncorrectable: "offline uncorrectable",
	model.MetricSmartUDMACRC:              "udma crc",
	model.MetricSmartCriticalWarning:      "critical warning",
	model.MetricSmartMediaErrors:          "media errors",
	model.MetricSmartErrLogEntries:        "error log entries",
	model.MetricSmartPercentageUsed:       "percentage used",
	model.MetricSmartAvailableSpare:       "available spare",
	model.MetricSmartSpareThreshold:       "spare threshold",
	model.MetricSmartSelfTestOK:           "self-test",
	model.MetricSmartErrorLogCount:        "error log count",
}
