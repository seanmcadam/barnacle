// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

// Package model holds the values collectors write and pages read.
//
// It imports no other Barnacle package. Storage, alert evaluation, and the
// web UI are later milestones; they consume these types instead of defining
// their own.
package model

import (
	"sort"
	"time"
)

// Metric names and label names shared by collectors and the web UI.
// The web package reads these series. It does not import a collector.
const (
	// LabelTarget is the config target name.
	LabelTarget = "target"
	// LabelInterface is the SNMP interface name.
	LabelInterface = "interface"

	// MetricPingRTTMin is the minimum RTT of one fping burst, in milliseconds.
	MetricPingRTTMin = "ping_rtt_min_ms"
	// MetricPingRTTAvg is the average RTT of one fping burst, in milliseconds.
	MetricPingRTTAvg = "ping_rtt_avg_ms"
	// MetricPingRTTMax is the maximum RTT of one fping burst, in milliseconds.
	MetricPingRTTMax = "ping_rtt_max_ms"
	// MetricPingLoss is the percent of the burst that did not answer.
	MetricPingLoss = "ping_loss_percent"
	// MetricPingUnreachable is 0 when a reply arrived and 1 otherwise.
	MetricPingUnreachable = "ping_unreachable"

	// MetricIfInOctets is inbound interface bandwidth, in octets per second.
	MetricIfInOctets = "if_in_octets_per_second"
	// MetricIfOutOctets is outbound interface bandwidth, in octets per second.
	MetricIfOutOctets = "if_out_octets_per_second"
	// MetricIfInErrors is inbound interface errors per second.
	MetricIfInErrors = "if_in_errors_per_second"
	// MetricIfOutErrors is outbound interface errors per second.
	MetricIfOutErrors = "if_out_errors_per_second"
)

// Label is one name/value pair on a series.
type Label struct {
	Name  string
	Value string
}

// Series identifies a time series by its metric name and labels.
// The store assigns an id from the canonical labels. Name is the metric
// name and is not itself a label.
type Series struct {
	Name   string
	Labels []Label
}

// CanonicalLabels returns a copy of the labels sorted by name, then value.
// Order in Series.Labels is not significant.
func (s Series) CanonicalLabels() []Label {
	out := append([]Label(nil), s.Labels...)
	sort.Slice(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].Value < out[j].Value
	})
	return out
}

// SameSeries reports whether a and b are the same metric with the same
// labels. Label order does not matter.
func SameSeries(a, b Series) bool {
	if a.Name != b.Name || len(a.Labels) != len(b.Labels) {
		return false
	}
	aa := a.CanonicalLabels()
	bb := b.CanonicalLabels()
	for i := range aa {
		if aa[i] != bb[i] {
			return false
		}
	}
	return true
}

// Sample is one observation of a series.
type Sample struct {
	Series Series
	Time   time.Time
	Value  float64
}

// LogEvent is one stored syslog message (requirement 12.1).
// Facility and Severity are the numeric syslog codes.
type LogEvent struct {
	Time     time.Time
	Host     string
	Facility int
	Severity int
	Message  string
}

// VarBind is one SNMP variable binding.
// OID is the numeric OID as received. Value is the textual form.
type VarBind struct {
	OID   string
	Value string
}

// TrapEvent is one stored SNMP trap (requirement 12.2).
// OID is numeric. Name is set when the OID is one of the five standard
// traps; otherwise it is empty.
type TrapEvent struct {
	Time     time.Time
	Source   string
	OID      string
	Name     string
	VarBinds []VarBind
}

// State is the state of an alert. A recovery uses the same Alert type
// with StateRecovered (requirement 11.1).
type State string

const (
	// StateWarn is the warn threshold (requirement 8.11).
	StateWarn State = "warn"
	// StateCritical is the critical threshold or a down target.
	StateCritical State = "critical"
	// StateRecovered clears an alert when the sample is back inside the
	// warn bound.
	StateRecovered State = "recovered"
)

// Alert is an alert or a recovery passed to a notifier and stored for the
// home page.
type Alert struct {
	Time    time.Time
	Target  string
	Name    string
	State   State
	Message string
}

// Outage is one down interval for a target (requirement 10.4).
// End is zero while the outage is open.
type Outage struct {
	Target string
	Start  time.Time
	End    time.Time
}

// Duration is the time from Start to End. An open outage, or an outage
// whose end is before its start, has duration 0. Callers that need the
// length of an open outage subtract Start from their own clock.
func (o Outage) Duration() time.Duration {
	if o.Start.IsZero() || o.End.IsZero() || o.End.Before(o.Start) {
		return 0
	}
	return o.End.Sub(o.Start)
}
