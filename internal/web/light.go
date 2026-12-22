// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package web

import (
	"fmt"
	"strings"
)

const (
	toneUnknown = "unknown"

	reasonNoData = "nodata"
	reasonStale  = "stale"
	reasonCheck  = "check"
	reasonGated  = "gated"
)

// lightCheck is one web, DNS, or SNMP result already read for a target.
// Known is false when that check has no fresh sample yet.
type lightCheck struct {
	Name  string
	Kind  string
	Known bool
	Stale bool
	Fail  bool
}

// lightInput is the stored state decideLight needs. The homepage fills
// it from config and the store. The function itself does not read either.
type lightInput struct {
	Pinged          bool
	Gated           bool
	Upstream        string
	Down            bool
	HasPing         bool
	PingFresh       bool
	Unreachable     bool
	LatencyMS       *float64
	LatencyWarn     *float64
	LatencyCritical *float64
	Checks          []lightCheck
	Degraded        bool
	Flapping        bool
	Other           []string
}

// lightResult is one homepage traffic light.
type lightResult struct {
	Tone   string
	Reason string
	Detail string
}

// decideLight chooses the homepage traffic light for one target entry.
//
// Red is the ping downAfter/upAfter state, or every check failing on a
// check-only entry. Yellow is a reachable target over its own latency
// warn bound, a failing web, DNS, or SNMP check, or another existing
// warn condition. Green needs a fresh reachable result, latency inside
// the bound when one is set, and nothing failing. Gated, missing, and
// stale results stay neutral. Latency never yellows a target that has
// no latency warn threshold.
func decideLight(in lightInput) lightResult {
	if in.Gated {
		detail := in.Upstream
		if detail == "" {
			detail = "upstream down"
		}
		return lightResult{Tone: toneGated, Reason: reasonUpstream, Detail: detail}
	}
	if in.Pinged {
		return pingedLight(in)
	}
	return checkOnlyLight(in)
}

func pingedLight(in lightInput) lightResult {
	if in.Down {
		return lightResult{Tone: toneRed, Reason: reasonDown, Detail: "down"}
	}
	if !in.HasPing {
		return lightResult{Tone: toneUnknown, Reason: reasonNoData, Detail: "no data"}
	}
	if !in.PingFresh {
		return lightResult{Tone: toneUnknown, Reason: reasonStale, Detail: "stale"}
	}

	var reasons []string
	if in.Unreachable || in.Degraded {
		reasons = append(reasons, "missed ping")
	}
	if detail := latencyDetail(in); detail != "" {
		reasons = append(reasons, detail)
	}
	reasons = append(reasons, failedCheckDetails(in.Checks)...)
	if in.Flapping {
		reasons = append(reasons, "flapping")
	}
	reasons = append(reasons, in.Other...)
	if len(reasons) > 0 {
		return lightResult{Tone: toneYellow, Reason: yellowReason(in, reasons), Detail: strings.Join(reasons, "; ")}
	}
	if missing := unknownCheckResult(in.Checks); missing.Tone != "" {
		return missing
	}
	return lightResult{Tone: toneGreen, Reason: reasonUp, Detail: "up"}
}

func unknownCheckResult(checks []lightCheck) lightResult {
	unknown := false
	stale := false
	for _, check := range checks {
		if check.Kind == "snmp" {
			continue
		}
		if check.Known {
			continue
		}
		unknown = true
		if check.Stale {
			stale = true
		}
	}
	if !unknown {
		return lightResult{}
	}
	if stale {
		return lightResult{Tone: toneUnknown, Reason: reasonStale, Detail: "stale"}
	}
	return lightResult{Tone: toneUnknown, Reason: reasonNoData, Detail: "no data"}
}

func checkOnlyLight(in lightInput) lightResult {
	if len(in.Checks) == 0 {
		return lightResult{Tone: toneUnknown, Reason: reasonNoData, Detail: "no data"}
	}
	known, failed, passed := 0, 0, 0
	var failDetails []string
	unknown := false
	for _, check := range in.Checks {
		if !check.Known {
			unknown = true
			continue
		}
		known++
		if check.Fail {
			failed++
			failDetails = append(failDetails, checkDetail(check))
			continue
		}
		passed++
	}
	if known == 0 {
		reason := reasonNoData
		detail := "no data"
		if staleChecks(in.Checks) {
			reason = reasonStale
			detail = "stale"
		}
		return lightResult{Tone: toneUnknown, Reason: reason, Detail: detail}
	}
	if failed == known && !unknown && passed == 0 {
		return lightResult{Tone: toneRed, Reason: reasonDown, Detail: strings.Join(failDetails, "; ")}
	}
	if failed > 0 {
		return lightResult{Tone: toneYellow, Reason: reasonCheck, Detail: strings.Join(failDetails, "; ")}
	}
	if unknown {
		return lightResult{Tone: toneUnknown, Reason: reasonNoData, Detail: "no data"}
	}
	return lightResult{Tone: toneGreen, Reason: reasonUp, Detail: "up"}
}

func latencyDetail(in lightInput) string {
	if in.LatencyWarn == nil || in.LatencyMS == nil {
		return ""
	}
	if *in.LatencyMS < *in.LatencyWarn {
		return ""
	}
	detail := fmt.Sprintf("latency %s ms, warn %s ms", formatMS(*in.LatencyMS), formatMS(*in.LatencyWarn))
	if in.LatencyCritical != nil && *in.LatencyMS >= *in.LatencyCritical {
		detail = fmt.Sprintf("latency %s ms, critical %s ms", formatMS(*in.LatencyMS), formatMS(*in.LatencyCritical))
	}
	return detail
}

func failedCheckDetails(checks []lightCheck) []string {
	var out []string
	for _, check := range checks {
		if check.Known && check.Fail {
			out = append(out, checkDetail(check))
		}
	}
	return out
}

func checkDetail(check lightCheck) string {
	name := strings.TrimSpace(check.Name)
	kind := strings.TrimSpace(check.Kind)
	switch {
	case name != "" && kind != "":
		return name + " " + kind + " failing"
	case name != "":
		return name + " failing"
	case kind != "":
		return kind + " failing"
	default:
		return "check failing"
	}
}

func yellowReason(in lightInput, reasons []string) string {
	if latencyDetail(in) != "" {
		return reasonWarn
	}
	if len(failedCheckDetails(in.Checks)) > 0 {
		return reasonCheck
	}
	if in.Unreachable || in.Degraded {
		return reasonDegraded
	}
	if in.Flapping {
		return reasonFlapping
	}
	if len(reasons) > 0 {
		return reasonWarn
	}
	return reasonWarn
}

func staleChecks(checks []lightCheck) bool {
	stale := false
	for _, check := range checks {
		if check.Known {
			return false
		}
		if check.Stale {
			stale = true
		}
	}
	return stale
}

func formatMS(v float64) string {
	if v == float64(int64(v)) {
		return fmt.Sprintf("%.0f", v)
	}
	return fmt.Sprintf("%.2f", v)
}
