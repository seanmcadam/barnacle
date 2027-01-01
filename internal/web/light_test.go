// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package web

import (
	"strings"
	"testing"
)

func TestDecideLight(t *testing.T) {
	warn := 50.0
	crit := 200.0
	okLatency := 12.0
	overWarn := 84.0
	overCrit := 250.0
	under := 49.9

	passHTTP := lightCheck{Name: "admin", Kind: "http", Known: true}
	failHTTP := lightCheck{Name: "admin", Kind: "http", Known: true, Fail: true}
	passDNS := lightCheck{Name: "resolver", Kind: "dns", Known: true}
	failDNS := lightCheck{Name: "resolver", Kind: "dns", Known: true, Fail: true}
	passSNMP := lightCheck{Name: "switch", Kind: "snmp", Known: true}
	failSNMP := lightCheck{Name: "switch", Kind: "snmp", Known: true, Fail: true, Detail: "SNMP is not answering"}

	reachable := lightInput{Pinged: true, HasPing: true, PingFresh: true}

	cases := []struct {
		name   string
		in     lightInput
		tone   string
		reason string
		detail string
	}{
		{
			name:   "reachable inside the latency bound is green",
			in:     withLatency(reachable, &okLatency, &warn, &crit),
			tone:   toneGreen,
			reason: reasonUp,
			detail: "up",
		},
		{
			name:   "latency above the warn threshold is yellow",
			in:     withLatency(reachable, &overWarn, &warn, &crit),
			tone:   toneYellow,
			reason: reasonWarn,
			detail: "latency 84 ms, warn 50 ms",
		},
		{
			name:   "latency at the warn threshold is yellow",
			in:     withLatency(reachable, &warn, &warn, &crit),
			tone:   toneYellow,
			reason: reasonWarn,
			detail: "latency 50 ms, warn 50 ms",
		},
		{
			name:   "latency just under warn stays green",
			in:     withLatency(reachable, &under, &warn, &crit),
			tone:   toneGreen,
			reason: reasonUp,
			detail: "up",
		},
		{
			name:   "no latency threshold never yellows from latency",
			in:     withLatency(reachable, &overCrit, nil, nil),
			tone:   toneGreen,
			reason: reasonUp,
			detail: "up",
		},
		{
			name:   "latency critical on a reachable target is yellow, not red",
			in:     withLatency(reachable, &overCrit, &warn, &crit),
			tone:   toneYellow,
			reason: reasonWarn,
			detail: "latency 250 ms, critical 200 ms",
		},
		{
			name:   "unreachable target is red",
			in:     lightInput{Pinged: true, Down: true, HasPing: true, PingFresh: true, Unreachable: true},
			tone:   toneRed,
			reason: reasonDown,
			detail: "down",
		},
		{
			name:   "down wins over a failing check",
			in:     lightInput{Pinged: true, Down: true, HasPing: true, PingFresh: true, Checks: []lightCheck{failHTTP}},
			tone:   toneRed,
			reason: reasonDown,
			detail: "down",
		},
		{
			name:   "below downAfter is yellow, not red",
			in:     lightInput{Pinged: true, HasPing: true, PingFresh: true, Unreachable: true, Degraded: true},
			tone:   toneYellow,
			reason: reasonDegraded,
			detail: "missed ping",
		},
		{
			name:   "failing web check on a reachable target is yellow",
			in:     lightInput{Pinged: true, HasPing: true, PingFresh: true, Checks: []lightCheck{failHTTP}},
			tone:   toneYellow,
			reason: reasonCheck,
			detail: "admin http failing",
		},
		{
			name:   "failing DNS check on a reachable target is yellow",
			in:     lightInput{Pinged: true, HasPing: true, PingFresh: true, Checks: []lightCheck{failDNS}},
			tone:   toneYellow,
			reason: reasonCheck,
			detail: "resolver dns failing",
		},
		{
			name:   "failing SNMP check on a reachable target is yellow",
			in:     lightInput{Pinged: true, HasPing: true, PingFresh: true, Checks: []lightCheck{failSNMP}},
			tone:   toneYellow,
			reason: reasonCheck,
			detail: "SNMP is not answering",
		},
		{
			name:   "a banner miss without a stored reason is yellow",
			in:     lightInput{Pinged: true, HasPing: true, PingFresh: true, BannerFail: true},
			tone:   toneYellow,
			reason: reasonCheck,
			detail: "ssh banner failing",
		},
		{
			name:   "passing checks stay green",
			in:     lightInput{Pinged: true, HasPing: true, PingFresh: true, Checks: []lightCheck{passHTTP, passDNS, passSNMP}},
			tone:   toneGreen,
			reason: reasonUp,
			detail: "up",
		},
		{
			name:   "gated is neutral and keeps the upstream reason",
			in:     lightInput{Pinged: true, Gated: true, Down: true, Upstream: "upstream down for 3m"},
			tone:   toneGated,
			reason: reasonUpstream,
			detail: "upstream down for 3m",
		},
		{
			name:   "no ping result is unknown, never green",
			in:     lightInput{Pinged: true},
			tone:   toneUnknown,
			reason: reasonNoData,
			detail: "no data",
		},
		{
			name:   "stale ping is unknown, never green",
			in:     lightInput{Pinged: true, HasPing: true, PingFresh: false},
			tone:   toneUnknown,
			reason: reasonStale,
			detail: "stale",
		},
		{
			name:   "packet loss and other warn conditions are yellow",
			in:     lightInput{Pinged: true, HasPing: true, PingFresh: true, Other: []string{"packet loss 25%, warn 20%"}},
			tone:   toneYellow,
			reason: reasonWarn,
			detail: "packet loss 25%, warn 20%",
		},
		{
			name:   "flapping is yellow",
			in:     lightInput{Pinged: true, HasPing: true, PingFresh: true, Flapping: true},
			tone:   toneYellow,
			reason: reasonFlapping,
			detail: "flapping",
		},
		{
			name:   "check-only all passing is green",
			in:     lightInput{Checks: []lightCheck{passHTTP, passDNS}},
			tone:   toneGreen,
			reason: reasonUp,
			detail: "up",
		},
		{
			name:   "check-only some failing is yellow",
			in:     lightInput{Checks: []lightCheck{passHTTP, failDNS}},
			tone:   toneYellow,
			reason: reasonCheck,
			detail: "resolver dns failing",
		},
		{
			name:   "check-only all failing is red",
			in:     lightInput{Checks: []lightCheck{failHTTP, failDNS}},
			tone:   toneRed,
			reason: reasonDown,
			detail: "admin http failing; resolver dns failing",
		},
		{
			name:   "check-only with no result is unknown",
			in:     lightInput{Checks: []lightCheck{{Name: "admin", Kind: "http"}}},
			tone:   toneUnknown,
			reason: reasonNoData,
			detail: "no data",
		},
		{
			name:   "check-only stale is unknown",
			in:     lightInput{Checks: []lightCheck{{Name: "admin", Kind: "http", Stale: true}}},
			tone:   toneUnknown,
			reason: reasonStale,
			detail: "stale",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := decideLight(tc.in)
			if got.Tone != tc.tone || got.Reason != tc.reason || got.Detail != tc.detail {
				t.Fatalf("got %+v, want tone=%s reason=%s detail=%q", got, tc.tone, tc.reason, tc.detail)
			}
			if got.Tone == toneGreen && (tc.in.Gated || !tc.in.HasPing && tc.in.Pinged) {
				t.Fatal("green from a gated or empty pinged input")
			}
		})
	}
}

func withLatency(in lightInput, ms, warn, crit *float64) lightInput {
	in.LatencyMS = ms
	in.LatencyWarn = warn
	in.LatencyCritical = crit
	return in
}

func TestDecideLightDoesNotUseColorWordsAlone(t *testing.T) {
	got := decideLight(lightInput{Pinged: true, HasPing: true, PingFresh: true})
	if got.Detail == "" || strings.Contains(got.Detail, "green") {
		t.Fatalf("detail %q", got.Detail)
	}
}
