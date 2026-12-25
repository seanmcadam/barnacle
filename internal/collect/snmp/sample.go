// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package snmp

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/seanmcadam/barnacle/internal/model"
)

// SampleInterval is the pause between the two counter reads of one
// on-demand scan. A first scan can then emit a rate inside the 15s
// scan budget. A later scan prefers a delta against the snapshot held
// from the previous scan of that IP when that snapshot is still fresh.
const SampleInterval = time.Second

// HoldMaxAge is how long a held counter snapshot stays usable as the
// previous point for a later scan of the same IP.
const HoldMaxAge = 2 * time.Minute

// IfaceCounters is one interface counter snapshot. Octet width is 64
// when ifHCInOctets / ifHCOutOctets answered, otherwise 32 from
// ifInOctets / ifOutOctets. Error counters are 32-bit.
type IfaceCounters struct {
	Name      string
	Index     int
	InOctets  uint64
	OutOctets uint64
	InWidth   int
	OutWidth  int
	InErrors  uint64
	OutErrors uint64
	HasIn     bool
	HasOut    bool
	HasInErr  bool
	HasOutErr bool
}

// IfaceRate is the in-memory summary of one sampled interface.
// Secrets are not part of this value.
type IfaceRate struct {
	Name   string  `json:"name"`
	Label  string  `json:"label,omitempty"`
	InBps  float64 `json:"inBps,omitempty"`
	OutBps float64 `json:"outBps,omitempty"`
	InErr  float64 `json:"inErr,omitempty"`
	OutErr float64 `json:"outErr,omitempty"`
	OK     bool    `json:"ok"`
}

// CounterHold keeps the latest counter snapshot for each canonical IP
// so a later on-demand scan can form a rate without a second read.
type CounterHold struct {
	mu   sync.Mutex
	byIP map[string]heldCounters
}

type heldCounters struct {
	at     time.Time
	ifaces map[string]IfaceCounters
}

type heldPoint struct {
	value uint64
	width int
	ok    bool
}

// ReadCounters reads bandwidth and error counters for ifaces.
// ifHCInOctets and ifHCOutOctets are preferred. A missing HC counter
// falls back to the 32-bit ifInOctets or ifOutOctets. Names are kept
// as given; the caller validates them.
func ReadCounters(ctx context.Context, client Client, ifaces []Iface) ([]IfaceCounters, error) {
	if client == nil {
		return nil, errors.New("snmp: no client")
	}
	if len(ifaces) == 0 {
		return nil, nil
	}
	var oids []string
	type slot struct {
		iface Iface
		base  int
	}
	slots := make([]slot, 0, len(ifaces))
	for _, iface := range ifaces {
		if iface.Index <= 0 || strings.TrimSpace(iface.Name) == "" {
			continue
		}
		slots = append(slots, slot{iface: iface, base: len(oids)})
		oids = append(oids,
			indexed(OIDIfHCInOctets, iface.Index),
			indexed(OIDIfHCOutOctets, iface.Index),
			indexed(OIDIfInOctets, iface.Index),
			indexed(OIDIfOutOctets, iface.Index),
			indexed(OIDIfInErrors, iface.Index),
			indexed(OIDIfOutErrors, iface.Index),
		)
	}
	if len(oids) == 0 {
		return nil, errors.New("snmp: no interface index")
	}
	vars, err := client.Get(ctx, oids)
	if err != nil {
		return nil, err
	}
	byOID := make(map[string]Var, len(vars))
	for i, v := range vars {
		oid := v.OID
		if oid == "" && i < len(oids) {
			oid = strings.TrimPrefix(oids[i], ".")
		}
		byOID[strings.TrimPrefix(oid, ".")] = v
	}
	out := make([]IfaceCounters, 0, len(slots))
	for _, item := range slots {
		got := IfaceCounters{Name: item.iface.Name, Index: item.iface.Index}
		hcIn, hcInOK := counterAt(byOID, oids[item.base])
		hcOut, hcOutOK := counterAt(byOID, oids[item.base+1])
		in32, in32OK := counterAt(byOID, oids[item.base+2])
		out32, out32OK := counterAt(byOID, oids[item.base+3])
		inErr, inErrOK := counterAt(byOID, oids[item.base+4])
		outErr, outErrOK := counterAt(byOID, oids[item.base+5])
		switch {
		case hcInOK:
			got.InOctets, got.InWidth, got.HasIn = hcIn, width64, true
		case in32OK:
			got.InOctets, got.InWidth, got.HasIn = in32, width32, true
		}
		switch {
		case hcOutOK:
			got.OutOctets, got.OutWidth, got.HasOut = hcOut, width64, true
		case out32OK:
			got.OutOctets, got.OutWidth, got.HasOut = out32, width32, true
		}
		if inErrOK {
			got.InErrors, got.HasInErr = inErr, true
		}
		if outErrOK {
			got.OutErrors, got.HasOutErr = outErr, true
		}
		if got.HasIn || got.HasOut || got.HasInErr || got.HasOutErr {
			out = append(out, got)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("snmp: no interface counters")
	}
	return out, nil
}

func counterAt(byOID map[string]Var, oid string) (uint64, bool) {
	v, ok := byOID[strings.TrimPrefix(oid, ".")]
	if !ok || !v.OK || v.IsText {
		return 0, false
	}
	return v.Uint, true
}

// RatesFromCounters turns two snapshots into per-interface rate samples
// labeled with identity and the interface name. A wrap stays
// non-negative. A reset or a width change emits no rate for that
// counter. dt must be positive.
func RatesFromCounters(identity string, prev, curr []IfaceCounters, dt time.Duration, at time.Time) ([]model.Sample, []IfaceRate) {
	if identity == "" || dt <= 0 {
		return nil, summaries(curr, nil)
	}
	before := make(map[string]IfaceCounters, len(prev))
	for _, item := range prev {
		before[item.Name] = item
	}
	var samples []model.Sample
	rates := make([]IfaceRate, 0, len(curr))
	for _, now := range curr {
		sum := IfaceRate{Name: now.Name}
		old, ok := before[now.Name]
		if !ok {
			rates = append(rates, sum)
			continue
		}
		if rate, ok := heldRate(heldPoint{old.InOctets, old.InWidth, old.HasIn}, heldPoint{now.InOctets, now.InWidth, now.HasIn}, dt); ok {
			sum.InBps = rate
			sum.OK = true
			samples = append(samples, model.Sample{
				Series: Series(model.MetricIfInOctets, identity, now.Name),
				Time:   at, Value: rate,
			})
		}
		if rate, ok := heldRate(heldPoint{old.OutOctets, old.OutWidth, old.HasOut}, heldPoint{now.OutOctets, now.OutWidth, now.HasOut}, dt); ok {
			sum.OutBps = rate
			sum.OK = true
			samples = append(samples, model.Sample{
				Series: Series(model.MetricIfOutOctets, identity, now.Name),
				Time:   at, Value: rate,
			})
		}
		if rate, ok := heldRate(heldPoint{old.InErrors, width32, old.HasInErr}, heldPoint{now.InErrors, width32, now.HasInErr}, dt); ok {
			sum.InErr = rate
			sum.OK = true
			samples = append(samples, model.Sample{
				Series: Series(model.MetricIfInErrors, identity, now.Name),
				Time:   at, Value: rate,
			})
		}
		if rate, ok := heldRate(heldPoint{old.OutErrors, width32, old.HasOutErr}, heldPoint{now.OutErrors, width32, now.HasOutErr}, dt); ok {
			sum.OutErr = rate
			sum.OK = true
			samples = append(samples, model.Sample{
				Series: Series(model.MetricIfOutErrors, identity, now.Name),
				Time:   at, Value: rate,
			})
		}
		rates = append(rates, sum)
	}
	return samples, rates
}

func heldRate(prev, curr heldPoint, dt time.Duration) (float64, bool) {
	if !prev.ok || !curr.ok || prev.width != curr.width {
		return 0, false
	}
	if resetDelta(prev.value, curr.value, curr.width) {
		return 0, false
	}
	rate, ok := CounterRate(prev.value, curr.value, dt, curr.width)
	if !ok || rate < 0 {
		return 0, false
	}
	return rate, true
}

// resetDelta reports a reboot or other counter reset: the value moved
// backwards by more than half the modulus. A wrap stays within that
// half and is not a reset. On-demand samples skip a reset so a reboot
// cannot write a huge spike from treating the new value as the delta.
func resetDelta(prev, curr uint64, width int) bool {
	if width == 32 {
		prev &= 0xffffffff
		curr &= 0xffffffff
	}
	if curr >= prev {
		return false
	}
	var wrapped uint64
	if width == 64 {
		wrapped = curr - prev
	} else {
		wrapped = uint64(uint32(curr) - uint32(prev))
	}
	half := uint64(1) << (width - 1)
	return wrapped > half
}

func summaries(curr []IfaceCounters, rates []IfaceRate) []IfaceRate {
	if len(rates) > 0 {
		return rates
	}
	out := make([]IfaceRate, 0, len(curr))
	for _, item := range curr {
		out = append(out, IfaceRate{Name: item.Name})
	}
	return out
}

// Put stores curr as the latest snapshot for ip.
func (h *CounterHold) Put(ip string, at time.Time, curr []IfaceCounters) {
	if h == nil || ip == "" {
		return
	}
	copied := make(map[string]IfaceCounters, len(curr))
	for _, item := range curr {
		copied[item.Name] = item
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.byIP == nil {
		h.byIP = map[string]heldCounters{}
	}
	h.byIP[ip] = heldCounters{at: at, ifaces: copied}
}

// Previous returns the held snapshot for ip when it is still fresh.
func (h *CounterHold) Previous(ip string, now time.Time) ([]IfaceCounters, time.Time, bool) {
	if h == nil || ip == "" {
		return nil, time.Time{}, false
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	got, ok := h.byIP[ip]
	if !ok || now.Sub(got.at) <= 0 || now.Sub(got.at) > HoldMaxAge {
		return nil, time.Time{}, false
	}
	out := make([]IfaceCounters, 0, len(got.ifaces))
	for _, item := range got.ifaces {
		out = append(out, item)
	}
	return out, got.at, true
}

// SampleDetail is the scan-step text for sampled interfaces.
func SampleDetail(rates []IfaceRate) string {
	if len(rates) == 0 {
		return "no interface counters"
	}
	names := make([]string, 0, len(rates))
	n := 0
	for _, item := range rates {
		if item.Name == "" {
			continue
		}
		display := item.Name
		if item.Label != "" {
			display = item.Label
		}
		names = append(names, display)
		if item.OK {
			n++
		}
	}
	if n == 0 {
		return fmt.Sprintf("%d interfaces held", len(names))
	}
	return fmt.Sprintf("%d interfaces: %s", n, strings.Join(names, ", "))
}
