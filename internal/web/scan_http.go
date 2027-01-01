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
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/seanmcadam/barnacle/internal/collect"
	"github.com/seanmcadam/barnacle/internal/collect/snmp"
	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/model"
	"github.com/seanmcadam/barnacle/internal/probe"
)

// scanHold keeps the latest on-demand scan for each canonical target IP.
// The store is in memory. O3-1 does not write scan reports to Pebble.
type scanHold struct {
	mu   sync.Mutex
	byIP map[string]heldScan
}

type heldScan struct {
	report probe.Report
	at     time.Time
}

type scanView struct {
	Title       string
	Status      []StatusItem
	User        string
	Nav         string
	Label       string
	Error       string
	Notice      string
	Restart     []string
	CSRF        string
	Host        string
	Action      string
	ApplyAction string
	BackHref    string
	Report      *probe.Report
}

func (h *scanHold) put(ip string, report probe.Report, at time.Time) {
	if ip == "" {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.byIP == nil {
		h.byIP = map[string]heldScan{}
	}
	h.byIP[ip] = heldScan{report: report, at: at}
}

func (h *scanHold) get(ip string) (heldScan, bool) {
	if ip == "" {
		return heldScan{}, false
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	got, ok := h.byIP[ip]
	return got, ok
}

func scanHref(ref string) string {
	return targetHref(ref) + "/scan"
}

func scanRef(key string, target config.Target) string {
	if key != "" {
		return key
	}
	return target.ScheduleName()
}

// scanIdentity is the limiter, report, and hold key for a configured target.
// It uses the cached canonical IP and does not wait on DNS, matching
// requirement 8.13. After the resolve TTL the last answer is kept so the
// hold key stays the IP scanPost stored. An unresolved hostname falls
// back to the configured address so the scan can still run.
func (s *Server) scanIdentity(target config.Target) (key, host string) {
	key = s.pageKey(target.Address)
	if key == "" {
		key = s.lastResolved(target.Address)
	}
	host = key
	if host == "" {
		host = strings.TrimSpace(target.Address)
		key = host
	}
	return key, host
}

// lookupScanTarget finds the configured target for a scan URL.
// Name, address, a literal IP, and a cached hostname identity match
// the same way the target page does. Stale hostnames are resolved with
// bounded parallelism, and a fresh cache entry still matches its IP.
func (s *Server) lookupScanTarget(ctx context.Context, name string) (config.Target, string, string, bool) {
	if ctx == nil {
		ctx = context.Background()
	}
	target, ok := findConfiguredTarget(s.config(), name)
	if !ok {
		ip := collect.LiteralIdentity(name)
		if ip != "" {
			target, ok = s.hostnameTargetForIP(ctx, ip)
		}
	}
	if !ok {
		return config.Target{}, "", "", false
	}
	if collect.LiteralIdentity(target.Address) == "" {
		s.targetKeyContext(ctx, target.Address)
	}
	key, host := s.scanIdentity(target)
	if host == "" {
		return config.Target{}, "", "", false
	}
	return target, key, host, true
}

// hostnameTargetForIP finds the hostname target whose current or last
// successful identity is ip. Fresh cache hits match without DNS. Stale
// names are resolved together, then the first config-order match wins.
func (s *Server) hostnameTargetForIP(ctx context.Context, ip string) (config.Target, bool) {
	var stale []config.Target
	for _, candidate := range s.config().Targets {
		if collect.LiteralIdentity(candidate.Address) != "" {
			continue
		}
		addr := strings.TrimSpace(candidate.Address)
		if addr == "" {
			continue
		}
		if cached, fresh := s.cachedKey(addr); fresh {
			id := cached
			if id == "" {
				id = s.lastResolved(addr)
			}
			if id == ip {
				return candidate, true
			}
			continue
		}
		stale = append(stale, candidate)
	}
	if len(stale) == 0 {
		return config.Target{}, false
	}
	addrs := make([]string, len(stale))
	for i, candidate := range stale {
		addrs[i] = candidate.Address
	}
	resolved := s.resolveAddresses(ctx, addrs)
	for i, candidate := range stale {
		id := resolved[i]
		if id == "" {
			id = s.lastResolved(candidate.Address)
		}
		if id == ip {
			return candidate, true
		}
	}
	return config.Target{}, false
}

func (s *Server) scanPage(w http.ResponseWriter, r *http.Request) {
	target, key, host, ok := s.lookupScanTarget(r.Context(), r.PathValue("name"))
	if !ok {
		http.NotFound(w, r)
		return
	}
	s.render(w, r, "scan", s.scanView(w, r, target, key, host, "", "", nil, nil))
}

func (s *Server) scanPost(w http.ResponseWriter, r *http.Request) {
	target, key, host, ok := s.lookupScanTarget(r.Context(), r.PathValue("name"))
	if !ok {
		http.NotFound(w, r)
		return
	}
	if err := s.readForm(r); err != nil {
		s.failScan(w, r, target, key, host, err)
		return
	}
	if err := s.checkOutboundHost(r.Context(), host); err != nil {
		s.failScan(w, r, target, key, host, err)
		return
	}
	if err := s.limiter.Allow(key); err != nil {
		s.failScan(w, r, target, key, host, err)
		return
	}
	if err := s.acquireOutbound(r.Context()); err != nil {
		s.failScan(w, r, target, key, host, err)
		return
	}
	defer s.releaseOutbound()
	extendWriteDeadline(w, scanWriteBudget)
	opt := s.probeOptions(host)
	opt.HostKey = strings.TrimSpace(r.FormValue("hostKey"))
	opt.Config = scanProbeConfig(opt.Config, target, host)
	report, err := probe.Run(r.Context(), opt)
	if err != nil {
		s.failScan(w, r, target, key, host, err)
		return
	}
	s.recordScanSamples(r.Context(), key, host, &report)
	s.scans.put(key, report, s.now())
	s.render(w, r, "scan", s.scanView(w, r, target, key, host, "", "", nil, &report))
}

// recordScanSamples reads interface counters after a successful SNMP
// walk and writes rate samples for this target's canonical IP.
// Ad-hoc /probe does not call this. A missing or failed SNMP walk
// leaves the scan report unchanged.
func (s *Server) recordScanSamples(ctx context.Context, key, host string, report *probe.Report) {
	if report == nil || report.SNMP == nil {
		return
	}
	ip, err := model.CanonicalIP(key)
	if err != nil {
		return
	}
	facts := *report.SNMP
	ifaces := scanIfaces(facts)
	if len(ifaces) == 0 {
		report.AddStep("snmp-rates", "no valid interface names", nil)
		return
	}
	port := facts.Port
	if port == 0 {
		port = config.DefaultSNMPPort
	}
	tr := s.transport
	if tr == nil {
		tr = probe.Live{}
	}
	read := func() ([]snmp.IfaceCounters, error) {
		return tr.SNMPCounters(ctx, host, port, facts, ifaces)
	}
	first, err := read()
	if err != nil {
		report.AddStep("snmp-rates", "", err)
		return
	}
	if len(first) == 0 {
		return
	}
	now := s.now()
	var samples []model.Sample
	var rates []snmp.IfaceRate
	if prev, at, ok := s.counters.Previous(ip, now); ok {
		samples, rates = snmp.RatesFromCounters(ip, prev, first, now.Sub(at), now)
	}
	if len(samples) == 0 {
		if err := s.waitSample(ctx, snmp.SampleInterval); err != nil {
			s.counters.Put(ip, now, first)
			held := ratesOrHeld(first)
			attachIfaceLabels(held, ifaces)
			report.Interfaces = held
			report.AddStep("snmp-rates", "", err)
			return
		}
		second, secondErr := read()
		later := s.now()
		if secondErr != nil || len(second) == 0 {
			s.counters.Put(ip, now, first)
			held := ratesOrHeld(first)
			attachIfaceLabels(held, ifaces)
			report.Interfaces = held
			if secondErr != nil {
				report.AddStep("snmp-rates", "", secondErr)
				return
			}
			report.AddStep("snmp-rates", "no interface counters", nil)
			return
		}
		samples, rates = snmp.RatesFromCounters(ip, first, second, later.Sub(now), later)
		s.counters.Put(ip, later, second)
		now = later
	} else {
		s.counters.Put(ip, now, first)
	}
	attachIfaceLabels(rates, ifaces)
	report.Interfaces = rates
	if len(samples) > 0 {
		if err := s.store.AppendSamples(ctx, samples); err != nil {
			report.AddStep("snmp-rates", "", err)
			return
		}
	}
	report.AddStep("snmp-rates", snmp.SampleDetail(rates), nil)
}

func (s *Server) waitSample(ctx context.Context, d time.Duration) error {
	if s.sampleWait != nil {
		return s.sampleWait(ctx, d)
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// scanProbeConfig copies cfg and points the scanned target at host.
// The scan is locked to the canonical IP, while config may still name
// that target by hostname. Matching on the IP lets the walk use the
// saved SNMP port, including a non-default port such as 1161.
func scanProbeConfig(cfg config.Config, target config.Target, host string) config.Config {
	if host == "" {
		return cfg
	}
	out := cfg
	out.Targets = append([]config.Target(nil), cfg.Targets...)
	for i, item := range out.Targets {
		if item.ScheduleName() != target.ScheduleName() && item.Address != target.Address {
			continue
		}
		item.Address = host
		out.Targets[i] = item
		break
	}
	return out
}

func scanIfaces(facts probe.SNMPFacts) []snmp.Iface {
	n := len(facts.Interfaces)
	if n > 64 {
		n = 64
	}
	out := make([]snmp.Iface, 0, n)
	used := map[string]struct{}{}
	seenIndex := map[int]struct{}{}
	for i := 0; i < n; i++ {
		raw := strings.TrimSpace(facts.Interfaces[i])
		index := 0
		if i < len(facts.Indexes) {
			index = facts.Indexes[i]
		}
		if index <= 0 {
			index = i + 1
		}
		if _, ok := seenIndex[index]; ok {
			continue
		}
		name := config.IfaceIdent(raw, index, used)
		if err := config.ValidIface(name); err != nil {
			continue
		}
		seenIndex[index] = struct{}{}
		out = append(out, snmp.Iface{
			Name: name, Index: index, Label: config.IfaceLabel(raw, name),
		})
	}
	return out
}

func attachIfaceLabels(rates []snmp.IfaceRate, ifaces []snmp.Iface) {
	if len(rates) == 0 || len(ifaces) == 0 {
		return
	}
	labels := make(map[string]string, len(ifaces))
	for _, iface := range ifaces {
		if iface.Label != "" {
			labels[iface.Name] = iface.Label
		}
	}
	for i := range rates {
		if label := labels[rates[i].Name]; label != "" {
			rates[i].Label = label
		}
	}
}

func ratesOrHeld(curr []snmp.IfaceCounters) []snmp.IfaceRate {
	out := make([]snmp.IfaceRate, 0, len(curr))
	for _, item := range curr {
		out = append(out, snmp.IfaceRate{Name: item.Name})
	}
	return out
}

func (s *Server) scanApply(w http.ResponseWriter, r *http.Request) {
	target, key, host, ok := s.lookupScanTarget(r.Context(), r.PathValue("name"))
	if !ok {
		http.NotFound(w, r)
		return
	}
	if err := s.readForm(r); err != nil {
		s.failScanApply(w, r, target, key, host, err)
		return
	}
	held, ok := s.scans.get(key)
	if !ok {
		s.failScanApply(w, r, target, key, host, errors.New("scan: run the scan again"))
		return
	}
	report := held.report
	ids := r.Form["suggestion"]
	thresholds := r.Form["threshold"]
	ack := flagOn(r.FormValue("acknowledge"))
	display := displayChoices(r.Form)
	suggestions := probe.FilterHost(probe.ApplyDisplay(report.Suggestions, display), host)
	note, err := s.commit(r.Context(), func(cfg *config.Config) error {
		next, err := probe.Merge(*cfg, suggestions, ids, thresholds, ack)
		if err != nil {
			return err
		}
		*cfg = next
		return nil
	})
	if err != nil {
		s.renderStatus(w, r, http.StatusBadRequest, "scan", s.scanView(w, r, target, key, host, err.Error(), "", nil, &report))
		return
	}
	s.render(w, r, "scan", s.scanView(w, r, target, key, host, "", "Saved.", note.Restart, &report))
}

func (s *Server) scanView(w http.ResponseWriter, r *http.Request, target config.Target, key, host, errText, notice string, restart []string, report *probe.Report) scanView {
	label := strings.TrimSpace(target.Name)
	if label == "" {
		label = host
	}
	if report == nil {
		if held, ok := s.scans.get(key); ok {
			got := held.report
			report = &got
		}
	}
	ref := scanRef(key, target)
	return scanView{
		Title:       "Scan " + label,
		Label:       label,
		Error:       errText,
		Notice:      notice,
		Restart:     restart,
		CSRF:        s.csrfToken(w, r),
		Host:        host,
		Action:      scanHref(ref),
		ApplyAction: scanHref(ref) + "/apply",
		BackHref:    targetHref(ref),
		Report:      report,
	}
}

func (s *Server) failScan(w http.ResponseWriter, r *http.Request, target config.Target, key, host string, err error) {
	status := http.StatusBadRequest
	if errors.Is(err, errCSRF) {
		status = http.StatusForbidden
	}
	if errors.Is(err, probe.ErrLimited) {
		status = http.StatusTooManyRequests
	}
	s.renderStatus(w, r, status, "scan", s.scanView(w, r, target, key, host, err.Error(), "", nil, nil))
}

func (s *Server) failScanApply(w http.ResponseWriter, r *http.Request, target config.Target, key, host string, err error) {
	status := http.StatusBadRequest
	if errors.Is(err, errCSRF) {
		status = http.StatusForbidden
	}
	s.renderStatus(w, r, status, "scan", s.scanView(w, r, target, key, host, err.Error(), "", nil, nil))
}
