// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package web

import (
	"errors"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/seanmcadam/barnacle/internal/config"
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

// scanIdentity is the limiter and report key for a configured target.
// The canonical IP is preferred. A hostname that has not resolved yet
// falls back to the configured address so the scan can still run.
func (s *Server) scanIdentity(target config.Target) (key, host string) {
	key = s.targetKey(target.Address)
	host = key
	if host == "" {
		host = strings.TrimSpace(target.Address)
		key = host
	}
	return key, host
}

func (s *Server) lookupScanTarget(name string) (config.Target, string, string, bool) {
	target, ok := findConfiguredTarget(s.config(), name)
	if !ok {
		return config.Target{}, "", "", false
	}
	key, host := s.scanIdentity(target)
	if host == "" {
		return config.Target{}, "", "", false
	}
	return target, key, host, true
}

func (s *Server) scanPage(w http.ResponseWriter, r *http.Request) {
	target, key, host, ok := s.lookupScanTarget(r.PathValue("name"))
	if !ok {
		http.NotFound(w, r)
		return
	}
	s.render(w, "scan", s.scanView(w, r, target, key, host, "", "", nil, nil))
}

func (s *Server) scanPost(w http.ResponseWriter, r *http.Request) {
	target, key, host, ok := s.lookupScanTarget(r.PathValue("name"))
	if !ok {
		http.NotFound(w, r)
		return
	}
	if err := s.readForm(r); err != nil {
		s.failScan(w, r, target, key, host, err)
		return
	}
	if err := s.limiter.Allow(key); err != nil {
		s.failScan(w, r, target, key, host, err)
		return
	}
	opt := s.probeOptions(host)
	report, err := probe.Run(r.Context(), opt)
	if err != nil {
		s.failScan(w, r, target, key, host, err)
		return
	}
	s.scans.put(key, report, s.now())
	s.render(w, "scan", s.scanView(w, r, target, key, host, "", "", nil, &report))
}

func (s *Server) scanApply(w http.ResponseWriter, r *http.Request) {
	target, key, host, ok := s.lookupScanTarget(r.PathValue("name"))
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
		s.renderStatus(w, http.StatusBadRequest, "scan", s.scanView(w, r, target, key, host, err.Error(), "", nil, &report))
		return
	}
	s.render(w, "scan", s.scanView(w, r, target, key, host, "", "Saved.", note.Restart, &report))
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
	s.renderStatus(w, status, "scan", s.scanView(w, r, target, key, host, err.Error(), "", nil, nil))
}

func (s *Server) failScanApply(w http.ResponseWriter, r *http.Request, target config.Target, key, host string, err error) {
	status := http.StatusBadRequest
	if errors.Is(err, errCSRF) {
		status = http.StatusForbidden
	}
	s.renderStatus(w, status, "scan", s.scanView(w, r, target, key, host, err.Error(), "", nil, nil))
}
