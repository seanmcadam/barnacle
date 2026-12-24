// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package web

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/probe"
	gossh "golang.org/x/crypto/ssh"
)

const (
	probeMemory  = 10 * time.Minute
	probeHoldMax = 32
)

type heldProbe struct {
	host   string
	report probe.Report
	at     time.Time
}

type probeHold struct {
	mu   sync.Mutex
	runs map[string]heldProbe
}

type probeView struct {
	Title   string
	Status  []StatusItem
	User    string
	Nav     string
	Error   string
	Notice  string
	CSRF    string
	Host    string
	Token   string
	Report  *probe.Report
	Restart []string
}

type probeJSON struct {
	probe.Report
	Token string `json:"token"`
}

func (h *probeHold) put(token, host string, report probe.Report, at time.Time) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.runs == nil {
		h.runs = map[string]heldProbe{}
	}
	h.expireLocked(at)
	h.runs[token] = heldProbe{host: host, report: report, at: at}
	for len(h.runs) > probeHoldMax {
		h.dropOldestLocked()
	}
}

func (h *probeHold) get(token, host string, now time.Time) (heldProbe, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.expireLocked(now)
	if token == "" || host == "" {
		return heldProbe{}, false
	}
	got, ok := h.runs[token]
	if !ok || got.host != host {
		return heldProbe{}, false
	}
	return got, true
}

func (h *probeHold) expireLocked(now time.Time) {
	for token, run := range h.runs {
		if now.Sub(run.at) > probeMemory {
			delete(h.runs, token)
		}
	}
}

func (h *probeHold) dropOldestLocked() {
	var oldest string
	var at time.Time
	for token, run := range h.runs {
		if oldest == "" || run.at.Before(at) || (run.at.Equal(at) && token < oldest) {
			oldest, at = token, run.at
		}
	}
	if oldest != "" {
		delete(h.runs, oldest)
	}
}

func newProbeToken() (string, error) {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

func (s *Server) probePage(w http.ResponseWriter, r *http.Request) {
	s.render(w, r, "probe", probeView{Title: "Probe", CSRF: s.csrfToken(w, r)})
}

func (s *Server) probePost(w http.ResponseWriter, r *http.Request) {
	host, api, hostKey, err := s.probeHost(r)
	if err != nil {
		s.failProbe(w, r, host, err)
		return
	}
	if err := s.checkOutboundHost(r.Context(), host); err != nil {
		s.failProbe(w, r, host, err)
		return
	}
	if err := s.limiter.Allow(host); err != nil {
		s.failProbe(w, r, host, err)
		return
	}
	if err := s.acquireOutbound(r.Context()); err != nil {
		s.failProbe(w, r, host, err)
		return
	}
	defer s.releaseOutbound()
	opt := s.probeOptions(host)
	opt.HostKey = hostKey
	report, err := probe.Run(r.Context(), opt)
	if err != nil {
		s.failProbe(w, r, host, err)
		return
	}
	token, err := newProbeToken()
	if err != nil {
		s.failProbe(w, r, host, err)
		return
	}
	s.held.put(token, host, report, s.now())
	if api {
		writeJSON(w, http.StatusOK, probeJSON{Report: report, Token: token})
		return
	}
	s.render(w, r, "probe", probeView{
		Title: "Probe", CSRF: s.csrfToken(w, r), Host: host, Token: token, Report: &report,
	})
}

func (s *Server) probeApply(w http.ResponseWriter, r *http.Request) {
	ids, thresholds := []string(nil), []string(nil)
	display := map[string]string{}
	ack := false
	token, host := "", ""
	api := wantsAPI(r)
	if api {
		if err := checkAPI(r); err != nil {
			s.failProbe(w, r, "", err)
			return
		}
		var body struct {
			IDs         []string          `json:"ids"`
			Thresholds  []string          `json:"thresholds"`
			Acknowledge bool              `json:"acknowledge"`
			Display     map[string]string `json:"display"`
			Token       string            `json:"token"`
			Host        string            `json:"host"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, maxFormBytes)).Decode(&body); err != nil {
			s.failProbe(w, r, "", err)
			return
		}
		ids, thresholds, ack, display = body.IDs, body.Thresholds, body.Acknowledge, body.Display
		token, host = strings.TrimSpace(body.Token), strings.TrimSpace(body.Host)
	} else {
		if err := s.readForm(r); err != nil {
			s.failProbe(w, r, "", err)
			return
		}
		ids = r.Form["suggestion"]
		thresholds = r.Form["threshold"]
		ack = flagOn(r.FormValue("acknowledge"))
		display = displayChoices(r.Form)
		token, host = strings.TrimSpace(r.FormValue("token")), strings.TrimSpace(r.FormValue("host"))
	}
	held, ok := s.held.get(token, host, s.now())
	if !ok {
		s.failProbe(w, r, host, errors.New("probe: run the probe again"))
		return
	}
	host = held.host
	report := held.report
	note, err := s.commit(r.Context(), func(cfg *config.Config) error {
		next, err := probe.Merge(*cfg, probe.ApplyDisplay(report.Suggestions, display), ids, thresholds, ack)
		if err != nil {
			return err
		}
		*cfg = next
		return nil
	})
	if api {
		writeSave(w, note, err)
		return
	}
	if err != nil {
		s.renderStatus(w, r, http.StatusBadRequest, "probe", probeView{
			Title: "Probe", Error: err.Error(), CSRF: s.csrfToken(w, r), Host: host, Token: token, Report: &report,
		})
		return
	}
	s.render(w, r, "probe", probeView{
		Title: "Probe", Notice: "Saved.", CSRF: s.csrfToken(w, r), Host: host, Token: token, Report: &report, Restart: note.Restart,
	})
}

func displayChoices(v url.Values) map[string]string {
	out := map[string]string{}
	for key, values := range v {
		name, ok := strings.CutPrefix(key, "display.")
		if !ok || name == "" || len(values) == 0 {
			continue
		}
		out[name] = values[0]
	}
	return out
}

func (s *Server) probeHost(r *http.Request) (string, bool, string, error) {
	if wantsAPI(r) {
		if err := checkAPI(r); err != nil {
			return "", true, "", err
		}
		var body struct {
			Host    string `json:"host"`
			HostKey string `json:"hostKey"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, maxFormBytes)).Decode(&body); err != nil {
			return "", true, "", err
		}
		host := strings.TrimSpace(body.Host)
		if err := validProbeHost(host); err != nil {
			return host, true, "", err
		}
		return host, true, strings.TrimSpace(body.HostKey), nil
	}
	if err := s.readForm(r); err != nil {
		return "", false, "", err
	}
	host := strings.TrimSpace(r.FormValue("host"))
	if err := validProbeHost(host); err != nil {
		return host, false, "", err
	}
	return host, false, strings.TrimSpace(r.FormValue("hostKey")), nil
}

func (s *Server) probeOptions(host string) probe.Options {
	cfg := s.config()
	opt := probe.Options{
		Host: host, Config: cfg, Transport: s.transport, Runner: s.runner, Timeout: probe.DefaultTimeout,
	}
	if opt.Transport == nil {
		opt.Transport = probe.Live{}
	}
	for _, target := range cfg.Targets {
		if target.SSH != nil && (target.Address == host || target.ScheduleName() == host || target.Name == host) {
			opt.Pinned = target.SSH.HostKey
			break
		}
	}
	if len(cfg.KeyStore.Keys) > 0 {
		id := cfg.KeyStore.Keys[0].ID
		if pem, err := s.privatePEM(id); err == nil {
			if signer, err := gossh.ParsePrivateKey(pem); err == nil {
				opt.Signer = signer
				opt.KeyID = id
				if pub, err := s.publicLine(id); err == nil {
					opt.Public = pub
				}
			}
		}
	}
	return opt
}

func (s *Server) failProbe(w http.ResponseWriter, r *http.Request, host string, err error) {
	status := http.StatusBadRequest
	if errors.Is(err, errCSRF) {
		status = http.StatusForbidden
	}
	if errors.Is(err, probe.ErrLimited) {
		status = http.StatusTooManyRequests
	}
	if wantsAPI(r) {
		writeJSON(w, status, saveBody{Error: err.Error()})
		return
	}
	s.renderStatus(w, r, status, "probe", probeView{
		Title: "Probe", Error: err.Error(), CSRF: s.csrfToken(w, r), Host: host,
	})
}
