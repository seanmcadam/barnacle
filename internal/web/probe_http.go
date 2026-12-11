// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package web

import (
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

const probeMemory = 10 * time.Minute

type probeHold struct {
	mu     sync.Mutex
	host   string
	report probe.Report
	at     time.Time
}

type probeView struct {
	Title   string
	Error   string
	Notice  string
	CSRF    string
	Host    string
	Report  *probe.Report
	Restart []string
}

func (s *Server) probePage(w http.ResponseWriter, r *http.Request) {
	s.render(w, "probe", probeView{Title: "Probe", CSRF: s.csrfToken(w, r)})
}

func (s *Server) probePost(w http.ResponseWriter, r *http.Request) {
	host, api, err := s.probeHost(r)
	if err != nil {
		s.failProbe(w, r, host, err)
		return
	}
	if err := s.limiter.Allow(host); err != nil {
		s.failProbe(w, r, host, err)
		return
	}
	opt := s.probeOptions(host)
	report, err := probe.Run(r.Context(), opt)
	if err != nil {
		s.failProbe(w, r, host, err)
		return
	}
	s.held.mu.Lock()
	s.held.host = host
	s.held.report = report
	s.held.at = s.now()
	s.held.mu.Unlock()
	if api {
		writeJSON(w, http.StatusOK, report)
		return
	}
	s.render(w, "probe", probeView{
		Title: "Probe", CSRF: s.csrfToken(w, r), Host: host, Report: &report,
	})
}

func (s *Server) probeApply(w http.ResponseWriter, r *http.Request) {
	ids, thresholds := []string(nil), []string(nil)
	display := map[string]string{}
	ack := false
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
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, maxFormBytes)).Decode(&body); err != nil {
			s.failProbe(w, r, "", err)
			return
		}
		ids, thresholds, ack, display = body.IDs, body.Thresholds, body.Acknowledge, body.Display
	} else {
		if err := s.readForm(r); err != nil {
			s.failProbe(w, r, "", err)
			return
		}
		ids = r.Form["suggestion"]
		thresholds = r.Form["threshold"]
		ack = flagOn(r.FormValue("acknowledge"))
		display = displayChoices(r.Form)
	}
	s.held.mu.Lock()
	host := s.held.host
	report := s.held.report
	at := s.held.at
	s.held.mu.Unlock()
	if host == "" || s.now().Sub(at) > probeMemory {
		s.failProbe(w, r, host, errors.New("probe: run the probe again"))
		return
	}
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
		s.renderStatus(w, http.StatusBadRequest, "probe", probeView{
			Title: "Probe", Error: err.Error(), CSRF: s.csrfToken(w, r), Host: host, Report: &report,
		})
		return
	}
	s.render(w, "probe", probeView{
		Title: "Probe", Notice: "Saved.", CSRF: s.csrfToken(w, r), Host: host, Report: &report, Restart: note.Restart,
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

func (s *Server) probeHost(r *http.Request) (string, bool, error) {
	if wantsAPI(r) {
		if err := checkAPI(r); err != nil {
			return "", true, err
		}
		var body struct {
			Host string `json:"host"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, maxFormBytes)).Decode(&body); err != nil {
			return "", true, err
		}
		host := strings.TrimSpace(body.Host)
		if host == "" {
			return "", true, errors.New("probe: empty host")
		}
		return host, true, nil
	}
	if err := s.readForm(r); err != nil {
		return "", false, err
	}
	host := strings.TrimSpace(r.FormValue("host"))
	if host == "" {
		return "", false, errors.New("probe: empty host")
	}
	return host, false, nil
}

func (s *Server) probeOptions(host string) probe.Options {
	cfg := s.config()
	opt := probe.Options{
		Host: host, Config: cfg, Transport: s.transport, Runner: s.runner, Timeout: probe.DefaultTimeout,
	}
	if opt.Transport == nil {
		opt.Transport = probe.Live{}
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
	s.renderStatus(w, status, "probe", probeView{
		Title: "Probe", Error: err.Error(), CSRF: s.csrfToken(w, r), Host: host,
	})
}
