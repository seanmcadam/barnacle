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
	"strconv"
	"strings"
	"time"

	"github.com/seanmcadam/barnacle/internal/collect/ssh"
	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/preflight"
	gossh "golang.org/x/crypto/ssh"
)

type preflightForm struct {
	Name        string `json:"name"`
	Address     string `json:"address"`
	Port        int    `json:"port"`
	User        string `json:"user"`
	KeyID       string `json:"keyId"`
	Profile     string `json:"profile"`
	From        string `json:"from"`
	SMART       bool   `json:"smart"`
	Save        bool   `json:"save"`
	Acknowledge bool   `json:"acknowledge"`
}

type preflightPage struct {
	Title   string
	Error   string
	Form    preflightForm
	Report  *preflight.Report
	Saved   bool
	Refused string
	Polling string
	Keys    []string
	CSRF    string
}

type preflightJSON struct {
	Checks  []preflight.Check `json:"checks"`
	Pin     string            `json:"pin,omitempty"`
	Saved   bool              `json:"saved"`
	Error   string            `json:"error,omitempty"`
	Polling string            `json:"polling,omitempty"`
}

func (s *Server) preflightPage(w http.ResponseWriter, r *http.Request) {
	page := s.blankPreflight()
	page.CSRF = s.csrfToken(w, r)
	s.render(w, "preflight", page)
}

func (s *Server) preflightPost(w http.ResponseWriter, r *http.Request) {
	form, err := decodePreflight(r)
	if err != nil {
		s.preflightError(w, r, http.StatusBadRequest, form, err.Error())
		return
	}
	if form.Profile == "" {
		form.Profile = ssh.ProfileLinux
	}
	if form.Port == 0 {
		form.Port = config.DefaultSSHPort
	}
	pem, err := s.privatePEM(form.KeyID)
	if err != nil {
		s.preflightError(w, r, http.StatusBadRequest, form, "the key id is not in the key store")
		return
	}
	signer, err := gossh.ParsePrivateKey(pem)
	if err != nil {
		s.preflightError(w, r, http.StatusBadRequest, form, "the key could not be read")
		return
	}
	pub, err := s.publicLine(form.KeyID)
	if err != nil {
		s.preflightError(w, r, http.StatusBadRequest, form, "the public key could not be read")
		return
	}
	pinned := ""
	existed := false
	for _, target := range s.config().Targets {
		if target.Name == form.Name && target.SSH != nil {
			pinned = target.SSH.HostKey
		}
	}
	if s.sshSlots != nil {
		if _, ok := s.sshSlots.Get(form.Name); ok {
			existed = true
		}
	}
	runner := s.runner
	if runner == nil {
		runner = ssh.ClientRunner{}
	}
	report, err := preflight.Run(r.Context(), runner, preflight.Request{
		Address: form.Address,
		Port:    form.Port,
		User:    form.User,
		Profile: form.Profile,
		Signer:  signer,
		Pinned:  pinned,
		Public:  pub,
		From:    form.From,
		SMART:   form.SMART,
		Timeout: 15 * time.Second,
	})
	if err != nil {
		s.preflightError(w, r, http.StatusBadRequest, form, err.Error())
		return
	}
	saved := false
	refused := ""
	polling := ""
	if form.Save {
		if err := preflight.AllowSave(report, form.Acknowledge); err != nil {
			refused = err.Error()
		} else if err := s.saveSSH(form, report.Pin); err != nil {
			refused = err.Error()
		} else {
			saved = true
			if s.sshSlots != nil {
				s.sshSlots.Put(ssh.Slot{Target: form.Name, KeyID: form.KeyID, Signer: signer, Pinned: report.Pin})
			}
			if existed {
				polling = "live"
			} else {
				polling = "after restart"
			}
		}
	}
	if wantsJSON(r) {
		writeJSON(w, http.StatusOK, preflightJSON{
			Checks: report.Checks, Pin: report.Pin, Saved: saved, Error: refused, Polling: polling,
		})
		return
	}
	page := s.blankPreflight()
	page.Form = form
	page.Report = &report
	page.Saved = saved
	page.Refused = refused
	page.Polling = polling
	page.CSRF = s.csrfToken(w, r)
	s.render(w, "preflight", page)
}

func (s *Server) preflightError(w http.ResponseWriter, r *http.Request, status int, form preflightForm, msg string) {
	if wantsJSON(r) {
		writeJSON(w, status, preflightJSON{Error: msg})
		return
	}
	page := s.blankPreflight()
	page.Form = form
	page.Error = msg
	page.CSRF = s.csrfToken(w, r)
	s.renderStatus(w, status, "preflight", page)
}

func (s *Server) blankPreflight() preflightPage {
	cfg := s.config()
	ids := make([]string, 0, len(cfg.KeyStore.Keys))
	for _, key := range cfg.KeyStore.Keys {
		ids = append(ids, key.ID)
	}
	return preflightPage{
		Title: "Preflight",
		Keys:  ids,
		Form:  preflightForm{Port: config.DefaultSSHPort, Profile: ssh.ProfileLinux},
	}
}

func (s *Server) saveSSH(form preflightForm, pin string) error {
	return s.updateConfig(func(cfg *config.Config) error {
		sshCfg := config.SSH{
			User: form.User, Port: form.Port, KeyID: form.KeyID, Profile: form.Profile,
			HostKey: pin, Timeout: config.DefaultSSHTimeout, From: form.From,
			WarnAck: form.Acknowledge,
		}
		if form.SMART {
			sshCfg.SMART = &config.SMART{Enabled: true, Interval: config.DefaultSMARTInterval}
		}
		for i := range cfg.Targets {
			if cfg.Targets[i].Name != form.Name {
				continue
			}
			if cfg.Targets[i].SSH != nil && cfg.Targets[i].SSH.SMART != nil && cfg.Targets[i].SSH.SMART.Temperature != nil {
				temp := *cfg.Targets[i].SSH.SMART.Temperature
				if sshCfg.SMART == nil {
					sshCfg.SMART = &config.SMART{Enabled: form.SMART, Interval: cfg.Targets[i].SSH.SMART.Interval}
				}
				sshCfg.SMART.Temperature = &temp
				if cfg.Targets[i].SSH.SMART.Interval != "" {
					sshCfg.SMART.Interval = cfg.Targets[i].SSH.SMART.Interval
				}
			}
			cfg.Targets[i].Address = form.Address
			cfg.Targets[i].SSH = &sshCfg
			return nil
		}
		cfg.Targets = append(cfg.Targets, config.Target{
			Name: form.Name, Address: form.Address, SSH: &sshCfg,
		})
		return nil
	})
}

func decodePreflight(r *http.Request) (preflightForm, error) {
	var form preflightForm
	if strings.Contains(r.Header.Get("Content-Type"), "application/json") {
		dec := json.NewDecoder(io.LimitReader(r.Body, maxFormBytes))
		if err := dec.Decode(&form); err != nil {
			return form, err
		}
	} else {
		if err := r.ParseForm(); err != nil {
			return form, err
		}
		form.Name = r.FormValue("name")
		form.Address = r.FormValue("address")
		form.User = r.FormValue("user")
		form.KeyID = r.FormValue("keyId")
		form.Profile = r.FormValue("profile")
		form.From = r.FormValue("from")
		if raw := r.FormValue("port"); raw != "" {
			n, err := strconv.Atoi(raw)
			if err != nil {
				return form, err
			}
			form.Port = n
		}
		form.SMART = flagOn(r.FormValue("smart"))
		form.Save = flagOn(r.FormValue("save"))
		form.Acknowledge = flagOn(r.FormValue("acknowledge"))
	}
	form.Name = strings.TrimSpace(form.Name)
	form.Address = strings.TrimSpace(form.Address)
	form.User = strings.TrimSpace(form.User)
	form.KeyID = strings.TrimSpace(form.KeyID)
	if form.Name == "" || form.Address == "" || form.User == "" || form.KeyID == "" {
		return form, errors.New("name, address, user, and key id are required")
	}
	return form, nil
}

func flagOn(v string) bool {
	switch v {
	case "1", "on", "true", "yes":
		return true
	default:
		return false
	}
}
