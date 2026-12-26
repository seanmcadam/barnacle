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
	HostKey     string `json:"hostKey"`
	// fromSet is true when the request included from, even if the value
	// was empty. The HTML forms have no from input, so a normal save leaves
	// the stored restriction in place.
	fromSet bool
}

type preflightPage struct {
	Title   string
	Status  []StatusItem
	User    string
	Nav     string
	Error   string
	Form    preflightForm
	Report  *preflight.Report
	Saved   bool
	Refused string
	Warning string
	Polling string
	Keys    []string
	CSRF    string
}

type preflightJSON struct {
	Checks  []preflight.Check `json:"checks"`
	Pin     string            `json:"pin,omitempty"`
	Saved   bool              `json:"saved"`
	Error   string            `json:"error,omitempty"`
	Warning string            `json:"warning,omitempty"`
	Polling string            `json:"polling,omitempty"`
}

func (s *Server) preflightPage(w http.ResponseWriter, r *http.Request) {
	page := s.blankPreflight()
	page.CSRF = s.csrfToken(w, r)
	s.render(w, r, "preflight", page)
}

func (s *Server) preflightPost(w http.ResponseWriter, r *http.Request) {
	if strings.Contains(r.Header.Get("Content-Type"), "application/json") {
		if err := checkAPI(r); err != nil {
			s.preflightError(w, r, http.StatusForbidden, preflightForm{}, err.Error())
			return
		}
	}
	form, err := decodePreflight(r)
	if err != nil {
		s.preflightError(w, r, http.StatusBadRequest, form, err.Error())
		return
	}
	if !strings.Contains(r.Header.Get("Content-Type"), "application/json") {
		if err := checkWriteCSRF(r); err != nil {
			s.preflightError(w, r, http.StatusForbidden, form, err.Error())
			return
		}
	}
	if form.Profile == "" {
		form.Profile = ssh.ProfileLinux
	}
	if form.Port == 0 {
		form.Port = config.DefaultSSHPort
	}
	if err := validSSHForm(form.Name, form.Address, form.User, form.Port); err != nil {
		s.preflightError(w, r, http.StatusBadRequest, form, err.Error())
		return
	}
	if err := s.checkOutboundTarget(r.Context(), form.Address, form.Port, false); err != nil {
		s.preflightError(w, r, http.StatusBadRequest, form, err.Error())
		return
	}
	if err := s.acquireOutbound(r.Context()); err != nil {
		s.preflightError(w, r, http.StatusTooManyRequests, form, err.Error())
		return
	}
	defer s.releaseOutbound()
	if form.KeyID == "" {
		s.preflightError(w, r, http.StatusBadRequest, form, "name, address, user, and key id are required")
		return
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
	if pinned == "" {
		pinned = form.HostKey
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
	timeout := 15 * time.Second
	// The opening session can use the whole 15s SSH budget, which is
	// also the server WriteTimeout. SMART disk reads then run on their
	// own budget. Extend before either wait so the report can be written.
	extendWriteDeadline(w, preflightBudget(form.SMART))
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
		Timeout: timeout,
	})
	if err != nil {
		s.preflightError(w, r, http.StatusBadRequest, form, err.Error())
		return
	}
	saved := false
	refused := ""
	polling := ""
	if form.Save {
		stored := s.pinnedHostKey(form.Name)
		if err := ssh.Confirm(stored, form.HostKey, report.Pin); err != nil {
			refused = confirmHint(err, report.Pin)
		} else if err := preflight.AllowSave(report, form.Acknowledge); err != nil {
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
	s.render(w, r, "preflight", page)
}

func extendWriteDeadline(w http.ResponseWriter, d time.Duration) {
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(d))
}

func preflightBudget(smart bool) time.Duration {
	if smart {
		return smartWriteBudget
	}
	return preflightWriteBudget
}

func installBudget(smart bool) time.Duration {
	if smart {
		return smartWriteBudget
	}
	return installWriteBudget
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
	s.renderStatus(w, r, status, "preflight", page)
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
		for i := range cfg.Targets {
			if cfg.Targets[i].ScheduleName() != form.Name {
				continue
			}
			cfg.Targets[i].Address = form.Address
			cfg.Targets[i].SSH = mergePreflightSSH(cfg.Targets[i].SSH, form, pin)
			return nil
		}
		cfg.Targets = append(cfg.Targets, config.Target{
			Name: form.Name, Address: form.Address, SSH: mergePreflightSSH(nil, form, pin),
		})
		return nil
	})
}

// mergePreflightSSH copies the target's SSH block and writes the fields
// the preflight and install forms actually post. Timeout, from, and SMART
// interval and temperature are not on those forms. They stay as stored
// unless from itself was submitted. A new monitor still gets the default
// timeout, and SMART turned on for the first time gets the default interval.
func mergePreflightSSH(prev *config.SSH, form preflightForm, pin string) *config.SSH {
	sshCfg := config.SSH{
		User: form.User, Port: form.Port, KeyID: form.KeyID, Profile: form.Profile,
		HostKey: pin, Timeout: config.DefaultSSHTimeout, WarnAck: form.Acknowledge,
	}
	if prev != nil {
		if prev.Timeout != "" {
			sshCfg.Timeout = prev.Timeout
		}
		sshCfg.From = prev.From
		if prev.SMART != nil {
			smart := *prev.SMART
			if prev.SMART.Temperature != nil {
				temp := *prev.SMART.Temperature
				smart.Temperature = &temp
			}
			sshCfg.SMART = &smart
		}
	}
	if form.fromSet {
		sshCfg.From = form.From
	}
	if form.SMART {
		if sshCfg.SMART == nil {
			sshCfg.SMART = &config.SMART{Interval: config.DefaultSMARTInterval}
		}
		sshCfg.SMART.Enabled = true
	} else if sshCfg.SMART != nil {
		sshCfg.SMART.Enabled = false
	}
	return &sshCfg
}

func decodePreflight(r *http.Request) (preflightForm, error) {
	var form preflightForm
	if strings.Contains(r.Header.Get("Content-Type"), "application/json") {
		body, err := io.ReadAll(io.LimitReader(r.Body, maxFormBytes))
		if err != nil {
			return form, err
		}
		if err := json.Unmarshal(body, &form); err != nil {
			return form, err
		}
		var raw map[string]json.RawMessage
		if err := json.Unmarshal(body, &raw); err != nil {
			return form, err
		}
		_, form.fromSet = raw["from"]
	} else {
		if err := parseForm(nil, r, maxFormBytes); err != nil {
			return form, err
		}
		form.Name = r.FormValue("name")
		form.Address = r.FormValue("address")
		form.User = r.FormValue("user")
		form.KeyID = r.FormValue("keyId")
		form.Profile = r.FormValue("profile")
		if _, ok := r.Form["from"]; ok {
			form.fromSet = true
			form.From = r.FormValue("from")
		}
		if raw := r.FormValue("port"); raw != "" {
			n, err := parseSSHFormPort(raw)
			if err != nil {
				return form, err
			}
			form.Port = n
		}
		form.SMART = flagOn(r.FormValue("smart"))
		form.Save = flagOn(r.FormValue("save"))
		form.Acknowledge = flagOn(r.FormValue("acknowledge"))
		form.HostKey = r.FormValue("hostKey")
	}
	form.HostKey = strings.TrimSpace(form.HostKey)
	form.Name = strings.TrimSpace(form.Name)
	form.Address = strings.TrimSpace(form.Address)
	form.User = strings.TrimSpace(form.User)
	form.KeyID = strings.TrimSpace(form.KeyID)
	if form.Name == "" || form.Address == "" || form.User == "" || form.KeyID == "" {
		return form, errors.New("name, address, user, and key id are required")
	}
	if form.Port != 0 {
		if err := validSSHForm(form.Name, form.Address, form.User, form.Port); err != nil {
			return form, err
		}
	} else if err := validSSHForm(form.Name, form.Address, form.User, config.DefaultSSHPort); err != nil {
		return form, err
	}
	return form, nil
}

func confirmHint(err error, pin string) string {
	return confirmHintWhen(err, pin, "before saving")
}

func confirmInstallHint(err error, pin string) string {
	return confirmHintWhen(err, pin, "before installing")
}

func confirmHintWhen(err error, pin, when string) string {
	if errors.Is(err, ssh.ErrUnconfirmed) {
		if pin != "" {
			return "confirm the host key fingerprint " + pin + " " + when
		}
		return "confirm the host key fingerprint " + when
	}
	if errors.Is(err, ssh.ErrHostKey) {
		return "confirmed fingerprint does not match the presented host key"
	}
	return err.Error()
}

func flagOn(v string) bool {
	switch v {
	case "1", "on", "true", "yes":
		return true
	default:
		return false
	}
}
