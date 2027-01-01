// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package web

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/seanmcadam/barnacle/internal/collect/ssh"
	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/preflight"
	"github.com/seanmcadam/barnacle/internal/secret"
	gossh "golang.org/x/crypto/ssh"
)

// errInstallNet refuses a password on plain HTTP from anywhere but
// loopback. HTTPS is allowed. The password is not part of the error.
var errInstallNet = errors.New("install key is refused on plain HTTP from a non-loopback address")

type installForm struct {
	Name        string `json:"name"`
	Address     string `json:"address"`
	Port        int    `json:"port"`
	User        string `json:"user"`
	Login       string `json:"login"`
	KeyID       string `json:"keyId"`
	Profile     string `json:"profile"`
	From        string `json:"from"`
	SMART       bool   `json:"smart"`
	Save        bool   `json:"save"`
	Acknowledge bool   `json:"acknowledge"`
	HostKey     string `json:"hostKey"`
}

func (s *Server) installPost(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method", http.StatusMethodNotAllowed)
		return
	}
	if err := allowInstall(r); err != nil {
		s.installError(w, r, http.StatusForbidden, installForm{}, err.Error())
		return
	}
	form, password, err := decodeInstall(r)
	if err != nil {
		secret.Wipe(password)
		msg := err.Error()
		if msg == "" || strings.Contains(strings.ToLower(msg), "password") {
			msg = "the install form could not be read"
		}
		s.installError(w, r, http.StatusBadRequest, form, msg)
		return
	}
	defer secret.Wipe(password)
	if err := s.guardInstall(r); err != nil {
		s.installError(w, r, http.StatusForbidden, form, err.Error())
		return
	}
	if form.Profile == ssh.ProfileWindows {
		s.installError(w, r, http.StatusBadRequest, form, ssh.ErrWindows.Error())
		return
	}
	if err := s.checkOutboundTarget(r.Context(), form.Address, form.Port, false); err != nil {
		s.installError(w, r, http.StatusBadRequest, form, err.Error())
		return
	}
	if err := s.acquireOutbound(r.Context()); err != nil {
		s.installError(w, r, http.StatusTooManyRequests, form, err.Error())
		return
	}
	defer s.releaseOutbound()
	if len(password) == 0 || form.Login == "" {
		s.installError(w, r, http.StatusBadRequest, form, "a login user and password are required")
		return
	}
	pub, err := s.publicLine(form.KeyID)
	if err != nil {
		s.installError(w, r, http.StatusBadRequest, form, "the key id is not in the key store")
		return
	}
	line, err := ssh.AuthorizedLine(pub, form.Profile, form.From, form.SMART)
	if err != nil {
		s.installError(w, r, http.StatusBadRequest, form, "the authorized_keys line could not be built")
		return
	}
	pinned := s.pinnedHostKey(form.Name, form.Address)
	if pinned == "" {
		pinned = form.HostKey
	}
	runner := s.password
	if runner == nil {
		runner = ssh.ClientPassword{}
	}
	// Install can take the 20s SSH timeout plus preflight, which outlasts
	// the server WriteTimeout. Extend before the password session so a
	// slow or failed install can still write its response.
	extendWriteDeadline(w, installBudget(form.SMART))
	// The password session must finish even if the client stops reading.
	// A half-closed POST would otherwise cancel the install halfway.
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	installed, err := ssh.Install(ctx, runner, ssh.InstallRequest{
		Address: form.Address, Port: form.Port, LoginUser: form.Login, Password: password,
		MonitorUser: form.User, Profile: form.Profile, Line: line, SMART: form.SMART,
		Pinned: pinned, Timeout: 20 * time.Second,
	})
	if err != nil {
		s.logf("install key failed for %s: %s", form.User, installLog(err))
		if errors.Is(err, ssh.ErrUnconfirmed) {
			s.installUnconfirmed(w, r, form, installed.Pin)
			return
		}
		s.installError(w, r, http.StatusBadRequest, form, err.Error())
		return
	}
	s.logf("install key %s on %s", form.User, form.Address)
	pin := installed.Pin
	if pin == "" {
		pin = pinned
	}
	warning := ""
	if installed.SMARTSudo != "" {
		s.logf("smart sudoers failed for %s", form.User)
		warning = smartSudoersWarning(form.User, installed.SMARTSudo)
	}
	s.preflightAfterInstall(w, r, form, pin, warning)
}

func (s *Server) preflightAfterInstall(w http.ResponseWriter, r *http.Request, form installForm, pin, warning string) {
	pem, err := s.privatePEM(form.KeyID)
	if err != nil {
		s.installError(w, r, http.StatusBadRequest, form, "the key id is not in the key store")
		return
	}
	signer, err := gossh.ParsePrivateKey(pem)
	if err != nil {
		s.installError(w, r, http.StatusBadRequest, form, "the key could not be read")
		return
	}
	pub, err := s.publicLine(form.KeyID)
	if err != nil {
		s.installError(w, r, http.StatusBadRequest, form, "the public key could not be read")
		return
	}
	sshRunner := s.runner
	if sshRunner == nil {
		sshRunner = ssh.ClientRunner{}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	report, err := preflight.Run(ctx, sshRunner, preflight.Request{
		Address: form.Address, Port: form.Port, User: form.User, Profile: form.Profile,
		Signer: signer, Pinned: pin, Public: pub, From: form.From, SMART: form.SMART,
		Timeout: 15 * time.Second,
	})
	if err != nil {
		s.installError(w, r, http.StatusBadRequest, form, err.Error())
		return
	}
	pf := preflightForm{
		Name: form.Name, Address: form.Address, Port: form.Port, User: form.User,
		KeyID: form.KeyID, Profile: form.Profile, From: form.From, SMART: form.SMART,
		Save: form.Save, Acknowledge: form.Acknowledge, HostKey: form.HostKey,
		// Install has no from field. A non-empty value was sent on purpose.
		fromSet: form.From != "",
	}
	saved := false
	refused := ""
	polling := ""
	existed := false
	if s.sshSlots != nil {
		if _, ok := s.sshSlots.Get(form.Name); ok {
			existed = true
		}
	}
	if form.Save {
		stored := s.pinnedHostKey(form.Name, form.Address)
		if err := ssh.Confirm(stored, form.HostKey, report.Pin); err != nil {
			refused = confirmHint(err, report.Pin)
		} else if err := preflight.AllowSave(report, form.Acknowledge); err != nil {
			refused = err.Error()
		} else if err := s.saveSSH(pf, report.Pin); err != nil {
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
	if wantsAPI(r) {
		writeJSON(w, http.StatusOK, preflightJSON{
			Checks: report.Checks, Pin: report.Pin, Saved: saved, Error: refused, Warning: warning, Polling: polling,
		})
		return
	}
	page := s.blankPreflight()
	page.CSRF = s.csrfToken(w, r)
	page.Form = pf
	page.Report = &report
	page.Saved = saved
	page.Refused = refused
	page.Warning = warning
	page.Polling = polling
	s.render(w, r, "preflight", page)
}

func (s *Server) installUnconfirmed(w http.ResponseWriter, r *http.Request, form installForm, pin string) {
	report := preflight.Report{
		Pin: pin,
		Checks: []preflight.Check{{
			Name:   "hostkey",
			Status: preflight.StatusFail,
			Detail: "presented " + pin,
			Hint:   "Confirm this SHA256 fingerprint matches the host, then resubmit with that fingerprint before the password is sent.",
		}},
	}
	if wantsAPI(r) {
		writeJSON(w, http.StatusOK, preflightJSON{
			Checks: report.Checks, Pin: pin, Error: confirmInstallHint(ssh.ErrUnconfirmed, pin),
		})
		return
	}
	page := s.blankPreflight()
	page.CSRF = s.csrfToken(w, r)
	page.Form = preflightForm{
		Name: form.Name, Address: form.Address, Port: form.Port, User: form.User,
		KeyID: form.KeyID, Profile: form.Profile, From: form.From, SMART: form.SMART,
		HostKey: form.HostKey,
	}
	page.Report = &report
	page.Refused = confirmInstallHint(ssh.ErrUnconfirmed, pin)
	s.render(w, r, "preflight", page)
}

func (s *Server) installError(w http.ResponseWriter, r *http.Request, status int, form installForm, msg string) {
	if wantsAPI(r) {
		writeJSON(w, status, preflightJSON{Error: msg})
		return
	}
	page := s.blankPreflight()
	page.CSRF = s.csrfToken(w, r)
	page.Form = preflightForm{
		Name: form.Name, Address: form.Address, Port: form.Port, User: form.User,
		KeyID: form.KeyID, Profile: form.Profile, From: form.From, SMART: form.SMART,
	}
	page.Error = msg
	s.renderStatus(w, r, status, "preflight", page)
}

func (s *Server) guardInstall(r *http.Request) error {
	if wantsAPI(r) {
		return checkAPI(r)
	}
	return checkFormCSRF(r)
}

func allowInstall(r *http.Request) error {
	if r.TLS != nil {
		return nil
	}
	host := r.RemoteAddr
	if h, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		host = h
	}
	ip := net.ParseIP(host)
	if ip != nil && ip.IsLoopback() {
		return nil
	}
	return errInstallNet
}

func decodeInstall(r *http.Request) (installForm, []byte, error) {
	var form installForm
	var password []byte
	if strings.Contains(r.Header.Get("Content-Type"), "application/json") {
		var raw struct {
			installForm
			Password string `json:"password"`
		}
		dec := json.NewDecoder(io.LimitReader(r.Body, maxFormBytes))
		if err := dec.Decode(&raw); err != nil {
			return form, nil, err
		}
		form = raw.installForm
		password = []byte(raw.Password)
		raw.Password = ""
	} else {
		if err := parseForm(nil, r, maxFormBytes); err != nil {
			return form, nil, err
		}
		form.Name = r.FormValue("name")
		form.Address = r.FormValue("address")
		form.User = r.FormValue("user")
		form.Login = r.FormValue("login")
		form.KeyID = r.FormValue("keyId")
		form.Profile = r.FormValue("profile")
		form.From = r.FormValue("from")
		if raw := r.FormValue("port"); raw != "" {
			n, err := parseSSHFormPort(raw)
			if err != nil {
				return form, nil, err
			}
			form.Port = n
		}
		form.SMART = flagOn(r.FormValue("smart"))
		form.Save = flagOn(r.FormValue("save"))
		form.Acknowledge = flagOn(r.FormValue("acknowledge"))
		form.HostKey = r.FormValue("hostKey")
		password = []byte(r.FormValue("password"))
		r.Form.Del("password")
		r.PostForm.Del("password")
	}
	if form.Profile == "" {
		form.Profile = ssh.ProfileLinux
	}
	if form.Port == 0 {
		form.Port = config.DefaultSSHPort
	}
	form.Name = strings.TrimSpace(form.Name)
	form.Address = strings.TrimSpace(form.Address)
	form.User = strings.TrimSpace(form.User)
	form.HostKey = strings.TrimSpace(form.HostKey)
	if err := validSSHForm(form.Name, form.Address, form.User, form.Port); err != nil {
		secret.Wipe(password)
		return form, nil, err
	}
	if len(password) > 1024 {
		secret.Wipe(password)
		return form, nil, errors.New("ssh: password rejected")
	}
	return form, password, nil
}

func (s *Server) pinnedHostKey(name, address string) string {
	if pin := s.sshPinForHost(name); pin != "" {
		return pin
	}
	return s.sshPinForHost(address)
}

// sshPinForHost returns the saved SSH pin for a host, name, or address.
// A hostname target matches its canonical IP, and an IP target matches a
// hostname that resolves to that IP, so a scan or probe cannot treat a
// pinned machine as unpinned just because the address spelling changed.
func (s *Server) sshPinForHost(host string) string {
	host = strings.TrimSpace(host)
	if host == "" {
		return ""
	}
	hostID := s.pinIdentity(host)
	for _, target := range s.config().Targets {
		if target.SSH == nil {
			continue
		}
		if target.Address == host || target.ScheduleName() == host || strings.TrimSpace(target.Name) == host {
			return target.SSH.HostKey
		}
		if hostID != "" && s.pinIdentity(target.Address) == hostID {
			return target.SSH.HostKey
		}
	}
	return ""
}

func smartSudoersWarning(user, reason string) string {
	return "The SSH key was installed, but the SMART sudoers line could not be installed: " + reason + ". Add this sudoers line: " + ssh.SudoersLine(user)
}

func installLog(err error) string {
	switch {
	case errors.Is(err, ssh.ErrAuth):
		return "authentication failed"
	case errors.Is(err, ssh.ErrSudo):
		return "sudo failed"
	case errors.Is(err, ssh.ErrHostKey):
		return "host key mismatch"
	case errors.Is(err, ssh.ErrUnconfirmed):
		return "host key is not confirmed"
	case errors.Is(err, ssh.ErrWindows):
		return "windows is not supported"
	default:
		return "failed"
	}
}
