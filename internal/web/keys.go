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
	"net/http"
	"strings"

	"github.com/seanmcadam/barnacle/internal/collect/ssh"
	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/keystore"
	gossh "golang.org/x/crypto/ssh"
)

type keysPage struct {
	Title   string
	Error   string
	Inline  bool
	Warning string
	CSRF    string
	Rows    []keyRow
	Fresh   *keyFresh
}

type keyRow struct {
	ID     string
	Public string
	Line   string
}

type keyFresh struct {
	ID      string
	Public  string
	Line    string
	Profile string
}

type keyJSON struct {
	ID             string `json:"id"`
	PublicKey      string `json:"publicKey"`
	AuthorizedKeys string `json:"authorizedKeys"`
}

func (s *Server) keysPage(w http.ResponseWriter, r *http.Request) {
	s.renderKeys(w, r, http.StatusOK, "")
}

func (s *Server) keysPost(w http.ResponseWriter, r *http.Request) {
	if err := s.parseBoundedForm(w, r); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	if err := checkWriteCSRF(r); err != nil {
		s.keysError(w, r, http.StatusForbidden, err.Error())
		return
	}
	id := strings.TrimSpace(r.FormValue("id"))
	if err := config.ValidKeyID(id); err != nil {
		s.keysError(w, r, http.StatusBadRequest, "the key id is not a single path name")
		return
	}
	if _, err := s.privatePEM(id); err == nil {
		s.keysError(w, r, http.StatusConflict, "that key id already exists")
		return
	} else if !errors.Is(err, keystore.ErrNotFound) {
		s.keysError(w, r, http.StatusBadRequest, err.Error())
		return
	}
	comment := strings.TrimSpace(r.FormValue("comment"))
	if comment == "" {
		comment = "barnacle"
	}
	if err := validKeyComment(comment); err != nil {
		s.keysError(w, r, http.StatusBadRequest, err.Error())
		return
	}
	profile := r.FormValue("profile")
	if profile == "" {
		profile = ssh.ProfileLinux
	}
	switch profile {
	case ssh.ProfileLinux, ssh.ProfileMacOS, ssh.ProfileWindows:
	default:
		s.keysError(w, r, http.StatusBadRequest, "profile must be linux, macos, or windows")
		return
	}
	smart := r.FormValue("smart") == "1" || r.FormValue("smart") == "on" || r.FormValue("smart") == "true"
	from := strings.TrimSpace(r.FormValue("from"))
	mat, err := keystore.Generate(comment)
	if err != nil {
		s.keysError(w, r, http.StatusInternalServerError, "could not generate a key")
		return
	}
	if err := s.storePrivate(config.KeyRef{
		ID:      id,
		Profile: profile,
		From:    from,
		SMART:   &smart,
	}, mat.PrivatePEM); err != nil {
		s.keysError(w, r, http.StatusBadRequest, err.Error())
		return
	}
	signer, err := gossh.ParsePrivateKey(mat.PrivatePEM)
	if err != nil {
		s.keysError(w, r, http.StatusInternalServerError, "could not read the new key")
		return
	}
	if s.sshSlots != nil {
		s.sshSlots.SetSigner(id, signer)
	}
	line, err := ssh.AuthorizedLine(mat.Public, profile, from, smart)
	if err != nil {
		_ = s.removeKey(id)
		s.keysError(w, r, http.StatusBadRequest, err.Error())
		return
	}
	if wantsJSON(r) {
		writeJSON(w, http.StatusOK, keyJSON{ID: id, PublicKey: mat.Public, AuthorizedKeys: line})
		return
	}
	page := s.keyList("")
	page.Fresh = &keyFresh{ID: id, Public: mat.Public, Line: line, Profile: profile}
	page.CSRF = s.csrfToken(w, r)
	s.render(w, "keys", page)
}

func (s *Server) keysDelete(w http.ResponseWriter, r *http.Request) {
	if err := s.parseBoundedForm(w, r); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	if err := checkWriteCSRF(r); err != nil {
		s.keysError(w, r, http.StatusForbidden, err.Error())
		return
	}
	id := r.PathValue("id")
	if err := s.removeKey(id); err != nil {
		s.keysError(w, r, http.StatusBadRequest, err.Error())
		return
	}
	if wantsJSON(r) {
		writeJSON(w, http.StatusOK, map[string]string{"id": id, "deleted": "true"})
		return
	}
	http.Redirect(w, r, "/keys", http.StatusSeeOther)
}

func (s *Server) keysExport(w http.ResponseWriter, r *http.Request) {
	if err := s.parseBoundedForm(w, r); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	if err := checkWriteCSRF(r); err != nil {
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}
	passphrase := r.FormValue("passphrase")
	if err := validOptionalPassphrase(passphrase); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	dl, err := keystore.Export(s.config(), s.keys, passphrase)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="barnacle-config.json"`)
	w.Header().Set("Cache-Control", "no-store")
	if dl.WarnInline {
		w.Header().Set("X-Barnacle-Inline-Key", "true")
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(dl.Document)
}

func (s *Server) keysError(w http.ResponseWriter, r *http.Request, status int, msg string) {
	if wantsJSON(r) {
		writeJSON(w, status, map[string]string{"error": msg})
		return
	}
	page := s.keyList(msg)
	page.CSRF = s.csrfToken(w, r)
	s.renderStatus(w, status, "keys", page)
}

func (s *Server) renderKeys(w http.ResponseWriter, r *http.Request, status int, msg string) {
	page := s.keyList(msg)
	page.CSRF = s.csrfToken(w, r)
	s.renderStatus(w, status, "keys", page)
}

func (s *Server) keyList(msg string) keysPage {
	cfg := s.config()
	page := keysPage{Title: "Keys", Error: msg, Inline: cfg.KeyStore.Mode == config.ModeInline}
	if page.Inline {
		page.Warning = "Inline mode stores the private key in the config JSON. Every download of this config contains a working login key."
	}
	for _, key := range cfg.KeyStore.Keys {
		pub, err := s.publicLine(key.ID)
		if err != nil {
			page.Rows = append(page.Rows, keyRow{ID: key.ID, Public: "(public key unavailable)"})
			continue
		}
		line, err := ssh.AuthorizedLine(pub, key.ProfileOrDefault(), key.From, key.SMARTOrDefault())
		if err != nil {
			line = ""
		}
		page.Rows = append(page.Rows, keyRow{ID: key.ID, Public: strings.TrimSpace(pub), Line: line})
	}
	return page
}

func (s *Server) publicLine(id string) (string, error) {
	pem, err := s.privatePEM(id)
	if err != nil {
		return "", err
	}
	return keystore.PublicLine(pem)
}

func (s *Server) privatePEM(id string) ([]byte, error) {
	cfg := s.config()
	if cfg.KeyStore.Mode == config.ModeInline {
		for _, key := range cfg.KeyStore.Keys {
			if key.ID == id && key.PrivateKey != "" {
				return []byte(key.PrivateKey), nil
			}
		}
		return nil, keystore.ErrNotFound
	}
	if s.keys == nil {
		return nil, keystore.ErrNotFound
	}
	return s.keys.Get(id)
}

func (s *Server) storePrivate(ref config.KeyRef, pem []byte) error {
	if s.config().KeyStore.Mode == config.ModeInline {
		return s.updateConfig(func(cfg *config.Config) error {
			ref.PrivateKey = string(pem)
			for i := range cfg.KeyStore.Keys {
				if cfg.KeyStore.Keys[i].ID != ref.ID {
					continue
				}
				cfg.KeyStore.Keys[i].PrivateKey = ref.PrivateKey
				cfg.KeyStore.Keys[i].Profile = ref.Profile
				cfg.KeyStore.Keys[i].From = ref.From
				cfg.KeyStore.Keys[i].SMART = ref.SMART
				return nil
			}
			cfg.KeyStore.Keys = append(cfg.KeyStore.Keys, ref)
			return nil
		})
	}
	if s.keys == nil {
		return errors.New("web: no key store")
	}
	if err := s.keys.Put(ref.ID, pem); err != nil {
		return err
	}
	if err := s.updateConfig(func(cfg *config.Config) error {
		for i := range cfg.KeyStore.Keys {
			if cfg.KeyStore.Keys[i].ID != ref.ID {
				continue
			}
			if cfg.KeyStore.Keys[i].PrivateKey != "" {
				return errors.New("web: keystore mode does not store the private key in the config")
			}
			cfg.KeyStore.Keys[i].Profile = ref.Profile
			cfg.KeyStore.Keys[i].From = ref.From
			cfg.KeyStore.Keys[i].SMART = ref.SMART
			return nil
		}
		stored := ref
		stored.PrivateKey = ""
		cfg.KeyStore.Keys = append(cfg.KeyStore.Keys, stored)
		return nil
	}); err != nil {
		_ = s.keys.Delete(ref.ID)
		return err
	}
	return nil
}

func (s *Server) removeKey(id string) error {
	if err := config.ValidKeyID(id); err != nil {
		return err
	}
	cfg := s.config()
	for _, target := range cfg.Targets {
		if target.SSH != nil && target.SSH.KeyID == id {
			return errors.New("web: key is used by " + target.ScheduleName())
		}
	}
	// Drop the id from the config before deleting the key file. updateConfig
	// writes with the same atomic replace as every other save. A failed
	// save leaves the file in place, so the key stays recoverable. A failed
	// delete afterward leaves only an unused file and returns that error.
	// Once the id is gone, the live signer is cleared even when the
	// delete fails.
	onDisk := cfg.KeyStore.Mode != config.ModeInline
	if onDisk && s.keys == nil {
		return errors.New("web: no key store")
	}
	if err := s.updateConfig(func(cfg *config.Config) error {
		out := cfg.KeyStore.Keys[:0]
		found := false
		for _, key := range cfg.KeyStore.Keys {
			if key.ID == id {
				found = true
				continue
			}
			out = append(out, key)
		}
		if !found {
			return keystore.ErrNotFound
		}
		cfg.KeyStore.Keys = out
		return nil
	}); err != nil {
		return err
	}
	var deleteErr error
	if onDisk {
		deleteErr = s.keys.Delete(id)
	}
	if s.sshSlots != nil {
		s.sshSlots.ClearKey(id)
	}
	return deleteErr
}

func wantsJSON(r *http.Request) bool {
	if r.URL.Path == "/api/keys" || r.URL.Path == "/api/preflight" || r.URL.Path == "/api/keys/export" {
		return true
	}
	return strings.Contains(r.Header.Get("Accept"), "application/json")
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	_ = enc.Encode(body)
}
