// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package web

import (
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/keystore"
)

func (s *Server) configDownload(w http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(r.URL.Path, "/api/") {
		if err := checkAPI(r); err != nil {
			http.Error(w, err.Error(), http.StatusForbidden)
			return
		}
	}
	cfg := s.config()
	doc, err := config.Marshal(cfg)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if cfg.HasInlinePrivateKey() {
		w.Header().Set("X-Barnacle-Warning", "inline private key")
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	if !strings.HasPrefix(r.URL.Path, "/api/") {
		w.Header().Set("Content-Disposition", `attachment; filename="config.json"`)
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(doc)
}

func (s *Server) configExport(w http.ResponseWriter, r *http.Request) {
	if err := s.readForm(r); err != nil {
		s.failConfig(w, r, err)
		return
	}
	cfg := s.config()
	pass := r.FormValue("passphrase")
	if flagOn(r.FormValue("include")) {
		if err := validRequiredPassphrase(pass); err != nil {
			s.failConfig(w, r, err)
			return
		}
	}
	doc, err := keystore.Export(cfg, s.keys, pass)
	if err != nil {
		s.failConfig(w, r, err)
		return
	}
	if doc.WarnInline {
		w.Header().Set("X-Barnacle-Warning", "inline private key")
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="config.json"`)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(doc.Document)
}

func (s *Server) configUpload(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxUpload)
	if err := r.ParseMultipartForm(maxUpload); err != nil {
		s.failConfig(w, r, err)
		return
	}
	if err := checkFormCSRF(r); err != nil {
		s.failConfig(w, r, err)
		return
	}
	file, _, err := r.FormFile("file")
	if err != nil {
		s.failConfig(w, r, err)
		return
	}
	defer func() { _ = file.Close() }()
	data, err := io.ReadAll(io.LimitReader(file, maxUpload))
	if err != nil {
		s.failConfig(w, r, err)
		return
	}
	s.restoreDocument(w, r, data, r.FormValue("passphrase"))
}

func (s *Server) restoreDocument(w http.ResponseWriter, r *http.Request, data []byte, pass string) {
	bundle, err := config.UnmarshalBundle(data)
	if err != nil {
		s.failConfig(w, r, err)
		return
	}
	var snap map[string][]byte
	if bundle.Keys != nil {
		if err := validRequiredPassphrase(pass); err != nil {
			s.failConfig(w, r, err)
			return
		}
		if s.keys == nil {
			s.failConfig(w, r, errors.New("keystore: restore requires a key store"))
			return
		}
		snap, err = snapshotKeys(s.keys)
		if err != nil {
			s.failConfig(w, r, err)
			return
		}
		if err := keystore.Restore(data, pass, s.keys); err != nil {
			_ = restoreKeySnapshot(s.keys, snap)
			s.failConfig(w, r, err)
			return
		}
	}
	note, err := s.commit(r.Context(), func(cfg *config.Config) error {
		*cfg = bundle.Config
		return cfg.Validate()
	})
	if err != nil && snap != nil {
		_ = restoreKeySnapshot(s.keys, snap)
		s.reapplySaved(r)
	}
	s.finishConfig(w, r, note, err)
}

func snapshotKeys(ks keystore.KeyStore) (map[string][]byte, error) {
	ids, err := ks.List()
	if err != nil {
		return nil, err
	}
	out := make(map[string][]byte, len(ids))
	for _, id := range ids {
		pem, err := ks.Get(id)
		if err != nil {
			return nil, err
		}
		out[id] = pem
	}
	return out, nil
}

func restoreKeySnapshot(ks keystore.KeyStore, snap map[string][]byte) error {
	ids, err := ks.List()
	if err != nil {
		return err
	}
	for _, id := range ids {
		if _, ok := snap[id]; ok {
			continue
		}
		if err := ks.Delete(id); err != nil && !errors.Is(err, keystore.ErrNotFound) {
			return err
		}
	}
	for id, pem := range snap {
		if err := ks.Put(id, pem); err != nil {
			return err
		}
	}
	return nil
}

// reapplySaved reloads collectors from the config that is still on disk.
// commit already rolled Apply back, but that pass still saw the restored
// private keys. Running it again after the key snapshot is restored puts
// the live signers back on the previous material.
func (s *Server) reapplySaved(r *http.Request) {
	s.mu.RLock()
	apply := s.apply
	cfg := s.cfg
	s.mu.RUnlock()
	if apply == nil {
		return
	}
	_, _ = apply(r.Context(), cfg)
}
