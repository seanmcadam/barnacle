// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package web

import (
	"encoding/json"
	"io"
	"net/http"

	"github.com/seanmcadam/barnacle/internal/config"
)

func (s *Server) configHistory(w http.ResponseWriter, r *http.Request) {
	if err := checkAPI(r); err != nil {
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}
	revs, err := config.ListHistory(s.path)
	if err != nil {
		writeSave(w, ApplyResult{}, err)
		return
	}
	body := saveBody{OK: true}
	for _, rev := range revs {
		body.Revisions = append(body.Revisions, rev.ID)
	}
	writeJSON(w, http.StatusOK, body)
}

func (s *Server) configRestore(w http.ResponseWriter, r *http.Request) {
	id := ""
	api := wantsAPI(r)
	if api {
		if err := checkAPI(r); err != nil {
			http.Error(w, err.Error(), http.StatusForbidden)
			return
		}
		var body struct {
			ID string `json:"id"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, maxFormBytes)).Decode(&body); err != nil {
			writeSave(w, ApplyResult{}, err)
			return
		}
		id = body.ID
	} else if err := s.readForm(r); err != nil {
		s.failConfig(w, r, err)
		return
	} else {
		id = r.FormValue("id")
	}
	cfg, err := config.ReadHistory(s.path, id)
	if err != nil {
		if api {
			writeSave(w, ApplyResult{}, err)
			return
		}
		s.failConfig(w, r, err)
		return
	}
	note, err := s.commit(r.Context(), func(dst *config.Config) error {
		*dst = cfg
		return dst.Validate()
	})
	if api {
		writeSave(w, note, err)
		return
	}
	s.finishConfig(w, r, note, err)
}

func (s *Server) configNamedSave(w http.ResponseWriter, r *http.Request) {
	name, api, err := s.configName(r)
	if err != nil {
		s.failConfig(w, r, err)
		return
	}
	if err := config.SaveNamed(s.namedDir(), name, s.config()); err != nil {
		s.failConfig(w, r, err)
		return
	}
	if api {
		writeJSON(w, http.StatusOK, saveBody{OK: true})
		return
	}
	s.redirectConfig(w, r, "Saved "+name+".", nil)
}

func (s *Server) configNamedRestore(w http.ResponseWriter, r *http.Request) {
	name, api, err := s.configName(r)
	if err != nil {
		s.failConfig(w, r, err)
		return
	}
	cfg, err := config.LoadNamed(s.namedDir(), name)
	if err != nil {
		s.failConfig(w, r, err)
		return
	}
	note, err := s.commit(r.Context(), func(dst *config.Config) error {
		*dst = cfg
		return dst.Validate()
	})
	if api {
		writeSave(w, note, err)
		return
	}
	s.finishConfig(w, r, note, err)
}

func (s *Server) configName(r *http.Request) (string, bool, error) {
	if wantsAPI(r) {
		if err := checkAPI(r); err != nil {
			return "", true, err
		}
		var body struct {
			Name string `json:"name"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, maxFormBytes)).Decode(&body); err != nil {
			return "", true, err
		}
		return body.Name, true, nil
	}
	if err := s.readForm(r); err != nil {
		return "", false, err
	}
	return r.FormValue("name"), false, nil
}
