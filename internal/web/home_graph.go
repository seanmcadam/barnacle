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

	"github.com/seanmcadam/barnacle/internal/config"
)

// targetHomeGraph writes targets[].homeUplink or homeBandwidth from the
// homepage Disable checkbox. The form posts csrf, next, kind, and
// disabled. A checked box sends disabled=1 as well as the hidden
// disabled=0, so any "1" means hide that graph. The response redirects
// to next when that path is local.
func (s *Server) targetHomeGraph(w http.ResponseWriter, r *http.Request) {
	if err := s.readForm(r); err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, errCSRF) {
			status = http.StatusForbidden
		}
		http.Error(w, err.Error(), status)
		return
	}
	kind := r.FormValue("kind")
	if kind != "uplink" && kind != "bandwidth" {
		http.Error(w, "unknown home graph", http.StatusBadRequest)
		return
	}
	target, ok := s.configuredTarget(r.PathValue("name"))
	if !ok {
		http.NotFound(w, r)
		return
	}
	hide := formDisabled(r)
	_, err := s.commit(r.Context(), func(cfg *config.Config) error {
		found := findTarget(cfg, target.ScheduleName())
		if found == nil {
			return errNoTarget
		}
		setHomeGraph(found, kind, !hide)
		return nil
	})
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	http.Redirect(w, r, safeNext(r.FormValue("next")), http.StatusSeeOther)
}

func setHomeGraph(target *config.Target, kind string, on bool) {
	if on {
		if kind == "uplink" {
			target.HomeUplink = nil
			return
		}
		target.HomeBandwidth = nil
		return
	}
	off := false
	if kind == "uplink" {
		target.HomeUplink = &off
		return
	}
	target.HomeBandwidth = &off
}
