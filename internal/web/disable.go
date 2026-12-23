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

var errNoTarget = errors.New("no such target")

// targetDisabled writes targets[].disabled from the home and device
// checkboxes. The form posts csrf, next, and disabled. A checked box
// sends disabled=1 as well as the hidden disabled=0, so any "1" means
// disable. The response redirects to next when that path is local.
func (s *Server) targetDisabled(w http.ResponseWriter, r *http.Request) {
	if err := s.readForm(r); err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, errCSRF) {
			status = http.StatusForbidden
		}
		http.Error(w, err.Error(), status)
		return
	}
	target, ok := s.configuredTarget(r.PathValue("name"))
	if !ok {
		http.NotFound(w, r)
		return
	}
	want := formDisabled(r)
	_, err := s.commit(r.Context(), func(cfg *config.Config) error {
		found := findTarget(cfg, target.ScheduleName())
		if found == nil {
			return errNoTarget
		}
		found.Disabled = want
		return nil
	})
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	http.Redirect(w, r, safeNext(r.FormValue("next")), http.StatusSeeOther)
}

func formDisabled(r *http.Request) bool {
	for _, v := range r.Form["disabled"] {
		if v == "1" || v == "true" || v == "on" {
			return true
		}
	}
	return false
}
