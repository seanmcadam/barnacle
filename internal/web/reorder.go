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
	"strings"

	"github.com/seanmcadam/barnacle/internal/config"
)

// targetOrder writes a new targets[] order from the home-page lights.
// The form posts csrf, next, and one order value per dragged name.
// Unknown names and later duplicates are ignored. Targets missing from
// the list stay in their previous relative order at the end.
func (s *Server) targetOrder(w http.ResponseWriter, r *http.Request) {
	if err := s.readForm(r); err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, errCSRF) {
			status = http.StatusForbidden
		}
		http.Error(w, err.Error(), status)
		return
	}
	names := append([]string(nil), r.Form["order"]...)
	_, err := s.commit(r.Context(), func(cfg *config.Config) error {
		cfg.Targets = reorderTargets(cfg.Targets, names)
		return nil
	})
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	http.Redirect(w, r, safeNext(r.FormValue("next")), http.StatusSeeOther)
}

// reorderTargets applies names to targets. A name matches a target's
// schedule name, stored name, or configured address. The returned slice
// is a permutation of targets: every original entry appears once.
func reorderTargets(targets []config.Target, names []string) []config.Target {
	if len(targets) == 0 {
		return targets
	}
	byKey := make(map[string]config.Target, len(targets))
	for _, target := range targets {
		byKey[target.ScheduleName()] = target
	}
	used := make(map[string]struct{}, len(targets))
	out := make([]config.Target, 0, len(targets))
	for _, raw := range names {
		key := matchTargetOrderKey(targets, raw)
		if key == "" {
			continue
		}
		if _, ok := used[key]; ok {
			continue
		}
		used[key] = struct{}{}
		out = append(out, byKey[key])
	}
	for _, target := range targets {
		key := target.ScheduleName()
		if _, ok := used[key]; ok {
			continue
		}
		out = append(out, target)
	}
	return out
}

func matchTargetOrderKey(targets []config.Target, ref string) string {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return ""
	}
	for _, target := range targets {
		if target.ScheduleName() == ref || strings.TrimSpace(target.Name) == ref || strings.TrimSpace(target.Address) == ref {
			return target.ScheduleName()
		}
	}
	return ""
}
