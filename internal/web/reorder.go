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

// homeGraphOrder writes a new homepage latency and bandwidth graph order.
// The form posts csrf, next, and one order value per dragged graph id.
// Unknown ids and later duplicates are ignored. Hidden graphs keep their
// previous slots. Graphs missing from the saved list stay at the end.
func (s *Server) homeGraphOrder(w http.ResponseWriter, r *http.Request) {
	if err := s.readForm(r); err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, errCSRF) {
			status = http.StatusForbidden
		}
		http.Error(w, err.Error(), status)
		return
	}
	posted := append([]string(nil), r.Form["order"]...)
	_, err := s.commit(r.Context(), func(cfg *config.Config) error {
		cfg.HomeGraphOrder = mergeHomeGraphOrder(cfg.HomeGraphOrder, posted, homeGraphIDs(cfg.Targets))
		return nil
	})
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	http.Redirect(w, r, safeNext(r.FormValue("next")), http.StatusSeeOther)
}

func homeGraphIDs(targets []config.Target) []string {
	ids := make([]string, 0, len(targets)*2)
	for _, target := range targets {
		name := target.ScheduleName()
		if name == "" {
			continue
		}
		ids = append(ids, "uplink-"+name, "bandwidth-"+name)
	}
	return ids
}

func homeGraphIDKnown(ids []string, id string) bool {
	for _, known := range ids {
		if known == id {
			return true
		}
	}
	return false
}

// applyHomeGraphOrder returns graphs in the saved order. Unknown ids are
// skipped. Graphs missing from order keep their previous relative order
// at the end.
func applyHomeGraphOrder(graphs []graphView, order []string) []graphView {
	if len(graphs) < 2 || len(order) == 0 {
		return graphs
	}
	byID := make(map[string]graphView, len(graphs))
	for _, graph := range graphs {
		byID[graph.ID] = graph
	}
	used := make(map[string]struct{}, len(graphs))
	out := make([]graphView, 0, len(graphs))
	for _, raw := range order {
		id := strings.TrimSpace(raw)
		graph, ok := byID[id]
		if !ok {
			continue
		}
		if _, seen := used[id]; seen {
			continue
		}
		used[id] = struct{}{}
		out = append(out, graph)
	}
	for _, graph := range graphs {
		if _, ok := used[graph.ID]; ok {
			continue
		}
		out = append(out, graph)
	}
	return out
}

// mergeHomeGraphOrder applies a posted visible order onto the saved list.
// Hidden graphs keep their previous slots. Unknown posted ids are ignored.
// Known ids missing from both lists are appended in targets order.
func mergeHomeGraphOrder(prev, posted, known []string) []string {
	postedClean := uniqueKnownIDs(posted, known)
	prevClean := uniqueKnownIDs(prev, known)
	if len(prevClean) == 0 {
		prevClean = append([]string(nil), known...)
	}
	if len(postedClean) == 0 {
		out := append([]string(nil), prevClean...)
		used := make(map[string]struct{}, len(out))
		for _, id := range out {
			used[id] = struct{}{}
		}
		for _, id := range known {
			if _, seen := used[id]; seen {
				continue
			}
			out = append(out, id)
		}
		if sameStringOrder(out, known) {
			return nil
		}
		return out
	}
	visible := make(map[string]struct{}, len(postedClean))
	for _, id := range postedClean {
		visible[id] = struct{}{}
	}
	used := make(map[string]struct{}, len(known))
	out := make([]string, 0, len(known))
	nextPosted := 0
	for _, id := range prevClean {
		if _, ok := visible[id]; ok {
			if nextPosted >= len(postedClean) {
				continue
			}
			pick := postedClean[nextPosted]
			nextPosted++
			if _, seen := used[pick]; seen {
				continue
			}
			used[pick] = struct{}{}
			out = append(out, pick)
			continue
		}
		if _, seen := used[id]; seen {
			continue
		}
		used[id] = struct{}{}
		out = append(out, id)
	}
	for _, id := range postedClean {
		if _, seen := used[id]; seen {
			continue
		}
		used[id] = struct{}{}
		out = append(out, id)
	}
	for _, id := range known {
		if _, seen := used[id]; seen {
			continue
		}
		used[id] = struct{}{}
		out = append(out, id)
	}
	if sameStringOrder(out, known) {
		return nil
	}
	return out
}

func uniqueKnownIDs(ids, known []string) []string {
	used := make(map[string]struct{}, len(ids))
	out := make([]string, 0, len(ids))
	for _, raw := range ids {
		id := strings.TrimSpace(raw)
		if id == "" || !homeGraphIDKnown(known, id) {
			continue
		}
		if _, ok := used[id]; ok {
			continue
		}
		used[id] = struct{}{}
		out = append(out, id)
	}
	return out
}

func sameStringOrder(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
