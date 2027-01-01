// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package web

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/seanmcadam/barnacle/internal/collect/snmp"
	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/probe"
)

func (s *Server) configTargetSNMPDiscover(w http.ResponseWriter, r *http.Request) {
	if err := s.readForm(r); err != nil {
		s.failSNMPDiscover(w, r, err)
		return
	}
	plan, err := snmpDiscoverPlan(s.config(), r.Form)
	if err != nil {
		s.failSNMPDiscover(w, r, err)
		return
	}
	s.resolveDiscoverHost(&plan)
	if err := s.checkOutboundHost(r.Context(), plan.host); err != nil {
		s.failSNMPDiscover(w, r, err)
		return
	}
	if err := s.limiter.Allow(plan.key); err != nil {
		s.failSNMPDiscover(w, r, err)
		return
	}
	if err := s.acquireOutbound(r.Context()); err != nil {
		s.failSNMPDiscover(w, r, err)
		return
	}
	defer s.releaseOutbound()
	extendWriteDeadline(w, scanWriteBudget)

	facts, err := s.walkSNMPIfaces(r, plan)
	if err != nil {
		s.failSNMPDiscover(w, r, err)
		return
	}
	discovered := scanIfaces(facts)
	if len(discovered) == 0 {
		s.failSNMPDiscover(w, r, errors.New("snmp discover: no interfaces found"))
		return
	}

	var savedName string
	var removed int
	note, err := s.commit(r.Context(), func(cfg *config.Config) error {
		name, n, err := applySNMPDiscover(cfg, plan, discovered)
		savedName, removed = name, n
		return err
	})
	if err != nil {
		s.failSNMPDiscover(w, r, err)
		return
	}
	s.holdDiscoverScan(plan, facts)
	s.writeConfigFlash(w, r, configFlash{Notice: snmpDiscoverNotice(len(discovered), removed), Restart: note.Restart})
	http.Redirect(w, r, configEditURL(savedName), http.StatusSeeOther)
}

func (s *Server) failSNMPDiscover(w http.ResponseWriter, r *http.Request, err error) {
	name := snmpDiscoverEditName(r)
	if name != "" {
		query := r.URL.Query()
		query.Set("section", configSectionTargets)
		query.Set("edit", name)
		r.URL.RawQuery = query.Encode()
	} else {
		query := r.URL.Query()
		query.Set("section", configSectionTargets)
		r.URL.RawQuery = query.Encode()
	}
	status := http.StatusBadRequest
	if errors.Is(err, errCSRF) {
		status = http.StatusForbidden
	}
	if errors.Is(err, probe.ErrLimited) {
		status = http.StatusTooManyRequests
	}
	if wantsAPI(r) {
		writeSave(w, ApplyResult{}, err)
		return
	}
	s.renderStatus(w, r, status, "config", s.configView(w, r, err.Error(), nil))
}

func snmpDiscoverEditName(r *http.Request) string {
	if r == nil {
		return ""
	}
	for _, key := range []string{"orig_name", "name", "address"} {
		if name := strings.TrimSpace(r.FormValue(key)); name != "" {
			return name
		}
	}
	return strings.TrimSpace(r.URL.Query().Get("edit"))
}

type snmpDiscoverWork struct {
	prev    *config.Target
	target  config.Target
	snmp    *config.SNMP
	address string
	host    string
	key     string
	port    int
}

func snmpDiscoverPlan(cfg config.Config, v url.Values) (snmpDiscoverWork, error) {
	orig := strings.TrimSpace(v.Get("orig_name"))
	name := strings.TrimSpace(v.Get("name"))
	address := strings.TrimSpace(v.Get("address"))
	var prev *config.Target
	switch {
	case orig != "":
		prev = findTarget(&cfg, orig)
		if prev == nil {
			return snmpDiscoverWork{}, fmt.Errorf("no target named %q", orig)
		}
	case name != "":
		prev = findTarget(&cfg, name)
	}
	if prev == nil && address != "" {
		if found, ok := findConfiguredTarget(cfg, address); ok {
			prev = findTarget(&cfg, found.ScheduleName())
		}
	}
	if address == "" && prev != nil {
		address = strings.TrimSpace(prev.Address)
	}
	if address == "" {
		return snmpDiscoverWork{}, errors.New("snmp discover: missing address")
	}

	snmpCfg, err := snmpFromForm(v)
	if err != nil {
		return snmpDiscoverWork{}, err
	}
	if prev != nil && prev.SNMP != nil {
		keepSNMPSecrets(snmpCfg, prev.SNMP, v)
	}
	if err := finishDiscoverSNMP(snmpCfg); err != nil {
		return snmpDiscoverWork{}, err
	}

	work := snmpDiscoverWork{
		prev:    prev,
		snmp:    snmpCfg,
		address: address,
		port:    snmpCfg.Port,
		host:    address,
		key:     address,
	}
	if prev != nil {
		work.target = cloneToggleTarget(*prev)
		work.target.SNMP = snmpCfg
	} else {
		target, err := targetFromForm(v)
		if err != nil {
			return snmpDiscoverWork{}, err
		}
		target.Address = address
		target.SNMP = snmpCfg
		work.target = target
	}
	return work, nil
}

func (s *Server) resolveDiscoverHost(plan *snmpDiscoverWork) {
	if plan == nil {
		return
	}
	target := plan.target
	target.Address = plan.address
	s.targetKey(target.Address)
	key, host := s.scanIdentity(target)
	if host == "" {
		host = plan.address
		key = host
	}
	plan.host, plan.key = host, key
}

func finishDiscoverSNMP(snmpCfg *config.SNMP) error {
	if snmpCfg == nil {
		return errors.New("snmp discover: missing SNMP settings")
	}
	if snmpCfg.Version == "" {
		snmpCfg.Version = config.SNMPV2c
	}
	if snmpCfg.Port == 0 {
		snmpCfg.Port = config.DefaultSNMPPort
	}
	switch snmpCfg.Version {
	case config.SNMPV2c:
		if snmpCfg.Community == "" {
			snmpCfg.Community = "public"
		}
	case config.SNMPV3:
		if strings.TrimSpace(snmpCfg.User) == "" {
			return errors.New("snmp discover: SNMPv3 user is required")
		}
	default:
		return fmt.Errorf("snmp discover: version %q", snmpCfg.Version)
	}
	return nil
}

func (s *Server) walkSNMPIfaces(r *http.Request, plan snmpDiscoverWork) (probe.SNMPFacts, error) {
	target := plan.target
	target.Address = plan.address
	target.SNMP = plan.snmp
	tr := s.transport
	if tr == nil {
		tr = probe.Live{}
	}
	cfg := discoverProbeConfig(s.config(), target, plan.host)
	facts, err := tr.SNMP(r.Context(), plan.host, plan.port, cfg)
	if err != nil {
		return probe.SNMPFacts{}, fmt.Errorf("snmp discover: %w", err)
	}
	return facts, nil
}

func discoverProbeConfig(cfg config.Config, target config.Target, host string) config.Config {
	out := scanProbeConfig(cfg, target, host)
	replaced := false
	for i, item := range out.Targets {
		if item.ScheduleName() != target.ScheduleName() && item.Address != target.Address && item.Address != host {
			continue
		}
		item.Address = host
		item.SNMP = target.SNMP
		out.Targets[i] = item
		replaced = true
		break
	}
	if !replaced {
		item := target
		item.Address = host
		out.Targets = append(append([]config.Target(nil), out.Targets...), item)
	}
	return out
}

func applySNMPDiscover(cfg *config.Config, plan snmpDiscoverWork, discovered []snmp.Iface) (string, int, error) {
	if cfg == nil {
		return "", 0, errors.New("snmp discover: missing config")
	}
	var prevIfaces []config.Interface
	if plan.prev != nil {
		stored := findTarget(cfg, plan.prev.ScheduleName())
		if stored == nil {
			return "", 0, fmt.Errorf("no target named %q", plan.prev.ScheduleName())
		}
		target := cloneToggleTarget(*stored)
		if stored.SNMP != nil {
			prevIfaces = stored.SNMP.Interfaces
		}
		snmpCfg := *plan.snmp
		next, removed := mergeDiscoveredIfaces(prevIfaces, discovered)
		snmpCfg.Interfaces = next
		target.SNMP = &snmpCfg
		if err := replaceTarget(cfg, stored.ScheduleName(), target); err != nil {
			return "", 0, err
		}
		return stored.ScheduleName(), removed, nil
	}
	target := plan.target
	snmpCfg := *plan.snmp
	next, removed := mergeDiscoveredIfaces(nil, discovered)
	snmpCfg.Interfaces = next
	target.SNMP = &snmpCfg
	if err := upsertTarget(cfg, target); err != nil {
		return "", 0, err
	}
	return target.ScheduleName(), removed, nil
}

// mergeDiscoveredIfaces keeps metrics, thresholds, and labels for
// interfaces the walk still reported, adds names that are new, and
// drops names the agent did not return. An existing row matches by
// Name first, then by ifIndex, so a repeat Discover does not drop
// stored series keys when the sanitized identifier is unchanged.
func mergeDiscoveredIfaces(prev []config.Interface, discovered []snmp.Iface) ([]config.Interface, int) {
	byName := make(map[string]config.Interface, len(prev))
	byIndex := make(map[int]config.Interface, len(prev))
	for _, iface := range prev {
		byName[iface.Name] = iface
		if iface.Index > 0 {
			byIndex[iface.Index] = iface
		}
	}
	next := make([]config.Interface, 0, len(discovered))
	kept := make(map[string]struct{}, len(discovered))
	usedPrev := make(map[string]struct{}, len(prev))
	for _, item := range discovered {
		iface := config.Interface{Name: item.Name, Index: item.Index, Label: item.Label}
		old, ok := matchDiscoveredIface(item, byName, byIndex, usedPrev)
		if ok {
			usedPrev[old.Name] = struct{}{}
			iface.Name = old.Name
			iface.Metrics = append([]string(nil), old.Metrics...)
			iface.Bandwidth = old.Bandwidth
			iface.Errors = old.Errors
			if strings.TrimSpace(old.Label) != "" {
				iface.Label = old.Label
			} else if item.Label != "" {
				iface.Label = item.Label
			} else {
				iface.Label = old.Label
			}
			if item.Index > 0 {
				iface.Index = item.Index
			} else {
				iface.Index = old.Index
			}
		}
		next = append(next, iface)
		kept[iface.Name] = struct{}{}
	}
	removed := 0
	for _, iface := range prev {
		if _, ok := kept[iface.Name]; !ok {
			removed++
		}
	}
	return next, removed
}

func matchDiscoveredIface(item snmp.Iface, byName map[string]config.Interface, byIndex map[int]config.Interface, used map[string]struct{}) (config.Interface, bool) {
	if old, ok := byName[item.Name]; ok {
		if _, taken := used[old.Name]; !taken {
			return old, true
		}
	}
	if item.Index > 0 {
		if old, ok := byIndex[item.Index]; ok {
			if _, taken := used[old.Name]; !taken {
				return old, true
			}
		}
	}
	return config.Interface{}, false
}

func snmpDiscoverNotice(found, removed int) string {
	notice := fmt.Sprintf("Discovered %d SNMP %s.", found, plural(found, "interface", "interfaces"))
	if removed > 0 {
		notice += fmt.Sprintf(" Removed %d extraneous %s.", removed, plural(removed, "interface", "interfaces"))
	}
	return notice
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

func (s *Server) holdDiscoverScan(plan snmpDiscoverWork, facts probe.SNMPFacts) {
	target := plan.target
	target.Address = plan.address
	key, _ := s.scanIdentity(target)
	if key == "" {
		key = plan.address
	}
	held := facts
	s.scans.put(key, probe.Report{Host: plan.address, SNMP: &held}, s.now())
}
