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
	"strconv"
	"strings"

	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/probe"
)

// scanIfaceRow is one discovered or already configured SNMP interface
// on the target edit screen. Enable posts the opposite of Enabled.
type scanIfaceRow struct {
	Name    string
	Display string
	Index   string
	Enabled bool
}

func (s *Server) fillScanIfaces(form *targetForm) {
	if form == nil || form.OrigName == "" {
		return
	}
	target, ok := findConfiguredTarget(s.config(), form.OrigName)
	if !ok {
		return
	}
	form.ScanHref = scanHref(scanRef(s.scanIdentityKey(target), target))
	form.ScanIfaces = s.scanIfaceRows(target)
}

func (s *Server) scanIdentityKey(target config.Target) string {
	key, _ := s.scanIdentity(target)
	return key
}

// scanIfaceRows lists interfaces from the latest scan of this target,
// then any configured interfaces the scan did not name. The table is
// omitted until a scan has identified at least one SNMP interface.
func (s *Server) scanIfaceRows(target config.Target) []scanIfaceRow {
	key, _ := s.scanIdentity(target)
	held, ok := s.scans.get(key)
	if !ok || held.report.SNMP == nil {
		return nil
	}
	discovered := scanIfaces(*held.report.SNMP)
	if len(discovered) == 0 {
		return nil
	}
	enabled := map[string]config.Interface{}
	enabledIndex := map[int]config.Interface{}
	if target.SNMP != nil {
		for _, iface := range target.SNMP.Interfaces {
			enabled[iface.Name] = iface
			if iface.Index > 0 {
				enabledIndex[iface.Index] = iface
			}
		}
	}
	seen := map[string]struct{}{}
	out := make([]scanIfaceRow, 0, len(discovered)+len(enabled))
	for _, iface := range discovered {
		row := scanIfaceRow{Name: iface.Name, Display: ifaceDisplay(iface.Label, iface.Name)}
		if iface.Index > 0 {
			row.Index = strconv.Itoa(iface.Index)
		}
		saved, on := enabled[iface.Name]
		if !on && iface.Index > 0 {
			saved, on = enabledIndex[iface.Index]
		}
		if on {
			row.Name = saved.Name
			row.Enabled = true
			row.Display = saved.DisplayName()
			if row.Index == "" && saved.Index > 0 {
				row.Index = strconv.Itoa(saved.Index)
			}
			seen[saved.Name] = struct{}{}
		}
		seen[iface.Name] = struct{}{}
		out = append(out, row)
	}
	if target.SNMP == nil {
		return out
	}
	for _, iface := range target.SNMP.Interfaces {
		if _, ok := seen[iface.Name]; ok {
			continue
		}
		row := scanIfaceRow{Name: iface.Name, Display: iface.DisplayName(), Enabled: true}
		if iface.Index > 0 {
			row.Index = strconv.Itoa(iface.Index)
		}
		out = append(out, row)
	}
	return out
}

func (s *Server) configTargetIface(w http.ResponseWriter, r *http.Request) {
	if err := s.readForm(r); err != nil {
		s.failTargetIface(w, r, err)
		return
	}
	name := strings.TrimSpace(r.FormValue("name"))
	iface := strings.TrimSpace(r.FormValue("iface"))
	enable := flagOn(r.FormValue("enable"))
	note, err := s.commit(r.Context(), func(cfg *config.Config) error {
		return s.toggleTargetIface(cfg, name, iface, enable)
	})
	if err != nil {
		s.failTargetIface(w, r, err)
		return
	}
	s.writeConfigFlash(w, r, configFlash{Notice: "Saved.", Restart: note.Restart})
	http.Redirect(w, r, configEditURL(name), http.StatusSeeOther)
}

func (s *Server) failTargetIface(w http.ResponseWriter, r *http.Request, err error) {
	name := strings.TrimSpace(r.FormValue("name"))
	if name == "" {
		name = strings.TrimSpace(r.URL.Query().Get("edit"))
	}
	if name != "" {
		query := r.URL.Query()
		query.Set("section", configSectionTargets)
		query.Set("edit", name)
		r.URL.RawQuery = query.Encode()
	}
	s.failConfig(w, r, err)
}

func configEditURL(name string) string {
	return "/config?section=" + configSectionTargets + "&edit=" + url.QueryEscape(name)
}

func (s *Server) toggleTargetIface(cfg *config.Config, name, iface string, enable bool) error {
	if name == "" {
		return errors.New("config: missing target")
	}
	if err := config.ValidIface(iface); err != nil {
		return err
	}
	prev := findTarget(cfg, name)
	if prev == nil {
		return fmt.Errorf("no target named %q", name)
	}
	target := cloneToggleTarget(*prev)
	facts := s.heldSNMPFacts(target)
	if !ifaceKnown(target, facts, iface) {
		return fmt.Errorf("config: interface %q is not on this target", iface)
	}
	if enable {
		if err := enableTargetIface(&target, facts, iface); err != nil {
			return err
		}
	} else if err := disableTargetIface(&target, iface); err != nil {
		return err
	}
	return replaceTarget(cfg, name, target)
}

func cloneToggleTarget(prev config.Target) config.Target {
	target := prev
	if prev.SNMP == nil {
		return target
	}
	snmp := *prev.SNMP
	snmp.Interfaces = append([]config.Interface(nil), prev.SNMP.Interfaces...)
	target.SNMP = &snmp
	return target
}

func (s *Server) heldSNMPFacts(target config.Target) *probe.SNMPFacts {
	key, _ := s.scanIdentity(target)
	held, ok := s.scans.get(key)
	if !ok || held.report.SNMP == nil {
		return nil
	}
	facts := *held.report.SNMP
	return &facts
}

func ifaceKnown(target config.Target, facts *probe.SNMPFacts, name string) bool {
	if target.SNMP != nil {
		for _, iface := range target.SNMP.Interfaces {
			if iface.Name == name {
				return true
			}
		}
	}
	if facts == nil {
		return false
	}
	for _, iface := range scanIfaces(*facts) {
		if iface.Name == name {
			return true
		}
	}
	return false
}

func enableTargetIface(target *config.Target, facts *probe.SNMPFacts, name string) error {
	if target.SNMP == nil {
		snmp, err := snmpFromScan(facts)
		if err != nil {
			return err
		}
		target.SNMP = snmp
	}
	for _, iface := range target.SNMP.Interfaces {
		if iface.Name == name {
			return nil
		}
	}
	index := ifaceIndex(target.SNMP, facts, name)
	label := ifaceScanLabel(facts, name)
	target.SNMP.Interfaces = append(target.SNMP.Interfaces, config.Interface{
		Name: name, Label: label, Index: index,
	})
	return nil
}

func ifaceScanLabel(facts *probe.SNMPFacts, name string) string {
	if facts == nil {
		return ""
	}
	for _, iface := range scanIfaces(*facts) {
		if iface.Name == name {
			return iface.Label
		}
	}
	return ""
}

func ifaceDisplay(label, name string) string {
	if strings.TrimSpace(label) != "" {
		return label
	}
	return name
}

func disableTargetIface(target *config.Target, name string) error {
	if target.SNMP == nil {
		return nil
	}
	kept := make([]config.Interface, 0, len(target.SNMP.Interfaces))
	for _, iface := range target.SNMP.Interfaces {
		if iface.Name == name {
			continue
		}
		kept = append(kept, iface)
	}
	if len(kept) == len(target.SNMP.Interfaces) {
		return nil
	}
	if len(kept) == 0 {
		return fmt.Errorf("config: %s snmp requires an interface", target.ScheduleName())
	}
	target.SNMP.Interfaces = kept
	return nil
}

func snmpFromScan(facts *probe.SNMPFacts) (*config.SNMP, error) {
	if facts == nil {
		return nil, errors.New("config: scan this target before enabling SNMP interfaces")
	}
	snmp := &config.SNMP{
		Port:         facts.Port,
		Version:      facts.Version,
		Community:    facts.Community,
		User:         facts.User,
		AuthProtocol: facts.AuthProtocol,
		AuthPass:     facts.AuthPass,
		PrivProtocol: facts.PrivProtocol,
		PrivPass:     facts.PrivPass,
	}
	if snmp.Version == "" {
		snmp.Version = config.SNMPV2c
	}
	if snmp.Port == 0 {
		snmp.Port = config.DefaultSNMPPort
	}
	if snmp.Version == config.SNMPV2c && snmp.Community == "" {
		snmp.Community = "public"
	}
	return snmp, nil
}

func ifaceIndex(snmp *config.SNMP, facts *probe.SNMPFacts, name string) int {
	index := 0
	if facts != nil {
		for _, iface := range scanIfaces(*facts) {
			if iface.Name == name {
				index = iface.Index
				break
			}
		}
	}
	if index <= 0 || snmp == nil {
		return index
	}
	for _, iface := range snmp.Interfaces {
		if iface.Index == index {
			return 0
		}
	}
	return index
}
