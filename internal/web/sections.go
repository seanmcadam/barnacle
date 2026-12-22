// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package web

import (
	"strings"

	"github.com/seanmcadam/barnacle/internal/config"
)

const (
	sectionPing  = "ping"
	sectionSNMP  = "snmp"
	sectionTraps = "traps"
	sectionSSH   = "ssh"
	sectionSMART = "smart"
	sectionCheck = "check"
)

// sectionInput is the config and trap facts targetSections needs.
// The function does not read the store or the network.
type sectionInput struct {
	Pinged       bool
	SNMP         bool
	SSH          bool
	SMART        bool
	Checks       []namedCheck
	TrapListener bool
	StoredTraps  bool
}

type namedCheck struct {
	Name string
	Kind string
	ID   string
}

// sectionChoice is one section the target page should render.
// Check sections carry the configured check name, kind, and identity.
type sectionChoice struct {
	Kind      string
	CheckName string
	CheckKind string
	CheckID   string
}

// targetSections chooses the capability sections for one target entry.
// Config decides which sections exist. A ping-only entry has ping and
// nothing else. `"ping": false` omits ping and keeps the checks.
// Traps appear when the global listener is on and either SNMP is
// configured or traps from this IP are already stored. Leftover series
// for a capability that is not configured do not create a section.
func targetSections(in sectionInput) []sectionChoice {
	var out []sectionChoice
	if in.Pinged {
		out = append(out, sectionChoice{Kind: sectionPing})
	}
	if in.SNMP {
		out = append(out, sectionChoice{Kind: sectionSNMP})
	}
	if in.TrapListener && (in.SNMP || in.StoredTraps) {
		out = append(out, sectionChoice{Kind: sectionTraps})
	}
	if in.SSH {
		out = append(out, sectionChoice{Kind: sectionSSH})
		if in.SMART {
			out = append(out, sectionChoice{Kind: sectionSMART})
		}
	}
	for _, check := range in.Checks {
		name := strings.TrimSpace(check.Name)
		kind := strings.TrimSpace(check.Kind)
		id := strings.TrimSpace(check.ID)
		if id == "" {
			id = name
		}
		if name == "" && kind == "" && id == "" {
			continue
		}
		if name == "" {
			name = id
		}
		out = append(out, sectionChoice{Kind: sectionCheck, CheckName: name, CheckKind: kind, CheckID: id})
	}
	return out
}

func sectionInputFrom(target config.Target, trapsOn, storedTraps bool) sectionInput {
	in := sectionInput{
		Pinged:       target.Pinged(),
		SNMP:         target.SNMP != nil,
		SSH:          target.SSH != nil,
		TrapListener: trapsOn,
		StoredTraps:  storedTraps,
	}
	if target.SSH != nil && target.SSH.SMART != nil && target.SSH.SMART.Enabled {
		in.SMART = true
	}
	for _, check := range target.Checks {
		in.Checks = append(in.Checks, namedCheck{Name: check.Name, Kind: check.Kind, ID: check.Identity()})
	}
	return in
}
