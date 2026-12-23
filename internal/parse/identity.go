// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package parse

import (
	"regexp"
	"strings"
)

// DeviceIdentity is the vendor, model, and device type matched from
// scan facts. Empty fields were not matched. Source names the signals
// that filled a field: snmp, http, ssh, starlink, or a plus-joined list.
type DeviceIdentity struct {
	Vendor string `json:"vendor,omitempty"`
	Model  string `json:"model,omitempty"`
	Type   string `json:"type,omitempty"`
	Source string `json:"source,omitempty"`
}

// Identified reports whether any identity field matched.
func (id DeviceIdentity) Identified() bool {
	return id.Vendor != "" || id.Model != "" || id.Type != ""
}

// Summary is the identify-step text. An unmatched device is
// "unidentified".
func (id DeviceIdentity) Summary() string {
	if !id.Identified() {
		return "unidentified"
	}
	var parts []string
	if id.Vendor != "" {
		parts = append(parts, id.Vendor)
	}
	if id.Model != "" {
		parts = append(parts, id.Model)
	}
	if id.Type != "" {
		parts = append(parts, id.Type)
	}
	return strings.Join(parts, " ")
}

// HTTPHint is one HTTP Server header and HTML title from the scan.
type HTTPHint struct {
	Server string
	Title  string
}

// IdentityFacts are the scan signals used for fingerprinting.
type IdentityFacts struct {
	SysDescr    string
	SysObjectID string
	SSHBanner   string
	HTTP        []HTTPHint
	Starlink    bool
}

// IdentifyDevice matches vendor, model, and device type from scan
// facts. A field is set only when a signature matches. SNMP is applied
// first. HTTP, SSH, and Starlink fill empty fields, and a product
// signature may replace a generic OS vendor such as Linux.
func IdentifyDevice(facts IdentityFacts) DeviceIdentity {
	var id DeviceIdentity
	applySNMP(&id, facts.SysDescr, facts.SysObjectID)
	for _, page := range facts.HTTP {
		applyHTTP(&id, page)
	}
	applySSH(&id, facts.SSHBanner)
	if facts.Starlink && (id.Vendor == "" || id.Vendor == "SpaceX") {
		mergeIdentity(&id, DeviceIdentity{
			Vendor: "SpaceX", Model: "Starlink", Type: "satellite", Source: "starlink",
		})
	}
	return id
}

func applySNMP(id *DeviceIdentity, sysDescr, sysObjectID string) {
	descr := strings.TrimSpace(sysDescr)
	low := strings.ToLower(descr)
	pen := enterprisePEN(sysObjectID)

	if matchProductDescr(id, low, descr) {
		id.Source = joinSource(id.Source, "snmp")
		return
	}
	if vendor := vendorFromPEN(pen); vendor != "" {
		mergeIdentity(id, DeviceIdentity{Vendor: vendor, Source: "snmp"})
		fillDescrDetails(id, low, descr, vendor)
		id.Source = joinSource(id.Source, "snmp")
		return
	}
	if matchGenericOS(id, low, descr) {
		id.Source = joinSource(id.Source, "snmp")
	}
}

func matchProductDescr(id *DeviceIdentity, low, descr string) bool {
	switch {
	case strings.Contains(low, "pfsense"):
		mergeIdentity(id, DeviceIdentity{Vendor: "Netgate", Type: "firewall", Source: "snmp"})
		return true
	case strings.Contains(low, "opnsense"):
		mergeIdentity(id, DeviceIdentity{Vendor: "OPNsense", Type: "firewall", Source: "snmp"})
		return true
	case strings.Contains(low, "openwrt"):
		mergeIdentity(id, DeviceIdentity{Vendor: "OpenWrt", Type: "router", Source: "snmp"})
		return true
	case strings.Contains(low, "proxmox"):
		mergeIdentity(id, DeviceIdentity{Vendor: "Proxmox", Type: "server", Source: "snmp"})
		return true
	case ciscoDescr(low):
		mergeIdentity(id, ciscoFromDescr(low, descr))
		return true
	case strings.Contains(low, "juniper") || strings.Contains(low, "junos"):
		mergeIdentity(id, juniperFromDescr(low, descr))
		return true
	case strings.Contains(low, "mikrotik") || strings.Contains(low, "routeros"):
		mergeIdentity(id, mikrotikFromDescr(low, descr))
		return true
	case ubiquitiDescr(low):
		mergeIdentity(id, ubiquitiFromDescr(low, descr))
		return true
	case strings.Contains(low, "synology") || strings.Contains(low, "diskstation") || strings.Contains(low, "rackstation"):
		mergeIdentity(id, synologyFromDescr(descr))
		return true
	case strings.Contains(low, "qnap"):
		mergeIdentity(id, qnapFromDescr(descr))
		return true
	case strings.Contains(low, "apc") || strings.Contains(low, "american power conversion"):
		mergeIdentity(id, apcFromDescr(low, descr))
		return true
	case strings.Contains(low, "aruba"):
		mergeIdentity(id, arubaFromDescr(low, descr))
		return true
	case hpDescr(low):
		mergeIdentity(id, hpFromDescr(low, descr))
		return true
	case strings.Contains(low, "netgear"):
		mergeIdentity(id, netgearFromDescr(low, descr))
		return true
	case strings.Contains(low, "tp-link") || strings.Contains(low, "tplink"):
		mergeIdentity(id, DeviceIdentity{Vendor: "TP-Link", Source: "snmp"})
		return true
	case strings.Contains(low, "fortinet") || strings.Contains(low, "fortigate"):
		mergeIdentity(id, fortinetFromDescr(descr))
		return true
	case strings.Contains(low, "palo alto"):
		mergeIdentity(id, paloAltoFromDescr(descr))
		return true
	}
	return false
}

func fillDescrDetails(id *DeviceIdentity, low, descr, vendor string) {
	switch vendor {
	case "Cisco":
		mergeIdentity(id, ciscoFromDescr(low, descr))
	case "Juniper":
		mergeIdentity(id, juniperFromDescr(low, descr))
	case "MikroTik":
		mergeIdentity(id, mikrotikFromDescr(low, descr))
	case "Ubiquiti":
		mergeIdentity(id, ubiquitiFromDescr(low, descr))
	case "Synology":
		mergeIdentity(id, synologyFromDescr(descr))
	case "QNAP":
		mergeIdentity(id, qnapFromDescr(descr))
	case "APC":
		mergeIdentity(id, apcFromDescr(low, descr))
	case "Aruba":
		mergeIdentity(id, arubaFromDescr(low, descr))
	case "HP":
		mergeIdentity(id, hpFromDescr(low, descr))
	case "Netgear":
		mergeIdentity(id, netgearFromDescr(low, descr))
	case "Fortinet":
		mergeIdentity(id, fortinetFromDescr(descr))
	case "Palo Alto":
		mergeIdentity(id, paloAltoFromDescr(descr))
	case "Linux", "Net-SNMP", "FreeBSD":
		matchGenericOS(id, low, descr)
		matchProductDescr(id, low, descr)
	}
}

func matchGenericOS(id *DeviceIdentity, low, descr string) bool {
	switch {
	case strings.Contains(low, "pfsense"):
		mergeIdentity(id, DeviceIdentity{Vendor: "Netgate", Type: "firewall"})
		return true
	case strings.Contains(low, "opnsense"):
		mergeIdentity(id, DeviceIdentity{Vendor: "OPNsense", Type: "firewall"})
		return true
	case strings.Contains(low, "openwrt"):
		mergeIdentity(id, DeviceIdentity{Vendor: "OpenWrt", Type: "router"})
		return true
	case strings.HasPrefix(low, "linux ") || strings.Contains(low, " linux "):
		got := DeviceIdentity{Vendor: "Linux"}
		if strings.Contains(low, "raspberry") {
			got.Model = "Raspberry Pi"
		}
		mergeIdentity(id, got)
		return true
	case strings.Contains(low, "freebsd"):
		mergeIdentity(id, DeviceIdentity{Vendor: "FreeBSD"})
		return true
	}
	_ = descr
	return false
}

func applyHTTP(id *DeviceIdentity, page HTTPHint) {
	blob := strings.ToLower(strings.TrimSpace(page.Server + " " + page.Title))
	if blob == "" {
		return
	}
	var got DeviceIdentity
	switch {
	case strings.Contains(blob, "proxmox") || serverIsPVE(page.Server):
		got = DeviceIdentity{Vendor: "Proxmox", Type: "server"}
	case strings.Contains(blob, "pfsense"):
		got = DeviceIdentity{Vendor: "Netgate", Type: "firewall"}
	case strings.Contains(blob, "opnsense"):
		got = DeviceIdentity{Vendor: "OPNsense", Type: "firewall"}
	case strings.Contains(blob, "openwrt") || strings.Contains(blob, "luci"):
		got = DeviceIdentity{Vendor: "OpenWrt", Type: "router"}
	case strings.Contains(blob, "synology") || strings.Contains(blob, "diskstation") || dsmTitle.MatchString(page.Title):
		got = DeviceIdentity{Vendor: "Synology", Type: "nas"}
	case strings.Contains(blob, "qnap"):
		got = DeviceIdentity{Vendor: "QNAP", Type: "nas"}
	case strings.Contains(blob, "unifi"):
		got = DeviceIdentity{Vendor: "Ubiquiti"}
		if strings.Contains(blob, "unifi ap") || strings.Contains(blob, "uap-") {
			got.Type = "access-point"
		}
	case strings.Contains(blob, "routeros") || strings.Contains(blob, "mikrotik"):
		got = DeviceIdentity{Vendor: "MikroTik", Type: "router"}
	case strings.Contains(blob, "fortigate") || strings.Contains(blob, "fortinet"):
		got = DeviceIdentity{Vendor: "Fortinet", Type: "firewall"}
	case strings.Contains(blob, "pi-hole") || strings.Contains(blob, "pihole"):
		got = DeviceIdentity{Vendor: "Pi-hole", Type: "dns"}
	}
	if !got.Identified() {
		return
	}
	got.Source = "http"
	mergeIdentity(id, got)
}

func applySSH(id *DeviceIdentity, banner string) {
	low := strings.ToLower(strings.TrimSpace(banner))
	if low == "" {
		return
	}
	var got DeviceIdentity
	switch {
	case strings.Contains(low, "cisco"):
		got = DeviceIdentity{Vendor: "Cisco"}
	case strings.Contains(low, "rosssh") || strings.Contains(low, "mikrotik"):
		got = DeviceIdentity{Vendor: "MikroTik", Type: "router"}
	case strings.Contains(low, "openwrt"):
		got = DeviceIdentity{Vendor: "OpenWrt", Type: "router"}
	case strings.Contains(low, "ubuntu"):
		got = DeviceIdentity{Vendor: "Ubuntu"}
	case strings.Contains(low, "debian"):
		got = DeviceIdentity{Vendor: "Debian"}
	case strings.Contains(low, "freebsd"):
		got = DeviceIdentity{Vendor: "FreeBSD"}
	}
	if !got.Identified() {
		return
	}
	got.Source = "ssh"
	mergeIdentity(id, got)
}

func mergeIdentity(id *DeviceIdentity, got DeviceIdentity) {
	if got.Vendor != "" && vendorRank(got.Vendor) > vendorRank(id.Vendor) {
		id.Vendor = got.Vendor
		id.Source = joinSource(id.Source, got.Source)
	}
	if got.Model != "" && id.Model == "" {
		id.Model = got.Model
		id.Source = joinSource(id.Source, got.Source)
	}
	if got.Type != "" && id.Type == "" {
		id.Type = got.Type
		id.Source = joinSource(id.Source, got.Source)
	}
}

func vendorRank(vendor string) int {
	switch vendor {
	case "":
		return 0
	case "Net-SNMP":
		return 1
	case "Linux", "FreeBSD":
		return 2
	case "Ubuntu", "Debian":
		return 3
	default:
		return 4
	}
}

func joinSource(have, add string) string {
	if add == "" {
		return have
	}
	if have == "" {
		return add
	}
	for _, part := range strings.Split(have, "+") {
		if part == add {
			return have
		}
	}
	return have + "+" + add
}

func enterprisePEN(oid string) string {
	oid = strings.TrimPrefix(strings.TrimSpace(oid), ".")
	const prefix = "1.3.6.1.4.1."
	if !strings.HasPrefix(oid, prefix) {
		return ""
	}
	rest := oid[len(prefix):]
	pen, _, _ := strings.Cut(rest, ".")
	if pen == "" {
		return ""
	}
	for _, r := range pen {
		if r < '0' || r > '9' {
			return ""
		}
	}
	return pen
}

func vendorFromPEN(pen string) string {
	switch pen {
	case "9":
		return "Cisco"
	case "11":
		return "HP"
	case "318":
		return "APC"
	case "8072":
		return "Net-SNMP"
	case "2238":
		return "FreeBSD"
	case "2636":
		return "Juniper"
	case "4526":
		return "Netgear"
	case "6574":
		return "Synology"
	case "11863":
		return "TP-Link"
	case "12356":
		return "Fortinet"
	case "14823":
		return "Aruba"
	case "14988":
		return "MikroTik"
	case "24681":
		return "QNAP"
	case "25461":
		return "Palo Alto"
	case "41112":
		return "Ubiquiti"
	}
	return ""
}

func ciscoDescr(low string) bool {
	return strings.Contains(low, "cisco")
}

func hpDescr(low string) bool {
	return strings.Contains(low, "hewlett") || strings.Contains(low, "procurve") || strings.Contains(low, "hp ")
}

func ubiquitiDescr(low string) bool {
	return strings.Contains(low, "ubiquiti") || strings.Contains(low, "ubnt") || strings.Contains(low, "edgeos") || strings.Contains(low, "unifi")
}

func ciscoFromDescr(low, descr string) DeviceIdentity {
	id := DeviceIdentity{Vendor: "Cisco", Source: "snmp"}
	switch {
	case strings.Contains(low, "adaptive security") || strings.Contains(low, "cisco asa") || strings.Contains(low, "firepower"):
		id.Type = "firewall"
	case strings.Contains(low, "catalyst") || strings.Contains(low, "nexus") || strings.Contains(low, "switch"):
		id.Type = "switch"
	case strings.Contains(low, "ios xe") || strings.Contains(low, "ios-xe"):
		if ciscoSwitchModel.MatchString(descr) {
			id.Type = "switch"
		}
	case strings.Contains(low, "router"):
		id.Type = "router"
	}
	if m := ciscoModel.FindString(descr); m != "" {
		id.Model = m
		if id.Type == "" {
			id.Type = ciscoTypeFromModel(m)
		}
	}
	return id
}

func ciscoTypeFromModel(model string) string {
	up := strings.ToUpper(model)
	switch {
	case strings.HasPrefix(up, "ASA") || strings.HasPrefix(up, "FPR"):
		return "firewall"
	case strings.HasPrefix(up, "WS-C") || strings.HasPrefix(up, "C9") || strings.HasPrefix(up, "N9K") || strings.HasPrefix(up, "Nexus"):
		return "switch"
	case strings.HasPrefix(up, "ISR") || strings.HasPrefix(up, "CISCO"):
		return "router"
	}
	if ciscoSwitchModel.MatchString(model) {
		return "switch"
	}
	return ""
}

func juniperFromDescr(low, descr string) DeviceIdentity {
	id := DeviceIdentity{Vendor: "Juniper", Source: "snmp"}
	if m := juniperModel.FindString(descr); m != "" {
		id.Model = m
		id.Type = juniperTypeFromModel(m)
	}
	if id.Type == "" {
		switch {
		case strings.Contains(low, "srx"):
			id.Type = "firewall"
		case strings.Contains(low, "switch") || strings.Contains(low, "ex2") || strings.Contains(low, "ex3") || strings.Contains(low, "ex4") || strings.Contains(low, "qfx"):
			id.Type = "switch"
		case strings.Contains(low, "router") || strings.Contains(low, "mx"):
			id.Type = "router"
		}
	}
	return id
}

func juniperTypeFromModel(model string) string {
	low := strings.ToLower(model)
	switch {
	case strings.HasPrefix(low, "srx"):
		return "firewall"
	case strings.HasPrefix(low, "ex") || strings.HasPrefix(low, "qfx"):
		return "switch"
	case strings.HasPrefix(low, "mx") || strings.HasPrefix(low, "acx") || strings.HasPrefix(low, "ptx"):
		return "router"
	}
	return ""
}

func mikrotikFromDescr(low, descr string) DeviceIdentity {
	id := DeviceIdentity{Vendor: "MikroTik", Source: "snmp"}
	if m := mikrotikModel.FindString(descr); m != "" {
		id.Model = m
	}
	model := strings.ToLower(id.Model)
	switch {
	case strings.Contains(low, "crs") || strings.Contains(low, "css") || strings.HasPrefix(model, "crs") || strings.HasPrefix(model, "css"):
		id.Type = "switch"
	case strings.Contains(low, "routeros") || strings.Contains(low, "router") || strings.HasPrefix(model, "rb") || strings.HasPrefix(model, "ccr") || strings.HasPrefix(model, "hap"):
		id.Type = "router"
	}
	return id
}

func ubiquitiFromDescr(low, descr string) DeviceIdentity {
	id := DeviceIdentity{Vendor: "Ubiquiti", Source: "snmp"}
	if m := ubiquitiModel.FindString(descr); m != "" {
		id.Model = m
	}
	switch {
	case strings.Contains(low, "unifi ap") || strings.Contains(low, "uap-") || strings.HasPrefix(strings.ToLower(id.Model), "uap"):
		id.Type = "access-point"
	case strings.Contains(low, "unifi switch") || strings.Contains(low, "usw-") || strings.HasPrefix(strings.ToLower(id.Model), "usw"):
		id.Type = "switch"
	case strings.Contains(low, "edgerouter") || strings.Contains(low, "dream machine") || strings.Contains(low, "udm"):
		id.Type = "router"
	}
	return id
}

func synologyFromDescr(descr string) DeviceIdentity {
	id := DeviceIdentity{Vendor: "Synology", Source: "snmp"}
	low := strings.ToLower(descr)
	if strings.Contains(low, "synology") || strings.Contains(low, "diskstation") || strings.Contains(low, "rackstation") || strings.Contains(low, "dsm") {
		id.Type = "nas"
	}
	if m := synologyModel.FindString(descr); m != "" {
		id.Model = m
		id.Type = "nas"
	}
	return id
}

func qnapFromDescr(descr string) DeviceIdentity {
	id := DeviceIdentity{Vendor: "QNAP", Source: "snmp"}
	if strings.Contains(strings.ToLower(descr), "qnap") {
		id.Type = "nas"
	}
	if m := qnapModel.FindString(descr); m != "" {
		id.Model = m
		id.Type = "nas"
	}
	return id
}

func apcFromDescr(low, descr string) DeviceIdentity {
	id := DeviceIdentity{Vendor: "APC", Source: "snmp"}
	if strings.Contains(low, "ups") || strings.Contains(low, "smart-ups") {
		id.Type = "ups"
	}
	if m := apcModel.FindString(descr); m != "" {
		id.Model = m
		id.Type = "ups"
	} else if strings.Contains(low, "smart-ups") {
		id.Model = "Smart-UPS"
		id.Type = "ups"
	}
	return id
}

func arubaFromDescr(low, descr string) DeviceIdentity {
	id := DeviceIdentity{Vendor: "Aruba", Source: "snmp"}
	if strings.Contains(low, "switch") || strings.Contains(low, "arubaos-switch") {
		id.Type = "switch"
	}
	if m := arubaModel.FindString(descr); m != "" {
		id.Model = m
		if id.Type == "" {
			id.Type = "switch"
		}
	}
	return id
}

func hpFromDescr(low, descr string) DeviceIdentity {
	id := DeviceIdentity{Vendor: "HP", Source: "snmp"}
	if strings.Contains(low, "switch") || strings.Contains(low, "procurve") {
		id.Type = "switch"
	}
	if m := hpModel.FindString(descr); m != "" {
		id.Model = m
		if id.Type == "" && strings.Contains(low, "switch") {
			id.Type = "switch"
		}
	}
	return id
}

func netgearFromDescr(low, descr string) DeviceIdentity {
	id := DeviceIdentity{Vendor: "Netgear", Source: "snmp"}
	if strings.Contains(low, "switch") || netgearModel.MatchString(descr) {
		id.Type = "switch"
	}
	if m := netgearModel.FindString(descr); m != "" {
		id.Model = m
	}
	return id
}

func fortinetFromDescr(descr string) DeviceIdentity {
	id := DeviceIdentity{Vendor: "Fortinet", Source: "snmp"}
	low := strings.ToLower(descr)
	if strings.Contains(low, "fortinet") || strings.Contains(low, "fortigate") {
		id.Type = "firewall"
	}
	if m := fortinetModel.FindString(descr); m != "" {
		id.Model = m
		id.Type = "firewall"
	}
	return id
}

func paloAltoFromDescr(descr string) DeviceIdentity {
	id := DeviceIdentity{Vendor: "Palo Alto", Source: "snmp"}
	if strings.Contains(strings.ToLower(descr), "palo alto") {
		id.Type = "firewall"
	}
	if m := paloAltoModel.FindString(descr); m != "" {
		id.Model = m
		id.Type = "firewall"
	}
	return id
}

func serverIsPVE(server string) bool {
	low := strings.ToLower(strings.TrimSpace(server))
	return low == "pve" || strings.HasPrefix(low, "pve-") || strings.Contains(low, "pve-api-daemon")
}

var (
	ciscoModel       = regexp.MustCompile(`(?i)\b((?:WS-)?C[0-9]{4}[A-Z0-9+-]*|ASA[0-9]{3,4}[A-Z0-9-]*|ISR[0-9]{4}[A-Z0-9-]*|N[579]K-[A-Z0-9-]+|FPR[0-9]{4}[A-Z0-9-]*)\b`)
	ciscoSwitchModel = regexp.MustCompile(`(?i)\b(?:WS-)?C[0-9]{4}`)
	juniperModel     = regexp.MustCompile(`(?i)\b((?:ex|qfx|mx|srx|acx|ptx)[0-9][a-z0-9-]*)\b`)
	mikrotikModel    = regexp.MustCompile(`(?i)\b((?:RB|CCR|CRS|CSS|hAP|cAP|wAP|LHG|SXT)[A-Za-z0-9+-]*)\b`)
	ubiquitiModel    = regexp.MustCompile(`(?i)\b((?:UAP|USW|UDM|ER)-?[A-Za-z0-9+-]+)\b`)
	synologyModel    = regexp.MustCompile(`(?i)\b((?:DS|RS|FS|SA)[0-9]{2,4}[A-Za-z0-9]*\+?)`)
	qnapModel        = regexp.MustCompile(`(?i)\b(TS-[A-Za-z0-9-]+)\b`)
	apcModel         = regexp.MustCompile(`(?i)\b((?:Smart-UPS|SMX|SMT|SRT)[A-Za-z0-9-]*)\b`)
	arubaModel       = regexp.MustCompile(`(?i)\b((?:JL|JZ)[0-9]{3}[A-Z]|[0-9]{4}[A-Z](?:-[A-Za-z0-9+]+)?)\b`)
	hpModel          = regexp.MustCompile(`(?i)\b(J[0-9]{4}A|[0-9]{4}-[0-9A-Za-z+-]+)\b`)
	netgearModel     = regexp.MustCompile(`(?i)\b((?:GS|XS|MS|GC)[0-9]{3,4}[A-Z0-9]*)\b`)
	fortinetModel    = regexp.MustCompile(`(?i)\b(FortiGate-[A-Za-z0-9-]+)\b`)
	paloAltoModel    = regexp.MustCompile(`(?i)\b(PA-[0-9]{3,4}[A-Z0-9-]*)\b`)
	dsmTitle         = regexp.MustCompile(`(?i)\bDSM\b`)
)
