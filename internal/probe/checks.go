// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package probe

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/seanmcadam/barnacle/internal/parse"
)

const (
	checkBudget = 2 * time.Second

	oidSysUpTime          = "1.3.6.1.2.1.1.3.0"
	oidHrSystemUptime     = "1.3.6.1.2.1.25.1.1.0"
	oidHrProcessorLoad1   = "1.3.6.1.2.1.25.3.3.1.2.1"
	oidLaLoad1            = "1.3.6.1.4.1.2021.10.1.3.1"
	oidMemTotalReal       = "1.3.6.1.4.1.2021.4.5.0"
	oidMemAvailReal       = "1.3.6.1.4.1.2021.4.6.0"
	oidEntPhysicalModel   = "1.3.6.1.2.1.47.1.1.1.1.13.1"
	oidEntPhysicalSerial  = "1.3.6.1.2.1.47.1.1.1.1.11.1"
	oidEntPhysicalSoftRev = "1.3.6.1.2.1.47.1.1.1.1.10.1"

	oidCiscoCPU5min     = "1.3.6.1.4.1.9.9.109.1.1.1.1.8.1"
	oidCiscoMemPoolUsed = "1.3.6.1.4.1.9.9.48.1.1.1.5.1"
	oidCiscoMemPoolFree = "1.3.6.1.4.1.9.9.48.1.1.1.6.1"

	oidMikrotikFirmware = "1.3.6.1.4.1.14988.1.1.4.4.0"
	oidMikrotikSerial   = "1.3.6.1.4.1.14988.1.1.7.3.0"
	oidMikrotikTemp     = "1.3.6.1.4.1.14988.1.1.3.10.0"

	oidSynoStatus  = "1.3.6.1.4.1.6574.1.1.0"
	oidSynoTemp    = "1.3.6.1.4.1.6574.1.2.0"
	oidSynoModel   = "1.3.6.1.4.1.6574.1.5.1.0"
	oidSynoSerial  = "1.3.6.1.4.1.6574.1.5.2.0"
	oidSynoVersion = "1.3.6.1.4.1.6574.1.5.3.0"

	oidAPCModel     = "1.3.6.1.4.1.318.1.1.1.1.1.1.0"
	oidAPCSerial    = "1.3.6.1.4.1.318.1.1.1.1.2.3.0"
	oidAPCBattery   = "1.3.6.1.4.1.318.1.1.1.2.1.1.0"
	oidAPCCapacity  = "1.3.6.1.4.1.318.1.1.1.2.2.1.0"
	oidAPCRuntime   = "1.3.6.1.4.1.318.1.1.1.2.2.3.0"
	oidAPCOutStatus = "1.3.6.1.4.1.318.1.1.1.4.1.1.0"
)

type snmpOID struct {
	oid  string
	name string
	kind string // ticks, uint, text, load, apc-battery, syno-status
}

// deviceChecks runs family-specific read-only probes after
// identification. An unidentified device runs none. A failed or timed
// out check is recorded on that check and never drops general results.
func (r *Report) deviceChecks(ctx context.Context, opt Options, facts SNMPFacts, snmpOK bool, hits []httpHit, starlinkOK bool) {
	families := checkFamilies(r.Identity, starlinkOK && starlinkScanHost(opt))
	if len(families) == 0 {
		return
	}
	cache := starlinkCache{}
	for _, family := range families {
		switch family {
		case "starlink":
			r.DeviceChecks = append(r.DeviceChecks, r.starlinkCheck(ctx, opt, &cache))
		case "linux", "freebsd":
			if snmpOK {
				r.DeviceChecks = append(r.DeviceChecks, snmpFamilyCheck(ctx, opt, facts, family, linuxOIDs()))
			}
		case "cisco":
			if snmpOK {
				r.DeviceChecks = append(r.DeviceChecks, snmpFamilyCheck(ctx, opt, facts, family, ciscoOIDs()))
			}
		case "mikrotik":
			if snmpOK {
				r.DeviceChecks = append(r.DeviceChecks, snmpFamilyCheck(ctx, opt, facts, family, mikrotikOIDs()))
			}
		case "ubiquiti":
			if snmpOK {
				r.DeviceChecks = append(r.DeviceChecks, snmpFamilyCheck(ctx, opt, facts, family, ubiquitiOIDs()))
			}
			r.DeviceChecks = append(r.DeviceChecks, webFamilyCheck(ctx, opt, family, hits, ubiquitiPaths(opt.Host, hits)))
		case "synology":
			if snmpOK {
				r.DeviceChecks = append(r.DeviceChecks, snmpFamilyCheck(ctx, opt, facts, family, synologyOIDs()))
			}
			r.DeviceChecks = append(r.DeviceChecks, webFamilyCheck(ctx, opt, family, hits, synologyPaths(opt.Host, hits)))
		case "apc":
			if snmpOK {
				r.DeviceChecks = append(r.DeviceChecks, snmpFamilyCheck(ctx, opt, facts, family, apcOIDs()))
			}
		case "pfsense", "opnsense":
			if snmpOK {
				r.DeviceChecks = append(r.DeviceChecks, snmpFamilyCheck(ctx, opt, facts, family, linuxOIDs()))
			}
			r.DeviceChecks = append(r.DeviceChecks, webFamilyCheck(ctx, opt, family, hits, nil))
		case "proxmox":
			if snmpOK {
				r.DeviceChecks = append(r.DeviceChecks, snmpFamilyCheck(ctx, opt, facts, "linux", linuxOIDs()))
			}
			r.DeviceChecks = append(r.DeviceChecks, proxmoxCheck(ctx, opt, hits))
		case "pihole":
			r.DeviceChecks = append(r.DeviceChecks, piholeCheck(ctx, opt, hits))
		case "snmp":
			if snmpOK {
				r.DeviceChecks = append(r.DeviceChecks, snmpFamilyCheck(ctx, opt, facts, family, genericOIDs()))
			}
		}
	}
	r.DeviceChecks = compactChecks(r.DeviceChecks)
	if n := len(r.DeviceChecks); n > 0 {
		r.step("device-checks", strconv.Itoa(n), nil)
	}
}

func compactChecks(in []DeviceCheck) []DeviceCheck {
	out := in[:0]
	for _, check := range in {
		if check.Name == "" {
			continue
		}
		out = append(out, check)
	}
	return out
}

func checkFamilies(id parse.DeviceIdentity, starlinkHost bool) []string {
	if starlinkHost || id.Vendor == "SpaceX" || id.Model == "Starlink" || id.Type == "satellite" {
		return []string{"starlink"}
	}
	if !id.Identified() {
		return nil
	}
	switch id.Vendor {
	case "Linux", "Net-SNMP", "Ubuntu", "Debian":
		return []string{"linux"}
	case "FreeBSD":
		return []string{"freebsd"}
	case "Cisco":
		return []string{"cisco"}
	case "MikroTik":
		return []string{"mikrotik"}
	case "Ubiquiti":
		return []string{"ubiquiti"}
	case "Synology":
		return []string{"synology"}
	case "APC":
		return []string{"apc"}
	case "Netgate":
		return []string{"pfsense"}
	case "OPNsense":
		return []string{"opnsense"}
	case "Proxmox":
		return []string{"proxmox"}
	case "Pi-hole":
		return []string{"pihole"}
	default:
		return []string{"snmp"}
	}
}

type starlinkCache struct {
	addr   string
	status StarlinkStatus
	err    error
	done   bool
}

func (r *Report) starlinkCheck(ctx context.Context, opt Options, cache *starlinkCache) DeviceCheck {
	check := DeviceCheck{Name: "dish-status", Family: "starlink"}
	addr := starlinkCheckAddr(opt)
	if cache.done && cache.addr == addr {
		return starlinkCheckFrom(check, cache.status, cache.err)
	}
	cctx, cancel := checkContext(ctx)
	defer cancel()
	if err := cctx.Err(); err != nil {
		return timedCheck(check, err)
	}
	status, err := opt.Transport.StarlinkStatus(cctx, addr)
	cache.addr, cache.status, cache.err, cache.done = addr, status, err, true
	return starlinkCheckFrom(check, status, err)
}

func starlinkCheckFrom(check DeviceCheck, status StarlinkStatus, err error) DeviceCheck {
	if err != nil {
		return failCheck(check, err)
	}
	if status.SoftwareVersion != "" {
		check.Facts = append(check.Facts, DeviceFact{Name: "software", Value: status.SoftwareVersion})
	}
	if status.HardwareVersion != "" {
		check.Facts = append(check.Facts, DeviceFact{Name: "hardware", Value: status.HardwareVersion})
	}
	if status.State != "" {
		check.Facts = append(check.Facts, DeviceFact{Name: "state", Value: status.State})
	}
	if status.UptimeS > 0 {
		check.Facts = append(check.Facts, DeviceFact{Name: "uptime", Value: (time.Duration(status.UptimeS) * time.Second).String()})
	}
	check.Facts = append(check.Facts,
		DeviceFact{Name: "obstructed", Value: strconv.FormatBool(status.CurrentlyObstructed)},
		DeviceFact{Name: "fractionObstructed", Value: formatFloat(status.FractionObstructed)},
	)
	if status.PopPingLatencyMs > 0 {
		check.Facts = append(check.Facts, DeviceFact{Name: "popPingMs", Value: formatFloat(status.PopPingLatencyMs)})
	}
	if status.PopPingDropRate > 0 {
		check.Facts = append(check.Facts, DeviceFact{Name: "popPingDrop", Value: formatFloat(status.PopPingDropRate)})
	}
	if len(check.Facts) == 0 {
		check.Status = "unsupported"
		check.Detail = "dish status returned no fields"
		return check
	}
	check.OK = true
	check.Status = "ok"
	check.Detail = starlinkDetail(status)
	return check
}

func starlinkDetail(status StarlinkStatus) string {
	var parts []string
	if status.SoftwareVersion != "" {
		parts = append(parts, "software "+status.SoftwareVersion)
	}
	if status.HardwareVersion != "" {
		parts = append(parts, "hardware "+status.HardwareVersion)
	}
	if status.State != "" {
		parts = append(parts, "state "+status.State)
	}
	if status.CurrentlyObstructed {
		parts = append(parts, "obstructed")
	} else {
		parts = append(parts, "not obstructed")
	}
	return strings.Join(parts, ", ")
}

func starlinkCheckAddr(opt Options) string {
	if starlinkScanHost(opt) {
		if opt.StarlinkAddr != "" {
			return opt.StarlinkAddr
		}
		return StarlinkAddr
	}
	return net.JoinHostPort(opt.Host, "9200")
}

func snmpFamilyCheck(ctx context.Context, opt Options, facts SNMPFacts, family string, oids []snmpOID) DeviceCheck {
	check := DeviceCheck{Name: "snmp", Family: family}
	cctx, cancel := checkContext(ctx)
	defer cancel()
	if err := cctx.Err(); err != nil {
		return timedCheck(check, err)
	}
	want := make([]string, len(oids))
	for i, item := range oids {
		want[i] = item.oid
	}
	got, err := opt.Transport.SNMPGet(cctx, opt.Host, snmpCheckPort(facts), facts, want)
	if err != nil {
		return failCheck(check, err)
	}
	byOID := map[string]SNMPValue{}
	for _, v := range got {
		byOID[strings.TrimPrefix(v.OID, ".")] = v
	}
	var missing []string
	for _, item := range oids {
		v, ok := byOID[item.oid]
		if !ok || !v.OK {
			missing = append(missing, item.name)
			continue
		}
		value := formatSNMP(item, v)
		if value == "" {
			missing = append(missing, item.name)
			continue
		}
		check.Facts = append(check.Facts, DeviceFact{Name: item.name, Value: value})
	}
	if len(check.Facts) == 0 {
		check.Status = "unsupported"
		check.Detail = "no matching OIDs"
		if len(missing) > 0 {
			check.Detail = "unsupported " + strings.Join(missing, ", ")
		}
		return check
	}
	check.OK = true
	check.Status = "ok"
	check.Detail = factDetail(check.Facts)
	if len(missing) > 0 {
		check.Detail += "; unsupported " + strings.Join(missing, ", ")
	}
	return check
}

func snmpCheckPort(facts SNMPFacts) int {
	if facts.Port > 0 {
		return facts.Port
	}
	return 161
}

func webFamilyCheck(ctx context.Context, opt Options, family string, hits []httpHit, extra []string) DeviceCheck {
	check := DeviceCheck{Name: "web", Family: family}
	facts := observedHTTPFacts(hits)
	for _, rawURL := range extra {
		cctx, cancel := checkContext(ctx)
		if err := cctx.Err(); err != nil {
			cancel()
			if len(facts) == 0 {
				return timedCheck(check, err)
			}
			break
		}
		got, err := opt.Transport.HTTP(cctx, rawURL)
		cancel()
		if err != nil || got.Err != "" || got.Status == 0 {
			continue
		}
		if got.Status == 401 || got.Status == 403 {
			facts = append(facts, DeviceFact{Name: "api", Value: "auth required"})
			continue
		}
		if got.Status >= 200 && got.Status < 300 {
			facts = append(facts, DeviceFact{Name: "endpoint", Value: rawURL + " status " + strconv.Itoa(got.Status)})
			if summary := jsonSummary(got.Body); summary != "" {
				facts = append(facts, DeviceFact{Name: "api", Value: summary})
			}
		}
	}
	if len(facts) == 0 {
		return DeviceCheck{}
	}
	check.OK = true
	check.Status = "ok"
	check.Facts = facts
	check.Detail = factDetail(facts)
	return check
}

func proxmoxCheck(ctx context.Context, opt Options, hits []httpHit) DeviceCheck {
	check := DeviceCheck{Name: "pve-api", Family: "proxmox"}
	facts := observedHTTPFacts(hits)
	rawURL := firstHTTPURL(hits, 8006, "/api2/json/version")
	if rawURL == "" {
		rawURL = httpURL("https", opt.Host, 8006, "/api2/json/version")
	}
	cctx, cancel := checkContext(ctx)
	defer cancel()
	if err := cctx.Err(); err != nil {
		if len(facts) == 0 {
			return timedCheck(check, err)
		}
	} else {
		got, err := opt.Transport.HTTP(cctx, rawURL)
		switch {
		case err != nil || got.Err != "":
			if len(facts) == 0 {
				if err == nil {
					err = errors.New(got.Err)
				}
				return failCheck(check, err)
			}
		case got.Status == 401 || got.Status == 403:
			facts = append(facts, DeviceFact{Name: "api", Value: "auth required"})
		case got.Status >= 200 && got.Status < 300:
			if version := proxmoxVersion(got.Body); version != "" {
				facts = append(facts, DeviceFact{Name: "version", Value: version})
			} else {
				facts = append(facts, DeviceFact{Name: "api", Value: "status " + strconv.Itoa(got.Status)})
			}
		}
	}
	if len(facts) == 0 {
		check.Status = "unsupported"
		check.Detail = "no proxmox http facts"
		return check
	}
	check.OK = true
	check.Status = "ok"
	check.Facts = facts
	check.Detail = factDetail(facts)
	return check
}

func piholeCheck(ctx context.Context, opt Options, hits []httpHit) DeviceCheck {
	check := DeviceCheck{Name: "pihole-api", Family: "pihole"}
	facts := observedHTTPFacts(hits)
	rawURL := firstHTTPURL(hits, 80, "/admin/api.php")
	if rawURL == "" {
		rawURL = httpURL("http", opt.Host, 80, "/admin/api.php")
	}
	cctx, cancel := checkContext(ctx)
	defer cancel()
	if err := cctx.Err(); err == nil {
		got, httpErr := opt.Transport.HTTP(cctx, rawURL)
		if httpErr == nil && got.Err == "" && got.Status >= 200 && got.Status < 300 {
			if summary := piholeSummary(got.Body); summary != "" {
				facts = append(facts, DeviceFact{Name: "summary", Value: summary})
			}
		}
	} else if len(facts) == 0 {
		return timedCheck(check, err)
	}
	if len(facts) == 0 {
		check.Status = "unsupported"
		check.Detail = "no pi-hole http facts"
		return check
	}
	check.OK = true
	check.Status = "ok"
	check.Facts = facts
	check.Detail = factDetail(facts)
	return check
}

func observedHTTPFacts(hits []httpHit) []DeviceFact {
	var facts []DeviceFact
	for _, hit := range hits {
		if !httpOK(hit.facts, hit.err) {
			continue
		}
		prefix := hit.name
		if hit.facts.Status > 0 {
			facts = append(facts, DeviceFact{Name: prefix + "Status", Value: strconv.Itoa(hit.facts.Status)})
		}
		if hit.facts.Server != "" {
			facts = append(facts, DeviceFact{Name: prefix + "Server", Value: hit.facts.Server})
		}
		if hit.facts.Title != "" {
			facts = append(facts, DeviceFact{Name: prefix + "Title", Value: hit.facts.Title})
		}
		if hit.facts.CertOK {
			facts = append(facts, DeviceFact{Name: prefix + "CertDays", Value: fmt.Sprintf("%.0f", hit.facts.CertDays)})
		}
	}
	return facts
}

func firstHTTPURL(hits []httpHit, port int, path string) string {
	for _, hit := range hits {
		if hit.port == port && hit.url != "" {
			return replaceURLPath(hit.url, path)
		}
	}
	for _, hit := range hits {
		if hit.url != "" && strings.HasPrefix(hit.url, "http") {
			return replaceURLPath(hit.url, path)
		}
	}
	return ""
}

func replaceURLPath(rawURL, path string) string {
	scheme, rest, ok := strings.Cut(rawURL, "://")
	if !ok {
		return rawURL
	}
	host, _, _ := strings.Cut(rest, "/")
	return scheme + "://" + host + path
}

func synologyPaths(host string, hits []httpHit) []string {
	if u := firstHTTPURL(hits, 5000, "/webapi/query.cgi?api=SYNO.API.Info&version=1&method=query&query=SYNO.DSM.Info"); u != "" {
		return []string{u}
	}
	return []string{httpURL("http", host, 5000, "/webapi/query.cgi?api=SYNO.API.Info&version=1&method=query&query=SYNO.DSM.Info")}
}

func ubiquitiPaths(host string, hits []httpHit) []string {
	_ = host
	_ = hits
	return nil
}

func proxmoxVersion(body string) string {
	var payload struct {
		Data struct {
			Version string `json:"version"`
			Release string `json:"release"`
		} `json:"data"`
	}
	if err := json.Unmarshal([]byte(body), &payload); err != nil {
		return ""
	}
	if payload.Data.Version == "" {
		return ""
	}
	if payload.Data.Release != "" {
		return payload.Data.Version + "-" + payload.Data.Release
	}
	return payload.Data.Version
}

func piholeSummary(body string) string {
	var payload map[string]any
	if err := json.Unmarshal([]byte(body), &payload); err != nil {
		return ""
	}
	var parts []string
	for _, key := range []string{"status", "domains_being_blocked", "dns_queries_today", "ads_blocked_today"} {
		if v, ok := payload[key]; ok {
			parts = append(parts, key+" "+fmt.Sprint(v))
		}
	}
	return strings.Join(parts, ", ")
}

func jsonSummary(body string) string {
	body = strings.TrimSpace(body)
	if body == "" || (body[0] != '{' && body[0] != '[') {
		return ""
	}
	var payload map[string]any
	if err := json.Unmarshal([]byte(body), &payload); err != nil {
		return ""
	}
	if success, ok := payload["success"]; ok {
		return "success " + fmt.Sprint(success)
	}
	return ""
}

func linuxOIDs() []snmpOID {
	return []snmpOID{
		{oid: oidHrSystemUptime, name: "hrSystemUptime", kind: "ticks"},
		{oid: oidSysUpTime, name: "sysUpTime", kind: "ticks"},
		{oid: oidHrProcessorLoad1, name: "hrProcessorLoad", kind: "uint"},
		{oid: oidLaLoad1, name: "laLoad", kind: "text"},
		{oid: oidMemTotalReal, name: "memTotalReal", kind: "uint"},
		{oid: oidMemAvailReal, name: "memAvailReal", kind: "uint"},
	}
}

func ciscoOIDs() []snmpOID {
	return []snmpOID{
		{oid: oidSysUpTime, name: "sysUpTime", kind: "ticks"},
		{oid: oidCiscoCPU5min, name: "cpu5min", kind: "uint"},
		{oid: oidCiscoMemPoolUsed, name: "memUsed", kind: "uint"},
		{oid: oidCiscoMemPoolFree, name: "memFree", kind: "uint"},
		{oid: oidEntPhysicalModel, name: "model", kind: "text"},
		{oid: oidEntPhysicalSerial, name: "serial", kind: "text"},
		{oid: oidEntPhysicalSoftRev, name: "firmware", kind: "text"},
	}
}

func mikrotikOIDs() []snmpOID {
	return []snmpOID{
		{oid: oidHrSystemUptime, name: "hrSystemUptime", kind: "ticks"},
		{oid: oidSysUpTime, name: "sysUpTime", kind: "ticks"},
		{oid: oidHrProcessorLoad1, name: "hrProcessorLoad", kind: "uint"},
		{oid: oidMikrotikFirmware, name: "firmware", kind: "text"},
		{oid: oidMikrotikSerial, name: "serial", kind: "text"},
		{oid: oidMikrotikTemp, name: "temperature", kind: "uint"},
	}
}

func ubiquitiOIDs() []snmpOID {
	return []snmpOID{
		{oid: oidHrSystemUptime, name: "hrSystemUptime", kind: "ticks"},
		{oid: oidSysUpTime, name: "sysUpTime", kind: "ticks"},
		{oid: oidHrProcessorLoad1, name: "hrProcessorLoad", kind: "uint"},
		{oid: oidEntPhysicalModel, name: "model", kind: "text"},
		{oid: oidEntPhysicalSerial, name: "serial", kind: "text"},
		{oid: oidEntPhysicalSoftRev, name: "firmware", kind: "text"},
	}
}

func synologyOIDs() []snmpOID {
	return []snmpOID{
		{oid: oidHrSystemUptime, name: "hrSystemUptime", kind: "ticks"},
		{oid: oidSysUpTime, name: "sysUpTime", kind: "ticks"},
		{oid: oidSynoStatus, name: "systemStatus", kind: "syno-status"},
		{oid: oidSynoTemp, name: "temperature", kind: "uint"},
		{oid: oidSynoModel, name: "model", kind: "text"},
		{oid: oidSynoSerial, name: "serial", kind: "text"},
		{oid: oidSynoVersion, name: "firmware", kind: "text"},
	}
}

func apcOIDs() []snmpOID {
	return []snmpOID{
		{oid: oidAPCModel, name: "model", kind: "text"},
		{oid: oidAPCSerial, name: "serial", kind: "text"},
		{oid: oidAPCBattery, name: "batteryStatus", kind: "apc-battery"},
		{oid: oidAPCCapacity, name: "batteryCapacity", kind: "uint"},
		{oid: oidAPCRuntime, name: "runtimeRemaining", kind: "ticks"},
		{oid: oidAPCOutStatus, name: "outputStatus", kind: "uint"},
	}
}

func genericOIDs() []snmpOID {
	return []snmpOID{
		{oid: oidSysUpTime, name: "sysUpTime", kind: "ticks"},
		{oid: oidHrSystemUptime, name: "hrSystemUptime", kind: "ticks"},
		{oid: oidHrProcessorLoad1, name: "hrProcessorLoad", kind: "uint"},
		{oid: oidEntPhysicalModel, name: "model", kind: "text"},
		{oid: oidEntPhysicalSerial, name: "serial", kind: "text"},
		{oid: oidEntPhysicalSoftRev, name: "firmware", kind: "text"},
	}
}

func formatSNMP(item snmpOID, v SNMPValue) string {
	switch item.kind {
	case "ticks":
		if v.IsText {
			return v.Text
		}
		return (time.Duration(v.Uint) * 10 * time.Millisecond).String()
	case "text":
		if v.Text != "" {
			return v.Text
		}
		if v.OK && !v.IsText {
			return strconv.FormatUint(v.Uint, 10)
		}
		return ""
	case "apc-battery":
		switch v.Uint {
		case 1:
			return "unknown"
		case 2:
			return "normal"
		case 3:
			return "low"
		default:
			return strconv.FormatUint(v.Uint, 10)
		}
	case "syno-status":
		switch v.Uint {
		case 1:
			return "normal"
		case 2:
			return "failed"
		default:
			return strconv.FormatUint(v.Uint, 10)
		}
	default:
		if v.IsText && v.Text != "" {
			return v.Text
		}
		return strconv.FormatUint(v.Uint, 10)
	}
}

func factDetail(facts []DeviceFact) string {
	parts := make([]string, 0, len(facts))
	for _, fact := range facts {
		parts = append(parts, fact.Name+" "+fact.Value)
	}
	return strings.Join(parts, ", ")
}

func formatFloat(v float64) string {
	return strconv.FormatFloat(v, 'f', -1, 64)
}

func checkContext(ctx context.Context) (context.Context, context.CancelFunc) {
	timeout := checkBudget
	if deadline, ok := ctx.Deadline(); ok {
		if remain := time.Until(deadline); remain < timeout {
			timeout = remain
		}
	}
	if timeout <= 0 {
		return context.WithTimeout(ctx, time.Millisecond)
	}
	return context.WithTimeout(ctx, timeout)
}

func failCheck(check DeviceCheck, err error) DeviceCheck {
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return timedCheck(check, err)
	}
	check.Status = "error"
	check.Err = err.Error()
	check.Detail = "check failed"
	return check
}

func timedCheck(check DeviceCheck, err error) DeviceCheck {
	check.Status = "timeout"
	if err != nil {
		check.Err = err.Error()
	}
	check.Detail = "check timed out"
	return check
}
