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
	"net/url"
	"strings"

	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/model"
	"github.com/seanmcadam/barnacle/internal/netutil"
)

func applyTarget(cfg *config.Config, v url.Values) error {
	target, err := targetFromForm(v)
	if err != nil {
		return err
	}
	orig := strings.TrimSpace(v.Get("orig_name"))
	stored := target.ScheduleName()
	if orig != "" {
		stored = orig
		if findTarget(cfg, orig) == nil {
			return fmt.Errorf("no target named %q", orig)
		}
		if target.ScheduleName() != orig && findTarget(cfg, target.ScheduleName()) != nil {
			return fmt.Errorf("a target named %q already exists", target.ScheduleName())
		}
	}
	target.UplinkMetrics = finishUplinkStored(cfg, target, stored)
	keepMonitorSections(&target, cfg, v)
	if orig != "" {
		if prev := findTarget(cfg, orig); prev != nil {
			if err := guardTargetChange(*cfg, *prev, &target); err != nil {
				return err
			}
		}
		return replaceTarget(cfg, orig, target)
	}
	return upsertTarget(cfg, target)
}

func targetFromForm(v url.Values) (config.Target, error) {
	target := config.Target{
		Name:      strings.TrimSpace(v.Get("name")),
		Address:   strings.TrimSpace(v.Get("address")),
		DependsOn: strings.TrimSpace(v.Get("dependsOn")),
	}
	if formHas(v, "pingSet") {
		on := flagOn(v.Get("ping"))
		if !on {
			target.Ping = boolPtr(false)
		}
	}
	if formHas(v, "disabledSet") {
		target.Disabled = flagOn(v.Get("disabled"))
	}
	if formHas(v, "homeGraphsSet") {
		if !flagOn(v.Get("homeUplink")) {
			target.HomeUplink = boolPtr(false)
		}
		if !flagOn(v.Get("homeBandwidth")) {
			target.HomeBandwidth = boolPtr(false)
		}
	}
	if display := strings.TrimSpace(v.Get("display")); display != "" {
		target.Display = display
	}
	down, err := optInt(v.Get("downAfter"))
	if err != nil {
		return config.Target{}, err
	}
	up, err := optInt(v.Get("upAfter"))
	if err != nil {
		return config.Target{}, err
	}
	if down > 0 {
		target.DownAfter = down
	}
	if up > 0 {
		target.UpAfter = up
	}
	if failAfter, err := optInt(v.Get("collectFailAfter")); err != nil {
		return config.Target{}, err
	} else if failAfter > 0 {
		target.CollectFailAfter = failAfter
	}
	target.Latency, err = pair(v, "latency")
	if err != nil {
		return config.Target{}, err
	}
	target.Loss, err = pair(v, "loss")
	if err != nil {
		return config.Target{}, err
	}
	target.Unreachable, err = pair(v, "unreachable")
	if err != nil {
		return config.Target{}, err
	}
	target.UplinkMetrics = pickedUplink(v)
	if formSNMP(v) {
		snmp, err := snmpFromForm(v)
		if err != nil {
			return config.Target{}, err
		}
		target.SNMP = snmp
	}
	if formSSH(v) {
		sshCfg := &config.SSH{
			User:    strings.TrimSpace(v.Get("sshUser")),
			KeyID:   strings.TrimSpace(v.Get("keyId")),
			Profile: strings.TrimSpace(v.Get("profile")),
			HostKey: strings.TrimSpace(v.Get("hostKey")),
			From:    strings.TrimSpace(v.Get("from")),
			WarnAck: flagOn(v.Get("warnAck")),
		}
		if port, err := optInt(v.Get("sshPort")); err != nil {
			return config.Target{}, err
		} else if port > 0 {
			sshCfg.Port = port
		}
		if timeout := strings.TrimSpace(v.Get("sshTimeout")); timeout != "" {
			sshCfg.Timeout = timeout
		}
		if _, ok := v["sshBanner"]; ok && !flagOn(v.Get("sshBanner")) {
			off := false
			sshCfg.Banner = &off
		}
		if timeout := strings.TrimSpace(v.Get("sshBannerTimeout")); timeout != "" {
			sshCfg.BannerTimeout = timeout
		}
		if sshCfg.HostKey == "" && strings.TrimSpace(v.Get("orig_name")) == "" {
			return config.Target{}, errors.New("run preflight before saving an SSH monitor")
		}
		if flagOn(v.Get("smart")) {
			smart := &config.SMART{Enabled: true}
			if interval := strings.TrimSpace(v.Get("smartInterval")); interval != "" {
				smart.Interval = interval
			}
			smart.Temperature, err = pair(v, "temperature")
			if err != nil {
				return config.Target{}, err
			}
			sshCfg.SMART = smart
		}
		target.SSH = sshCfg
	}
	return target, nil
}

func snmpFromForm(v url.Values) (*config.SNMP, error) {
	snmp := &config.SNMP{
		Version:      strings.TrimSpace(v.Get("snmpVersion")),
		Community:    v.Get("community"),
		User:         strings.TrimSpace(v.Get("snmpUser")),
		AuthProtocol: strings.TrimSpace(v.Get("authProtocol")),
		AuthPass:     v.Get("authPass"),
		PrivProtocol: strings.TrimSpace(v.Get("privProtocol")),
		PrivPass:     v.Get("privPass"),
	}
	if port, err := optInt(v.Get("snmpPort")); err != nil {
		return nil, err
	} else if port > 0 {
		snmp.Port = port
	}
	if timeout := strings.TrimSpace(v.Get("snmpTimeout")); timeout != "" {
		snmp.Timeout = timeout
	}
	if retries, err := optInt(v.Get("snmpRetries")); err != nil {
		return nil, err
	} else if retries > 0 {
		snmp.Retries = retries
	}
	shared := append([]string(nil), v["ifaceMetric"]...)
	for i, name := range v["iface"] {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		metrics := append([]string(nil), shared...)
		if formHas(v, "ifaceIn") || formHas(v, "ifaceOut") {
			metrics = nil
			if containsName(v["ifaceIn"], name) {
				metrics = append(metrics, config.IfaceIn)
			}
			if containsName(v["ifaceOut"], name) {
				metrics = append(metrics, config.IfaceOut)
			}
		}
		iface := config.Interface{Name: name, Metrics: metrics}
		if i < len(v["ifaceLabel"]) {
			iface.Label = strings.TrimSpace(v["ifaceLabel"][i])
		}
		if i < len(v["ifaceIndex"]) {
			n, err := optInt(v["ifaceIndex"][i])
			if err != nil {
				return nil, err
			}
			iface.Index = n
		}
		bw, err := pairIndexed(v, "bandwidth", i)
		if err != nil {
			return nil, err
		}
		errs, err := pairIndexed(v, "errors", i)
		if err != nil {
			return nil, err
		}
		iface.Bandwidth = bw
		iface.Errors = errs
		snmp.Interfaces = append(snmp.Interfaces, iface)
	}
	return snmp, nil
}

// uplinkOrder is the editor checkbox order. Values are the config constants.
var uplinkOrder = []string{config.UplinkMin, config.UplinkAvg, config.UplinkMax, config.UplinkLoss}

// pickedUplink keeps the known metrics in uplinkOrder. Anything else is dropped.
func pickedUplink(v url.Values) []string {
	on := make(map[string]struct{}, len(v["uplink"]))
	for _, metric := range v["uplink"] {
		on[strings.TrimSpace(metric)] = struct{}{}
	}
	out := make([]string, 0, len(uplinkOrder))
	for _, metric := range uplinkOrder {
		if _, ok := on[metric]; ok {
			out = append(out, metric)
		}
	}
	return out
}

// finishUplink applies the form choice.
// Graph with nothing checked saves avg and loss. Status keeps metrics
// already stored for that target when nothing is checked. They are drawn
// on the uplink graph only when Display is graph.
func finishUplink(cfg *config.Config, target config.Target) []string {
	return finishUplinkStored(cfg, target, target.Name)
}

func finishUplinkStored(cfg *config.Config, target config.Target, stored string) []string {
	if target.Display == config.DisplayGraph {
		if len(target.UplinkMetrics) == 0 {
			return []string{config.UplinkAvg, config.UplinkLoss}
		}
		return target.UplinkMetrics
	}
	if len(target.UplinkMetrics) > 0 {
		return target.UplinkMetrics
	}
	if prev := findTarget(cfg, stored); prev != nil {
		return copyUplink(prev.UplinkMetrics)
	}
	return []string{}
}

func copyUplink(metrics []string) []string {
	if len(metrics) == 0 {
		return []string{}
	}
	return append([]string(nil), metrics...)
}

func findTarget(cfg *config.Config, name string) *config.Target {
	for i := range cfg.Targets {
		if cfg.Targets[i].ScheduleName() == name {
			return &cfg.Targets[i]
		}
	}
	return nil
}

// keepMonitorSections leaves sections the target form did not edit.
// SNMP and SSH are replaced only when that section is enabled, so editing
// uplink metrics does not drop them. Nested checks always stay on the entry.
func keepMonitorSections(dst *config.Target, cfg *config.Config, v url.Values) {
	name := dst.ScheduleName()
	if orig := strings.TrimSpace(v.Get("orig_name")); orig != "" {
		name = orig
	}
	prev := findTarget(cfg, name)
	if prev == nil {
		return
	}
	if !formHas(v, "dependsOn") {
		dst.DependsOn = prev.DependsOn
	}
	if !formHas(v, "pingSet") {
		dst.Ping = prev.Ping
	}
	if !formHas(v, "disabledSet") {
		dst.Disabled = prev.Disabled
	}
	if !formHas(v, "homeGraphsSet") {
		dst.HomeUplink = prev.HomeUplink
		dst.HomeBandwidth = prev.HomeBandwidth
	}
	dst.Checks = append([]config.Check(nil), prev.Checks...)
	if dst.Unreachable == nil && !formHas(v, "unreachableWarn") && !formHas(v, "unreachableCritical") {
		dst.Unreachable = prev.Unreachable
	}
	if !formSNMP(v) {
		dst.SNMP = prev.SNMP
	} else if dst.SNMP != nil && prev.SNMP != nil {
		keepSNMPSecrets(dst.SNMP, prev.SNMP, v)
	}
	if !formSSH(v) {
		dst.SSH = prev.SSH
	} else if dst.SSH != nil && prev.SSH != nil {
		keepSSHFields(dst.SSH, prev.SSH, v)
	}
}

func keepSNMPSecrets(dst, prev *config.SNMP, v url.Values) {
	if dst.Community == "" {
		dst.Community = prev.Community
	}
	if dst.AuthPass == "" {
		dst.AuthPass = prev.AuthPass
	}
	if dst.PrivPass == "" {
		dst.PrivPass = prev.PrivPass
	}
	if dst.Timeout == "" {
		dst.Timeout = prev.Timeout
	}
	if dst.Retries == 0 {
		dst.Retries = prev.Retries
	}
	if dst.Port == 0 {
		dst.Port = prev.Port
	}
	if dst.Version == "" {
		dst.Version = prev.Version
	}
	prevByName := map[string]config.Interface{}
	for _, iface := range prev.Interfaces {
		prevByName[iface.Name] = iface
	}
	for i := range dst.Interfaces {
		old, ok := prevByName[dst.Interfaces[i].Name]
		if !ok {
			continue
		}
		if len(dst.Interfaces[i].Metrics) == 0 && !formHas(v, "ifaceMetric") && !formHas(v, "ifaceIn") && !formHas(v, "ifaceOut") {
			dst.Interfaces[i].Metrics = append([]string(nil), old.Metrics...)
		}
		if dst.Interfaces[i].Index == 0 {
			dst.Interfaces[i].Index = old.Index
		}
		if dst.Interfaces[i].Bandwidth == nil && !formHas(v, "bandwidthWarn") {
			dst.Interfaces[i].Bandwidth = old.Bandwidth
		}
		if dst.Interfaces[i].Errors == nil && !formHas(v, "errorsWarn") {
			dst.Interfaces[i].Errors = old.Errors
		}
		if dst.Interfaces[i].Label == "" && !formHas(v, "ifaceLabel") {
			dst.Interfaces[i].Label = old.Label
		}
	}
}

func keepSSHFields(dst, prev *config.SSH, v url.Values) {
	if dst.Timeout == "" {
		dst.Timeout = prev.Timeout
	}
	if dst.Port == 0 {
		dst.Port = prev.Port
	}
	if dst.HostKey == "" {
		dst.HostKey = prev.HostKey
	}
	if dst.SMART == nil && prev.SMART != nil && !formHas(v, "smart") {
		dst.SMART = prev.SMART
	}
	if dst.SMART != nil && prev.SMART != nil && dst.SMART.Temperature == nil && !formHas(v, "temperatureWarn") {
		dst.SMART.Temperature = prev.SMART.Temperature
	}
	if dst.SMART != nil && dst.SMART.Interval == "" && prev.SMART != nil {
		dst.SMART.Interval = prev.SMART.Interval
	}
}

func formSNMP(v url.Values) bool {
	if formHas(v, "snmpSet") {
		return flagOn(v.Get("snmp"))
	}
	return flagOn(v.Get("snmp")) || strings.TrimSpace(v.Get("snmpVersion")) != ""
}

func formSSH(v url.Values) bool {
	if formHas(v, "sshSet") {
		return flagOn(v.Get("ssh"))
	}
	return flagOn(v.Get("ssh")) || strings.TrimSpace(v.Get("sshUser")) != ""
}

func upsertTarget(cfg *config.Config, target config.Target) error {
	if target.SSH != nil && target.SSH.HostKey == "" {
		return errors.New("run preflight before saving an SSH monitor")
	}
	for i := range cfg.Targets {
		if cfg.Targets[i].ScheduleName() != target.ScheduleName() {
			continue
		}
		if target.Checks == nil {
			target.Checks = cfg.Targets[i].Checks
		}
		cfg.Targets[i] = target
		return prepareConfig(cfg)
	}
	cfg.Targets = append(cfg.Targets, target)
	return prepareConfig(cfg)
}

// replaceTarget writes target over the entry named orig. The posted name
// may differ, so a rename stays in place instead of appending a second
// target. Historical samples stay under the old name.
func replaceTarget(cfg *config.Config, orig string, target config.Target) error {
	if target.SSH != nil && target.SSH.HostKey == "" {
		return errors.New("run preflight before saving an SSH monitor")
	}
	for i := range cfg.Targets {
		if cfg.Targets[i].ScheduleName() != orig {
			continue
		}
		if target.Checks == nil {
			target.Checks = cfg.Targets[i].Checks
		}
		cfg.Targets[i] = target
		return prepareConfig(cfg)
	}
	return fmt.Errorf("no target named %q", orig)
}

func deleteTarget(cfg *config.Config, name string) error {
	name = strings.TrimSpace(name)
	prev := findTarget(cfg, name)
	if prev == nil {
		return fmt.Errorf("no target named %q", name)
	}
	if err := guardTargetRemoval(*cfg, *prev); err != nil {
		return err
	}
	next := make([]config.Target, 0, len(cfg.Targets))
	for _, target := range cfg.Targets {
		if target.ScheduleName() == name {
			continue
		}
		next = append(next, target)
	}
	cfg.Targets = next
	return prepareConfig(cfg)
}

func canonicalAddressIP(address string) (string, error) {
	return netutil.Canonical(address)
}

func guardTargetChange(cfg config.Config, prev config.Target, next *config.Target) error {
	if next == nil {
		return guardTargetRemoval(cfg, prev)
	}
	oldIP, oldOK := netutil.CanonicalOK(prev.Address)
	newIP, newOK := netutil.CanonicalOK(next.Address)
	nameChanged := prev.ScheduleName() != next.ScheduleName()
	addrChanged := strings.TrimSpace(prev.Address) != strings.TrimSpace(next.Address)
	pingOff := prev.Pinged() && !next.Pinged()
	if !nameChanged && !addrChanged && !pingOff {
		return nil
	}
	if (addrChanged || pingOff) && oldOK {
		if refs := dependRefs(cfg, prev.ScheduleName(), oldIP); len(refs) > 0 {
			return fmt.Errorf("cannot change %s: %s depend on %s", prev.ScheduleName(), strings.Join(refs, ", "), oldIP)
		}
	}
	if nameChanged || addrChanged {
		if refs := homeGraphRefs(cfg, prev); len(refs) > 0 && !stillReferenced(cfg, prev, *next, refs) {
			return fmt.Errorf("cannot change %s: homeGraphs still references %s", prev.ScheduleName(), strings.Join(refs, ", "))
		}
	}
	_ = newIP
	_ = newOK
	return nil
}

func guardTargetRemoval(cfg config.Config, prev config.Target) error {
	if ip, ok := netutil.CanonicalOK(prev.Address); ok {
		if refs := dependRefs(cfg, prev.ScheduleName(), ip); len(refs) > 0 {
			return fmt.Errorf("cannot delete %s: %s depend on %s", prev.ScheduleName(), strings.Join(refs, ", "), ip)
		}
	}
	if refs := homeGraphRefs(cfg, prev); len(refs) > 0 {
		return fmt.Errorf("cannot delete %s: homeGraphs still references %s", prev.ScheduleName(), strings.Join(refs, ", "))
	}
	return nil
}

func dependRefs(cfg config.Config, self, ip string) []string {
	var refs []string
	for _, target := range cfg.Targets {
		if target.ScheduleName() == self {
			continue
		}
		parent, ok := netutil.CanonicalOK(target.DependsOn)
		if ok && parent == ip {
			refs = append(refs, target.ScheduleName())
		}
	}
	return refs
}

func homeGraphRefs(cfg config.Config, target config.Target) []string {
	if cfg.HomeGraphs == nil {
		return nil
	}
	var refs []string
	for _, group := range cfg.HomeGraphs.Groups {
		for _, graph := range group.Graphs {
			for _, series := range graph.Series {
				if seriesMatches(target, series.Target) {
					label := group.ID + "/" + graph.Title + " " + series.Target
					refs = append(refs, label)
				}
			}
		}
	}
	return refs
}

func stillReferenced(cfg config.Config, prev, next config.Target, refs []string) bool {
	_ = refs
	if cfg.HomeGraphs == nil {
		return true
	}
	for _, group := range cfg.HomeGraphs.Groups {
		for _, graph := range group.Graphs {
			for _, series := range graph.Series {
				if seriesMatches(prev, series.Target) && !seriesMatches(next, series.Target) {
					return false
				}
			}
		}
	}
	return true
}

func seriesMatches(target config.Target, ref string) bool {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return false
	}
	if target.ScheduleName() == ref || target.Name == ref || strings.TrimSpace(target.Address) == ref {
		return true
	}
	want, err := model.CanonicalIP(ref)
	if err != nil {
		return false
	}
	got, ok := netutil.CanonicalOK(target.Address)
	return ok && got == want
}
