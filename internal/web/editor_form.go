// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package web

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/model"
	"golang.org/x/crypto/bcrypt"
)

func applyGeneral(cfg *config.Config, v url.Values) error {
	cfg.Timezone = strings.TrimSpace(v.Get("timezone"))
	if clock := strings.TrimSpace(v.Get("clock")); clock != "" {
		cfg.Clock = clock
	}
	if listen := strings.TrimSpace(v.Get("listen")); listen != "" {
		cfg.Listen = listen
	}
	cfg.StoragePath = strings.TrimSpace(v.Get("storagePath"))
	if interval := strings.TrimSpace(v.Get("interval")); interval != "" {
		cfg.Interval = interval
	}
	if metrics := strings.TrimSpace(v.Get("retentionMetrics")); metrics != "" {
		cfg.Retention.Metrics = metrics
	}
	if events := strings.TrimSpace(v.Get("retentionEvents")); events != "" {
		cfg.Retention.Events = events
	}
	if notifier := strings.TrimSpace(v.Get("notifier")); notifier != "" {
		cfg.Notifier = notifier
	}
	if renderer := strings.TrimSpace(v.Get("graphRenderer")); renderer != "" {
		cfg.GraphRenderer = renderer
	}
	cfg.Grafana.URL = strings.TrimSpace(v.Get("grafanaUrl"))
	if org := strings.TrimSpace(v.Get("grafanaOrg")); org != "" {
		n, err := parseFormInt("grafana.orgId", org)
		if err != nil {
			return err
		}
		cfg.Grafana.OrgID = n
	}
	if uid := strings.TrimSpace(v.Get("grafanaDashboard")); uid != "" {
		cfg.Grafana.DashboardUID = uid
	}
	cfg.Grafana.AllowEmbedding = flagOn(v.Get("grafanaEmbed"))
	if raw := strings.TrimSpace(v.Get("pingCount")); raw != "" {
		n, err := parseFormInt("ping count", raw)
		if err != nil {
			return err
		}
		cfg.Ping.Count = n
	}
	if period := strings.TrimSpace(v.Get("pingPeriod")); period != "" {
		cfg.Ping.Period = period
	}
	if timeout := strings.TrimSpace(v.Get("pingTimeout")); timeout != "" {
		cfg.Ping.Timeout = timeout
	}
	cfg.SecureCookies = flagOn(v.Get("secureCookies"))
	cfg.Probe.AllowCIDRs = splitList(v.Get("probeAllowCidrs"))
	return prepareConfig(cfg)
}

func applyAuth(cfg *config.Config, v url.Values) error {
	mode := strings.TrimSpace(v.Get("mode"))
	if mode == "" {
		mode = config.AuthNone
	}
	names := v["user"]
	passwords := v["password"]
	hashes := v["hash"]
	drop := map[string]bool{}
	for _, name := range v["delete"] {
		drop[name] = true
	}
	users := make([]config.User, 0, len(names))
	for i, name := range names {
		name = strings.TrimSpace(name)
		if name == "" || drop[name] {
			continue
		}
		hash := ""
		if i < len(hashes) {
			hash = hashes[i]
		}
		pass := ""
		if i < len(passwords) {
			pass = passwords[i]
		}
		if pass != "" {
			if err := validUIPassword(pass); err != nil {
				return err
			}
			sum, err := bcrypt.GenerateFromPassword([]byte(pass), bcrypt.DefaultCost)
			if err != nil {
				return err
			}
			hash = string(sum)
		}
		users = append(users, config.User{Name: name, PasswordHash: hash})
	}
	cfg.Auth.Mode = mode
	cfg.Auth.Users = users
	return prepareConfig(cfg)
}

func applyHost(cfg *config.Config, v url.Values) error {
	cfg.Host.Enabled = flagOn(v.Get("enabled"))
	if proc := strings.TrimSpace(v.Get("proc")); proc != "" {
		cfg.Host.Proc = proc
	}
	if sys := strings.TrimSpace(v.Get("sys")); sys != "" {
		cfg.Host.Sys = sys
	}
	// An omitted disks field leaves the stored list. A present field replaces
	// it, including an empty field, which clears the list. Nil would be
	// filled back to "/" when the config is prepared.
	if formHas(v, "disks") {
		cfg.Host.Disks = splitList(v.Get("disks"))
	}
	cfg.Host.SkipNet = flagOn(v.Get("skipNet"))
	return prepareConfig(cfg)
}

func splitList(raw string) []string {
	out := []string{}
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}

func applySyslog(cfg *config.Config, v url.Values) error {
	cfg.Syslog.Enabled = boolPtr(flagOn(v.Get("enabled")))
	if udp := strings.TrimSpace(v.Get("udp")); udp != "" {
		cfg.Syslog.UDP = udp
	}
	if tcp := strings.TrimSpace(v.Get("tcp")); tcp != "" {
		cfg.Syslog.TCP = tcp
	}
	return prepareConfig(cfg)
}

func applyTraps(cfg *config.Config, v url.Values) error {
	prev := cfg.Traps
	cfg.Traps.Enabled = boolPtr(flagOn(v.Get("enabled")))
	if listen := strings.TrimSpace(v.Get("listen")); listen != "" {
		cfg.Traps.Listen = listen
	}
	cfg.Traps.Community = v.Get("community")
	cfg.Traps.User = strings.TrimSpace(v.Get("user"))
	cfg.Traps.AuthProtocol = strings.TrimSpace(v.Get("authProtocol"))
	cfg.Traps.AuthPass = v.Get("authPass")
	cfg.Traps.PrivProtocol = strings.TrimSpace(v.Get("privProtocol"))
	cfg.Traps.PrivPass = v.Get("privPass")
	cfg.Traps.EngineID = strings.TrimSpace(v.Get("engineId"))
	if cfg.Traps.Community == "" {
		cfg.Traps.Community = prev.Community
	}
	if cfg.Traps.AuthPass == "" {
		cfg.Traps.AuthPass = prev.AuthPass
	}
	if cfg.Traps.PrivPass == "" {
		cfg.Traps.PrivPass = prev.PrivPass
	}
	return prepareConfig(cfg)
}

func applyRule(cfg *config.Config, v url.Values) error {
	rule := config.Rule{
		Name:    strings.TrimSpace(v.Get("name")),
		Host:    strings.TrimSpace(v.Get("host")),
		OID:     strings.TrimSpace(v.Get("oid")),
		Message: strings.TrimSpace(v.Get("message")),
	}
	if raw := strings.TrimSpace(v.Get("severity")); raw != "" {
		n, err := parseFormInt("rule severity", raw)
		if err != nil {
			return err
		}
		rule.Severity = &n
	}
	if raw := strings.TrimSpace(v.Get("facility")); raw != "" {
		n, err := parseFormInt("rule facility", raw)
		if err != nil {
			return err
		}
		rule.Facility = &n
	}
	replaced := false
	for i := range cfg.Rules {
		if cfg.Rules[i].Name == rule.Name {
			cfg.Rules[i] = rule
			replaced = true
			break
		}
	}
	if !replaced {
		cfg.Rules = append(cfg.Rules, rule)
	}
	return prepareConfig(cfg)
}

func deleteRule(cfg *config.Config, name string) error {
	next := cfg.Rules[:0]
	for _, rule := range cfg.Rules {
		if rule.Name != name {
			next = append(next, rule)
		}
	}
	cfg.Rules = next
	return prepareConfig(cfg)
}

func applyStarlink(cfg *config.Config, v url.Values) error {
	dish := config.StarlinkDish{
		Name:            strings.TrimSpace(v.Get("name")),
		Address:         strings.TrimSpace(v.Get("address")),
		SourceIP:        strings.TrimSpace(v.Get("sourceIp")),
		Display:         strings.TrimSpace(v.Get("display")),
		Timeout:         strings.TrimSpace(v.Get("timeout")),
		StatusInterval:  strings.TrimSpace(v.Get("statusInterval")),
		HistoryInterval: strings.TrimSpace(v.Get("historyInterval")),
		MapInterval:     strings.TrimSpace(v.Get("mapInterval")),
	}
	down, err := optInt(v.Get("downAfter"))
	if err != nil {
		return err
	}
	up, err := optInt(v.Get("upAfter"))
	if err != nil {
		return err
	}
	if down > 0 {
		dish.DownAfter = down
	}
	if up > 0 {
		dish.UpAfter = up
	}
	orig := strings.TrimSpace(v.Get("orig_name"))
	if orig != "" {
		if findStarlink(cfg, orig) == nil {
			return fmt.Errorf("no starlink dish named %q", orig)
		}
		if dish.Name != orig && findStarlink(cfg, dish.Name) != nil {
			return fmt.Errorf("a target named %q already exists", dish.Name)
		}
		if dish.Name != orig && nameTaken(cfg, dish.Name) {
			return fmt.Errorf("a target named %q already exists", dish.Name)
		}
		return replaceStarlink(cfg, orig, dish)
	}
	if nameTaken(cfg, dish.Name) && findStarlink(cfg, dish.Name) == nil {
		return fmt.Errorf("a target named %q already exists", dish.Name)
	}
	return upsertStarlink(cfg, dish)
}

func deleteStarlink(cfg *config.Config, name string) error {
	next := cfg.Starlink[:0]
	for _, dish := range cfg.Starlink {
		if dish.Name != name {
			next = append(next, dish)
		}
	}
	cfg.Starlink = next
	return prepareConfig(cfg)
}

func findStarlink(cfg *config.Config, name string) *config.StarlinkDish {
	for i := range cfg.Starlink {
		if cfg.Starlink[i].Name == name {
			return &cfg.Starlink[i]
		}
	}
	return nil
}

func upsertStarlink(cfg *config.Config, dish config.StarlinkDish) error {
	for i := range cfg.Starlink {
		if cfg.Starlink[i].Name == dish.Name {
			cfg.Starlink[i] = dish
			return prepareConfig(cfg)
		}
	}
	cfg.Starlink = append(cfg.Starlink, dish)
	return prepareConfig(cfg)
}

func replaceStarlink(cfg *config.Config, orig string, dish config.StarlinkDish) error {
	for i := range cfg.Starlink {
		if cfg.Starlink[i].Name == orig {
			cfg.Starlink[i] = dish
			return prepareConfig(cfg)
		}
	}
	return fmt.Errorf("no starlink dish named %q", orig)
}

func nameTaken(cfg *config.Config, name string) bool {
	for _, target := range cfg.Targets {
		if target.ScheduleName() == name {
			return true
		}
	}
	for _, check := range cfg.Checks() {
		if check.Name == name {
			return true
		}
	}
	for _, dish := range cfg.Starlink {
		if dish.Name == name {
			return true
		}
	}
	return cfg.Host.Enabled && name == config.HostName
}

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

func applyCheck(cfg *config.Config, v url.Values) error {
	name := strings.TrimSpace(v.Get("name"))
	orig := strings.TrimSpace(v.Get("orig_name"))
	if orig == "" {
		orig = name
	}
	check := config.Check{Name: name}
	if prev, ok := findCheck(cfg, orig); ok {
		check = prev
		check.Name = name
	}
	kind := strings.TrimSpace(v.Get("kind"))
	if _, exists := findCheck(cfg, orig); exists && formHas(v, "kind") && kind != check.Kind {
		// Drop fields that belong only to the previous kind. A DNS check
		// cannot keep a URL, and an HTTP check cannot keep a query.
		clearCheckKind(&check, check.Kind)
	}
	if err := patchCheck(&check, v); err != nil {
		return err
	}
	if orig != "" && orig != name {
		if _, taken := findCheck(cfg, name); taken {
			return fmt.Errorf("a target named %q already exists", name)
		}
		if err := renameCheck(cfg, orig, check); err != nil {
			return err
		}
		return prepareConfig(cfg)
	}
	cfg.SetCheck(check)
	return prepareConfig(cfg)
}

func renameCheck(cfg *config.Config, orig string, check config.Check) error {
	for i := range cfg.Targets {
		for j := range cfg.Targets[i].Checks {
			if cfg.Targets[i].Checks[j].Name != orig {
				continue
			}
			cfg.Targets[i].Checks[j] = check
			return nil
		}
	}
	return fmt.Errorf("no check named %q", orig)
}

func findCheck(cfg *config.Config, name string) (config.Check, bool) {
	for _, target := range cfg.Targets {
		for _, check := range target.Checks {
			if check.Name == name {
				return check, true
			}
		}
	}
	return config.Check{}, false
}

// patchCheck writes the fields that this submission includes.
// A missing key keeps the value already on check, so an edit does not
// zero timeout, down/up, certDays, redirects, or any other input the
// form did not send. A present key is applied, and an empty text field
// clears that text. Blank numbers and blank optional pairs are left as
// they are, because an empty timeout or cert pair is not a stored value.
func patchCheck(check *config.Check, v url.Values) error {
	if formHas(v, "kind") {
		check.Kind = strings.TrimSpace(v.Get("kind"))
	}
	if formHas(v, "display") {
		check.Display = strings.TrimSpace(v.Get("display"))
	}
	if formHas(v, "liveness") {
		check.Liveness = flagOn(v.Get("liveness"))
	}
	if formHas(v, "server") {
		check.Server = strings.TrimSpace(v.Get("server"))
	}
	if formHas(v, "query") {
		check.Query = strings.TrimSpace(v.Get("query"))
	}
	if formHas(v, "type") {
		check.Type = strings.TrimSpace(v.Get("type"))
	}
	if formHas(v, "expected") {
		check.Expected = strings.TrimSpace(v.Get("expected"))
	}
	if formHas(v, "url") {
		check.URL = strings.TrimSpace(v.Get("url"))
	}
	if formHas(v, "method") {
		check.Method = strings.TrimSpace(v.Get("method"))
	}
	if formHas(v, "follow") {
		check.FollowRedirects = flagOn(v.Get("follow"))
	}
	if formHas(v, "skipVerify") {
		check.SkipVerify = flagOn(v.Get("skipVerify"))
	}
	if formHas(v, "downAfter") {
		down, err := optInt(v.Get("downAfter"))
		if err != nil {
			return err
		}
		if down > 0 {
			check.DownAfter = down
		}
	}
	if formHas(v, "upAfter") {
		up, err := optInt(v.Get("upAfter"))
		if err != nil {
			return err
		}
		if up > 0 {
			check.UpAfter = up
		}
	}
	if formHas(v, "timeout") {
		if timeout := strings.TrimSpace(v.Get("timeout")); timeout != "" {
			check.Timeout = timeout
		}
	}
	if formHas(v, "status") {
		if raw := strings.TrimSpace(v.Get("status")); raw != "" {
			var codes []int
			for _, part := range strings.Split(raw, ",") {
				n, err := parseFormInt("status", strings.TrimSpace(part))
				if err != nil {
					return err
				}
				codes = append(codes, n)
			}
			check.Status = codes
		}
	}
	if formHas(v, "matchKind") {
		if kind := strings.TrimSpace(v.Get("matchKind")); kind != "" {
			check.Match = &config.Match{Kind: kind, Expr: v.Get("matchExpr")}
		}
	}
	if formHas(v, "slowWarn") || formHas(v, "slowCritical") {
		slow, err := pair(v, "slow")
		if err != nil {
			return err
		}
		if slow != nil {
			check.Slow = slow
		}
	}
	if formHas(v, "certWarn") || formHas(v, "certCritical") {
		warn, crit, ok, err := certPair(v)
		if err != nil {
			return err
		}
		if ok {
			check.CertDays = &config.CertDays{Warn: warn, Critical: crit}
		}
	}
	return nil
}

func clearCheckKind(check *config.Check, kind string) {
	switch kind {
	case config.KindHTTP:
		check.URL = ""
		check.Method = ""
		check.Status = nil
		check.FollowRedirects = false
		check.Match = nil
		check.SkipVerify = false
		check.Slow = nil
		check.CertDays = nil
	case config.KindDNS:
		check.Server = ""
		check.Query = ""
		check.Type = ""
		check.Expected = ""
	}
}

func formHas(v url.Values, key string) bool {
	_, ok := v[key]
	return ok
}

func containsName(values []string, name string) bool {
	for _, value := range values {
		if strings.TrimSpace(value) == name {
			return true
		}
	}
	return false
}

func deleteCheck(cfg *config.Config, name string) error {
	name = strings.TrimSpace(name)
	var owner *config.Target
	for i := range cfg.Targets {
		for _, item := range cfg.Targets[i].Checks {
			if item.Name == name {
				copied := cfg.Targets[i]
				owner = &copied
			}
		}
	}
	if owner == nil {
		return fmt.Errorf("no check named %q", name)
	}
	idle := !owner.Pinged() && owner.SNMP == nil && owner.SSH == nil && len(owner.Checks) == 1
	if idle {
		if err := guardTargetRemoval(*cfg, *owner); err != nil {
			return err
		}
	}
	cfg.RemoveCheck(name)
	return prepareConfig(cfg)
}

func applyHomeGraphs(cfg *config.Config, v url.Values) error {
	raw := strings.TrimSpace(v.Get("homeGraphs"))
	if raw == "" {
		cfg.HomeGraphs = nil
		return prepareConfig(cfg)
	}
	var graphs config.HomeGraphs
	if err := json.Unmarshal([]byte(raw), &graphs); err != nil {
		return fmt.Errorf("config: homeGraphs: %w", err)
	}
	cfg.HomeGraphs = &graphs
	return prepareConfig(cfg)
}

// prepareConfig validates cfg and stores the prepared copy.
// Validate and Marshal do not modify the value they are given. The form
// is the document about to be saved, so its defaults are written back.
func prepareConfig(cfg *config.Config) error {
	data, err := config.Marshal(*cfg)
	if err != nil {
		return err
	}
	next, err := config.Unmarshal(data)
	if err != nil {
		return err
	}
	*cfg = next
	return nil
}

func boolPtr(v bool) *bool { return &v }

func optInt(raw string) (int, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0, nil
	}
	return parseFormInt("integer", raw)
}

func parseFormInt(what, raw string) (int, error) {
	n, err := strconv.Atoi(raw)
	if err != nil {
		return 0, fmt.Errorf("config: %s %q", what, raw)
	}
	if n < 0 {
		return 0, fmt.Errorf("config: %s %d is negative", what, n)
	}
	return n, nil
}

func pair(v url.Values, prefix string) (*config.Threshold, error) {
	warn := strings.TrimSpace(v.Get(prefix + "Warn"))
	crit := strings.TrimSpace(v.Get(prefix + "Critical"))
	if warn == "" && crit == "" {
		return nil, nil
	}
	w, err := strconv.ParseFloat(warn, 64)
	if err != nil {
		return nil, fmt.Errorf("config: %s warn", prefix)
	}
	c, err := strconv.ParseFloat(crit, 64)
	if err != nil {
		return nil, fmt.Errorf("config: %s critical", prefix)
	}
	return &config.Threshold{Warn: w, Critical: c}, nil
}

func pairIndexed(v url.Values, prefix string, index int) (*config.Threshold, error) {
	warns := v[prefix+"Warn"]
	crits := v[prefix+"Critical"]
	if index >= len(warns) && index >= len(crits) {
		return nil, nil
	}
	warn, crit := "", ""
	if index < len(warns) {
		warn = strings.TrimSpace(warns[index])
	}
	if index < len(crits) {
		crit = strings.TrimSpace(crits[index])
	}
	if warn == "" && crit == "" {
		return nil, nil
	}
	w, err := strconv.ParseFloat(warn, 64)
	if err != nil {
		return nil, fmt.Errorf("config: %s warn", prefix)
	}
	c, err := strconv.ParseFloat(crit, 64)
	if err != nil {
		return nil, fmt.Errorf("config: %s critical", prefix)
	}
	return &config.Threshold{Warn: w, Critical: c}, nil
}

func certPair(v url.Values) (float64, float64, bool, error) {
	warn := strings.TrimSpace(v.Get("certWarn"))
	crit := strings.TrimSpace(v.Get("certCritical"))
	if warn == "" && crit == "" {
		return 0, 0, false, nil
	}
	w, err := strconv.ParseFloat(warn, 64)
	if err != nil {
		return 0, 0, false, fmt.Errorf("config: certDays warn")
	}
	c, err := strconv.ParseFloat(crit, 64)
	if err != nil {
		return 0, 0, false, fmt.Errorf("config: certDays critical")
	}
	return w, c, true, nil
}

func canonicalAddressIP(address string) (string, error) {
	return model.CanonicalIP(strings.TrimSpace(address))
}

func guardTargetChange(cfg config.Config, prev config.Target, next *config.Target) error {
	if next == nil {
		return guardTargetRemoval(cfg, prev)
	}
	oldIP, oldOK := canonicalIP(prev.Address)
	newIP, newOK := canonicalIP(next.Address)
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
	if ip, ok := canonicalIP(prev.Address); ok {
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
		parent, ok := canonicalIP(target.DependsOn)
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
	got, ok := canonicalIP(target.Address)
	return ok && got == want
}

func canonicalIP(address string) (string, bool) {
	ip, err := model.CanonicalIP(strings.TrimSpace(address))
	if err != nil {
		return "", false
	}
	return ip, true
}
