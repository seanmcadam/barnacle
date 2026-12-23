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
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/keystore"
)

const maxUpload = 1 << 20

type configView struct {
	Title          string
	Error          string
	Notice         string
	Restart        []string
	CSRF           string
	Warning        string
	SyslogOn       bool
	TrapsOn        bool
	Config         config.Config
	History        []config.Revision
	Named          []string
	Keys           []string
	Targets        []targetRow
	Form           targetForm
	StarlinkForm   starlinkForm
	HomeGraphsJSON string
	Section        string
	Sections       []configNavItem
	HomePick       homeGraphsPick
}

type starlinkForm struct {
	Name            string
	OrigName        string
	Address         string
	SourceIP        string
	Display         string
	DownAfter       string
	UpAfter         string
	Timeout         string
	StatusInterval  string
	HistoryInterval string
	MapInterval     string
}

// targetForm is the add-or-replace form for one address. Uplink follows
// config.UplinkMin, UplinkAvg, UplinkMax, and UplinkLoss.
type targetForm struct {
	Name                string
	OrigName            string
	Address             string
	DependsOn           string
	Display             string
	DownAfter           string
	UpAfter             string
	LatencyWarn         string
	LatencyCritical     string
	LossWarn            string
	LossCritical        string
	UnreachableWarn     string
	UnreachableCritical string
	Uplink              []boxView
	Ping                bool
	Disabled            bool
	Parents             []parentOption
	SNMPOn              bool
	SNMPVersion         string
	Community           string
	CommunitySet        bool
	SNMPPort            string
	SNMPUser            string
	AuthProtocol        string
	PrivProtocol        string
	SNMPTimeout         string
	SNMPRetries         string
	Interfaces          []ifaceForm
	ScanIfaces          []scanIfaceRow
	ScanHref            string
	SSHOn               bool
	SSHUser             string
	SSHPort             string
	KeyID               string
	Profile             string
	HostKey             string
	From                string
	SSHTimeout          string
	WarnAck             bool
	SMART               bool
	SmartInterval       string
	TempWarn            string
	TempCritical        string
	Checks              []config.Check
	CheckForm           checkForm
}

type parentOption struct {
	Value string
	Label string
	On    bool
}

type ifaceForm struct {
	Name        string
	Index       string
	In          bool
	Out         bool
	BWWarn      string
	BWCritical  string
	ErrWarn     string
	ErrCritical string
}

type checkForm struct {
	OrigName     string
	Name         string
	Kind         string
	Server       string
	Query        string
	Type         string
	Expected     string
	URL          string
	Method       string
	Status       string
	Display      string
	Timeout      string
	DownAfter    string
	UpAfter      string
	Liveness     bool
	Follow       bool
	SkipVerify   bool
	MatchKind    string
	MatchExpr    string
	SlowWarn     string
	SlowCritical string
	CertWarn     string
	CertCritical string
}

// targetRow is one address on the config page. Key is the schedule name,
// which is the address when the entry has no name.
type targetRow struct {
	Key       string
	EditQuery string
	Label     string
	Address   string
	Display   string
	DependsOn string
	Pinged    bool
	Disabled  bool
	Uplink    []string
	Checks    []config.Check
}

type saveBody struct {
	OK        bool     `json:"ok"`
	Error     string   `json:"error,omitempty"`
	Restart   []string `json:"restart,omitempty"`
	Revisions []string `json:"revisions,omitempty"`
}

func (s *Server) configPage(w http.ResponseWriter, r *http.Request) {
	s.render(w, "config", s.configView(w, r, "", nil))
}

func (s *Server) configView(w http.ResponseWriter, r *http.Request, errText string, note *ApplyResult) configView {
	cfg := s.config()
	view := configView{
		Title:    "Config",
		Error:    errText,
		CSRF:     s.csrfToken(w, r),
		SyslogOn: cfg.Syslog.On(),
		TrapsOn:  cfg.Traps.On(),
		Config:   cfg,
	}
	if cfg.HasInlinePrivateKey() {
		view.Warning = "This config contains an inline private key. A download can log in as that key."
	}
	if note != nil {
		view.Restart = note.Restart
		if errText == "" {
			view.Notice = "Saved."
		}
	}
	if revs, err := config.ListHistory(s.path); err == nil {
		view.History = revs
	}
	if dir := s.namedDir(); dir != "" {
		if names, err := config.ListNamed(dir); err == nil {
			view.Named = names
		}
	}
	for _, key := range cfg.KeyStore.Keys {
		view.Keys = append(view.Keys, key.ID)
	}
	view.Targets = targetRows(cfg)
	view.Form = targetFormFrom(cfg, strings.TrimSpace(r.URL.Query().Get("edit")), strings.TrimSpace(r.URL.Query().Get("check")))
	s.fillScanIfaces(&view.Form)
	view.StarlinkForm = starlinkFormFrom(cfg, strings.TrimSpace(r.URL.Query().Get("starlink")))
	view.HomeGraphsJSON = homeGraphsJSON(cfg.HomeGraphs)
	view.Section = configSectionFromRequest(r)
	view.Sections = configNavItems(view.Section)
	if view.Section == configSectionHomeGraphs {
		view.HomePick = homeGraphsPickFrom(cfg, r)
	}
	if flash := s.readConfigFlash(w, r); flash.Notice != "" || len(flash.Restart) > 0 {
		if flash.Notice != "" && view.Notice == "" && view.Error == "" {
			view.Notice = flash.Notice
		}
		if len(view.Restart) == 0 {
			view.Restart = flash.Restart
		}
	}
	return view
}

func starlinkFormFrom(cfg config.Config, name string) starlinkForm {
	form := starlinkForm{Address: config.DefaultStarlinkAddress, Display: config.DisplayStatus}
	if name == "" {
		return form
	}
	for _, dish := range cfg.Starlink {
		if dish.Name != name {
			continue
		}
		return starlinkForm{
			Name: dish.Name, OrigName: dish.Name, Address: dish.Address, SourceIP: dish.SourceIP,
			Display: dish.Display, DownAfter: strconv.Itoa(dish.DownAfter), UpAfter: strconv.Itoa(dish.UpAfter),
			Timeout: dish.Timeout, StatusInterval: dish.StatusInterval,
			HistoryInterval: dish.HistoryInterval, MapInterval: dish.MapInterval,
		}
	}
	return form
}

func targetRows(cfg config.Config) []targetRow {
	out := make([]targetRow, 0, len(cfg.Targets))
	for _, target := range cfg.Targets {
		key := target.ScheduleName()
		label := strings.TrimSpace(target.Name)
		if label == "" {
			label = target.Address
		}
		out = append(out, targetRow{
			Key: key, EditQuery: url.QueryEscape(key), Label: label,
			Address: target.Address, Display: target.Display, DependsOn: target.DependsOn,
			Pinged: target.Pinged(), Disabled: target.Disabled, Uplink: target.UplinkMetrics, Checks: target.Checks,
		})
	}
	return out
}

func targetFormFrom(cfg config.Config, name, checkName string) targetForm {
	form := targetForm{
		Uplink:     uplinkBoxes(nil),
		Ping:       true,
		Parents:    parentOptions(cfg, "", ""),
		Interfaces: []ifaceForm{{Name: "eth0"}},
		Profile:    config.ProfileLinux,
		CheckForm:  checkForm{Kind: config.KindDNS},
	}
	if name == "" {
		if checkName != "" {
			form.CheckForm = checkFormFrom(cfg, checkName)
		}
		return form
	}
	for _, target := range cfg.Targets {
		if target.ScheduleName() != name {
			continue
		}
		form.Name = target.Name
		form.OrigName = target.ScheduleName()
		form.Address = target.Address
		form.DependsOn = target.DependsOn
		form.Display = target.Display
		form.DownAfter = strconv.Itoa(target.DownAfter)
		form.UpAfter = strconv.Itoa(target.UpAfter)
		form.LatencyWarn, form.LatencyCritical = formatThreshold(target.Latency)
		form.LossWarn, form.LossCritical = formatThreshold(target.Loss)
		form.UnreachableWarn, form.UnreachableCritical = formatThreshold(target.Unreachable)
		form.Uplink = uplinkBoxes(target.UplinkMetrics)
		form.Ping = target.Pinged()
		form.Disabled = target.Disabled
		form.Parents = parentOptions(cfg, target.ScheduleName(), target.DependsOn)
		form.Checks = target.Checks
		form.CheckForm = checkForm{Kind: config.KindHTTP, Server: target.Address, URL: "https://" + target.Address + "/"}
		if target.SNMP != nil {
			form.SNMPOn = true
			form.SNMPVersion = target.SNMP.Version
			form.CommunitySet = target.SNMP.Community != ""
			form.SNMPPort = strconv.Itoa(target.SNMP.Port)
			form.SNMPUser = target.SNMP.User
			form.AuthProtocol = target.SNMP.AuthProtocol
			form.PrivProtocol = target.SNMP.PrivProtocol
			form.SNMPTimeout = target.SNMP.Timeout
			form.SNMPRetries = strconv.Itoa(target.SNMP.Retries)
			form.Interfaces = ifaceForms(target.SNMP.Interfaces)
		}
		if target.SSH != nil {
			form.SSHOn = true
			form.SSHUser = target.SSH.User
			form.SSHPort = strconv.Itoa(target.SSH.Port)
			form.KeyID = target.SSH.KeyID
			form.Profile = target.SSH.Profile
			form.HostKey = target.SSH.HostKey
			form.From = target.SSH.From
			form.SSHTimeout = target.SSH.Timeout
			form.WarnAck = target.SSH.WarnAck
			if target.SSH.SMART != nil {
				form.SMART = target.SSH.SMART.Enabled
				form.SmartInterval = target.SSH.SMART.Interval
				form.TempWarn, form.TempCritical = formatThreshold(target.SSH.SMART.Temperature)
			}
		}
		if checkName != "" {
			form.CheckForm = checkFormFrom(cfg, checkName)
		}
		return form
	}
	if checkName != "" {
		form.CheckForm = checkFormFrom(cfg, checkName)
	}
	return form
}

func ifaceForms(ifaces []config.Interface) []ifaceForm {
	out := make([]ifaceForm, 0, len(ifaces)+1)
	for _, iface := range ifaces {
		row := ifaceForm{Name: iface.Name}
		if iface.Index != 0 {
			row.Index = strconv.Itoa(iface.Index)
		}
		for _, metric := range iface.Metrics {
			if metric == config.IfaceIn {
				row.In = true
			}
			if metric == config.IfaceOut {
				row.Out = true
			}
		}
		row.BWWarn, row.BWCritical = formatThreshold(iface.Bandwidth)
		row.ErrWarn, row.ErrCritical = formatThreshold(iface.Errors)
		out = append(out, row)
	}
	out = append(out, ifaceForm{})
	return out
}

func checkFormFrom(cfg config.Config, name string) checkForm {
	form := checkForm{Kind: config.KindDNS}
	check, ok := findCheck(&cfg, name)
	if !ok {
		return form
	}
	form = checkForm{
		OrigName: check.Name, Name: check.Name, Kind: check.Kind,
		Server: check.Server, Query: check.Query, Type: check.Type, Expected: check.Expected,
		URL: check.URL, Method: check.Method, Display: check.Display,
		Timeout: check.Timeout, DownAfter: strconv.Itoa(check.DownAfter), UpAfter: strconv.Itoa(check.UpAfter),
		Liveness: check.Liveness, Follow: check.FollowRedirects, SkipVerify: check.SkipVerify,
	}
	if len(check.Status) > 0 {
		parts := make([]string, len(check.Status))
		for i, code := range check.Status {
			parts[i] = strconv.Itoa(code)
		}
		form.Status = strings.Join(parts, ",")
	}
	if check.Match != nil {
		form.MatchKind = check.Match.Kind
		form.MatchExpr = check.Match.Expr
	}
	form.SlowWarn, form.SlowCritical = formatThreshold(check.Slow)
	if check.CertDays != nil {
		form.CertWarn = strconv.FormatFloat(check.CertDays.Warn, 'f', -1, 64)
		form.CertCritical = strconv.FormatFloat(check.CertDays.Critical, 'f', -1, 64)
	}
	return form
}

func parentOptions(cfg config.Config, self, current string) []parentOption {
	out := []parentOption{{Value: "", Label: "none", On: current == ""}}
	seen := map[string]bool{}
	for _, target := range cfg.Targets {
		if !target.Pinged() || target.ScheduleName() == self {
			continue
		}
		ip, err := canonicalAddressIP(target.Address)
		if err != nil || seen[ip] {
			continue
		}
		seen[ip] = true
		label := target.ScheduleName() + " (" + ip + ")"
		out = append(out, parentOption{Value: ip, Label: label, On: current == ip})
	}
	if current != "" && !seen[current] {
		out = append(out, parentOption{Value: current, Label: current, On: true})
	}
	return out
}

func homeGraphsJSON(graphs *config.HomeGraphs) string {
	if graphs == nil {
		return ""
	}
	data, err := json.MarshalIndent(graphs, "", "  ")
	if err != nil {
		return ""
	}
	return string(data)
}

func uplinkBoxes(selected []string) []boxView {
	on := map[string]bool{}
	for _, metric := range selected {
		on[metric] = true
	}
	boxes := make([]boxView, 0, len(uplinkOrder))
	for _, metric := range uplinkOrder {
		boxes = append(boxes, boxView{Value: metric, Label: metric, On: on[metric]})
	}
	return boxes
}

func formatThreshold(th *config.Threshold) (string, string) {
	if th == nil {
		return "", ""
	}
	return strconv.FormatFloat(th.Warn, 'f', -1, 64), strconv.FormatFloat(th.Critical, 'f', -1, 64)
}

func (s *Server) configGeneral(w http.ResponseWriter, r *http.Request) {
	s.postSection(w, r, applyGeneral)
}

func (s *Server) configAuth(w http.ResponseWriter, r *http.Request) {
	s.postSection(w, r, applyAuth)
}

func (s *Server) configHost(w http.ResponseWriter, r *http.Request) {
	s.postSection(w, r, applyHost)
}

func (s *Server) configSyslog(w http.ResponseWriter, r *http.Request) {
	s.postSection(w, r, applySyslog)
}

func (s *Server) configTraps(w http.ResponseWriter, r *http.Request) {
	s.postSection(w, r, applyTraps)
}

func (s *Server) configHomeGraphs(w http.ResponseWriter, r *http.Request) {
	s.postSection(w, r, applyHomeGraphs)
}

func (s *Server) configHomeGraphPick(w http.ResponseWriter, r *http.Request) {
	s.postSection(w, r, applyHomeGraphPick)
}

func (s *Server) configRule(w http.ResponseWriter, r *http.Request) {
	s.postSection(w, r, applyRule)
}

func (s *Server) configCheck(w http.ResponseWriter, r *http.Request) {
	s.postSection(w, r, applyCheck)
}

func (s *Server) configTarget(w http.ResponseWriter, r *http.Request) {
	if wantsAPI(r) {
		if err := checkAPI(r); err != nil {
			http.Error(w, err.Error(), http.StatusForbidden)
			return
		}
		raw, err := io.ReadAll(io.LimitReader(r.Body, maxUpload))
		if err != nil {
			writeSave(w, ApplyResult{}, err)
			return
		}
		var target config.Target
		if err := json.Unmarshal(raw, &target); err != nil {
			writeSave(w, ApplyResult{}, err)
			return
		}
		var keys map[string]json.RawMessage
		_ = json.Unmarshal(raw, &keys)
		_, hasDisabled := keys["disabled"]
		note, err := s.commit(r.Context(), func(cfg *config.Config) error {
			if prev := findTarget(cfg, target.ScheduleName()); prev != nil && target.Ping == nil {
				target.Ping = prev.Ping
			}
			if prev := findTarget(cfg, target.ScheduleName()); prev != nil && target.Checks == nil {
				target.Checks = prev.Checks
			}
			if prev := findTarget(cfg, target.ScheduleName()); prev != nil && !hasDisabled {
				target.Disabled = prev.Disabled
			}
			return upsertTarget(cfg, target)
		})
		writeSave(w, note, err)
		return
	}
	s.postSection(w, r, applyTarget)
}

func (s *Server) configTargetDelete(w http.ResponseWriter, r *http.Request) {
	s.postSection(w, r, func(cfg *config.Config, v url.Values) error {
		return deleteTarget(cfg, v.Get("name"))
	})
}

func (s *Server) configStarlink(w http.ResponseWriter, r *http.Request) {
	s.postSection(w, r, applyStarlink)
}

func (s *Server) configStarlinkDelete(w http.ResponseWriter, r *http.Request) {
	s.postSection(w, r, func(cfg *config.Config, v url.Values) error {
		return deleteStarlink(cfg, v.Get("name"))
	})
}

func (s *Server) configCheckDelete(w http.ResponseWriter, r *http.Request) {
	s.postSection(w, r, func(cfg *config.Config, v url.Values) error {
		return deleteCheck(cfg, v.Get("name"))
	})
}

func (s *Server) configRuleDelete(w http.ResponseWriter, r *http.Request) {
	s.postSection(w, r, func(cfg *config.Config, v url.Values) error {
		return deleteRule(cfg, v.Get("name"))
	})
}

func (s *Server) postSection(w http.ResponseWriter, r *http.Request, fn func(*config.Config, url.Values) error) {
	if err := s.readForm(r); err != nil {
		s.failConfig(w, r, err)
		return
	}
	note, err := s.commit(r.Context(), func(cfg *config.Config) error {
		return fn(cfg, r.Form)
	})
	s.finishConfig(w, r, note, err)
}

func (s *Server) configDownload(w http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(r.URL.Path, "/api/") {
		if err := checkAPI(r); err != nil {
			http.Error(w, err.Error(), http.StatusForbidden)
			return
		}
	}
	cfg := s.config()
	doc, err := config.Marshal(cfg)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if cfg.HasInlinePrivateKey() {
		w.Header().Set("X-Barnacle-Warning", "inline private key")
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	if !strings.HasPrefix(r.URL.Path, "/api/") {
		w.Header().Set("Content-Disposition", `attachment; filename="config.json"`)
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(doc)
}

func (s *Server) configExport(w http.ResponseWriter, r *http.Request) {
	if err := s.readForm(r); err != nil {
		s.failConfig(w, r, err)
		return
	}
	cfg := s.config()
	pass := r.FormValue("passphrase")
	if flagOn(r.FormValue("include")) {
		if err := validRequiredPassphrase(pass); err != nil {
			s.failConfig(w, r, err)
			return
		}
	}
	doc, err := keystore.Export(cfg, s.keys, pass)
	if err != nil {
		s.failConfig(w, r, err)
		return
	}
	if doc.WarnInline {
		w.Header().Set("X-Barnacle-Warning", "inline private key")
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="config.json"`)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(doc.Document)
}

func (s *Server) configUpload(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxUpload)
	if err := r.ParseMultipartForm(maxUpload); err != nil {
		s.failConfig(w, r, err)
		return
	}
	if err := checkFormCSRF(r); err != nil {
		s.failConfig(w, r, err)
		return
	}
	file, _, err := r.FormFile("file")
	if err != nil {
		s.failConfig(w, r, err)
		return
	}
	defer func() { _ = file.Close() }()
	data, err := io.ReadAll(io.LimitReader(file, maxUpload))
	if err != nil {
		s.failConfig(w, r, err)
		return
	}
	s.restoreDocument(w, r, data, r.FormValue("passphrase"))
}

func (s *Server) restoreDocument(w http.ResponseWriter, r *http.Request, data []byte, pass string) {
	bundle, err := config.UnmarshalBundle(data)
	if err != nil {
		s.failConfig(w, r, err)
		return
	}
	var snap map[string][]byte
	if bundle.Keys != nil {
		if err := validRequiredPassphrase(pass); err != nil {
			s.failConfig(w, r, err)
			return
		}
		if s.keys == nil {
			s.failConfig(w, r, errors.New("keystore: restore requires a key store"))
			return
		}
		snap, err = snapshotKeys(s.keys)
		if err != nil {
			s.failConfig(w, r, err)
			return
		}
		if err := keystore.Restore(data, pass, s.keys); err != nil {
			_ = restoreKeySnapshot(s.keys, snap)
			s.failConfig(w, r, err)
			return
		}
	}
	note, err := s.commit(r.Context(), func(cfg *config.Config) error {
		*cfg = bundle.Config
		return cfg.Validate()
	})
	if err != nil && snap != nil {
		_ = restoreKeySnapshot(s.keys, snap)
		s.reapplySaved(r)
	}
	s.finishConfig(w, r, note, err)
}

func snapshotKeys(ks keystore.KeyStore) (map[string][]byte, error) {
	ids, err := ks.List()
	if err != nil {
		return nil, err
	}
	out := make(map[string][]byte, len(ids))
	for _, id := range ids {
		pem, err := ks.Get(id)
		if err != nil {
			return nil, err
		}
		out[id] = pem
	}
	return out, nil
}

func restoreKeySnapshot(ks keystore.KeyStore, snap map[string][]byte) error {
	ids, err := ks.List()
	if err != nil {
		return err
	}
	for _, id := range ids {
		if _, ok := snap[id]; ok {
			continue
		}
		if err := ks.Delete(id); err != nil && !errors.Is(err, keystore.ErrNotFound) {
			return err
		}
	}
	for id, pem := range snap {
		if err := ks.Put(id, pem); err != nil {
			return err
		}
	}
	return nil
}

// reapplySaved reloads collectors from the config that is still on disk.
// commit already rolled Apply back, but that pass still saw the restored
// private keys. Running it again after the key snapshot is restored puts
// the live signers back on the previous material.
func (s *Server) reapplySaved(r *http.Request) {
	s.mu.RLock()
	apply := s.apply
	cfg := s.cfg
	s.mu.RUnlock()
	if apply == nil {
		return
	}
	_, _ = apply(r.Context(), cfg)
}

func (s *Server) configHistory(w http.ResponseWriter, r *http.Request) {
	if err := checkAPI(r); err != nil {
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}
	revs, err := config.ListHistory(s.path)
	if err != nil {
		writeSave(w, ApplyResult{}, err)
		return
	}
	body := saveBody{OK: true}
	for _, rev := range revs {
		body.Revisions = append(body.Revisions, rev.ID)
	}
	writeJSON(w, http.StatusOK, body)
}

func (s *Server) configRestore(w http.ResponseWriter, r *http.Request) {
	id := ""
	api := wantsAPI(r)
	if api {
		if err := checkAPI(r); err != nil {
			http.Error(w, err.Error(), http.StatusForbidden)
			return
		}
		var body struct {
			ID string `json:"id"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, maxFormBytes)).Decode(&body); err != nil {
			writeSave(w, ApplyResult{}, err)
			return
		}
		id = body.ID
	} else if err := s.readForm(r); err != nil {
		s.failConfig(w, r, err)
		return
	} else {
		id = r.FormValue("id")
	}
	cfg, err := config.ReadHistory(s.path, id)
	if err != nil {
		if api {
			writeSave(w, ApplyResult{}, err)
			return
		}
		s.failConfig(w, r, err)
		return
	}
	note, err := s.commit(r.Context(), func(dst *config.Config) error {
		*dst = cfg
		return dst.Validate()
	})
	if api {
		writeSave(w, note, err)
		return
	}
	s.finishConfig(w, r, note, err)
}

func (s *Server) configNamedSave(w http.ResponseWriter, r *http.Request) {
	name, api, err := s.configName(r)
	if err != nil {
		s.failConfig(w, r, err)
		return
	}
	if err := config.SaveNamed(s.namedDir(), name, s.config()); err != nil {
		s.failConfig(w, r, err)
		return
	}
	if api {
		writeJSON(w, http.StatusOK, saveBody{OK: true})
		return
	}
	s.redirectConfig(w, r, "Saved "+name+".", nil)
}

func (s *Server) configNamedRestore(w http.ResponseWriter, r *http.Request) {
	name, api, err := s.configName(r)
	if err != nil {
		s.failConfig(w, r, err)
		return
	}
	cfg, err := config.LoadNamed(s.namedDir(), name)
	if err != nil {
		s.failConfig(w, r, err)
		return
	}
	note, err := s.commit(r.Context(), func(dst *config.Config) error {
		*dst = cfg
		return dst.Validate()
	})
	if api {
		writeSave(w, note, err)
		return
	}
	s.finishConfig(w, r, note, err)
}

func (s *Server) configName(r *http.Request) (string, bool, error) {
	if wantsAPI(r) {
		if err := checkAPI(r); err != nil {
			return "", true, err
		}
		var body struct {
			Name string `json:"name"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, maxFormBytes)).Decode(&body); err != nil {
			return "", true, err
		}
		return body.Name, true, nil
	}
	if err := s.readForm(r); err != nil {
		return "", false, err
	}
	return r.FormValue("name"), false, nil
}

func (s *Server) readForm(r *http.Request) error {
	r.Body = http.MaxBytesReader(nil, r.Body, maxUpload)
	if err := r.ParseForm(); err != nil {
		return err
	}
	return checkFormCSRF(r)
}

func (s *Server) finishConfig(w http.ResponseWriter, r *http.Request, note ApplyResult, err error) {
	if wantsAPI(r) {
		writeSave(w, note, err)
		return
	}
	if err != nil {
		s.renderStatus(w, http.StatusBadRequest, "config", s.configView(w, r, err.Error(), nil))
		return
	}
	notice := "Saved."
	if s.config().WeakSNMPAuth() {
		notice = "Saved. MD5 and DES are deprecated; prefer SHA-256 and AES."
	}
	s.redirectConfig(w, r, notice, note.Restart)
}

func (s *Server) redirectConfig(w http.ResponseWriter, r *http.Request, notice string, restart []string) {
	s.writeConfigFlash(w, r, configFlash{Notice: notice, Restart: restart})
	http.Redirect(w, r, configReturnURL(r), http.StatusSeeOther)
}

func (s *Server) failConfig(w http.ResponseWriter, r *http.Request, err error) {
	status := http.StatusBadRequest
	if errors.Is(err, errCSRF) {
		status = http.StatusForbidden
	}
	if wantsAPI(r) {
		writeSave(w, ApplyResult{}, err)
		return
	}
	s.renderStatus(w, status, "config", s.configView(w, r, err.Error(), nil))
}

func writeSave(w http.ResponseWriter, note ApplyResult, err error) {
	body := saveBody{OK: err == nil, Restart: note.Restart}
	status := http.StatusOK
	if err != nil {
		body.Error = err.Error()
		status = http.StatusBadRequest
		if errors.Is(err, errCSRF) {
			status = http.StatusForbidden
		}
	}
	writeJSON(w, status, body)
}

func wantsAPI(r *http.Request) bool {
	if strings.HasPrefix(r.URL.Path, "/api/") {
		return true
	}
	return strings.Contains(r.Header.Get("Content-Type"), "application/json")
}
