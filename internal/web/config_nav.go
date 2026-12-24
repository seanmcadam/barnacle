// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package web

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
)

const (
	configSectionGeneral    = "general"
	configSectionAuth       = "auth"
	configSectionHost       = "host"
	configSectionTargets    = "targets"
	configSectionStarlink   = "starlink"
	configSectionChecks     = "checks"
	configSectionHomeGraphs = "homegraphs"
	configSectionSyslog     = "syslog"
	configSectionFiles      = "files"
)

// configNavItem is one top-level /config section in the menu.
type configNavItem struct {
	Slug  string
	Title string
	Href  string
	On    bool
}

var configNav = []configNavItem{
	{Slug: configSectionGeneral, Title: "General"},
	{Slug: configSectionAuth, Title: "Authentication"},
	{Slug: configSectionHost, Title: "Host"},
	{Slug: configSectionTargets, Title: "Targets"},
	{Slug: configSectionStarlink, Title: "Starlink"},
	{Slug: configSectionChecks, Title: "Checks"},
	{Slug: configSectionHomeGraphs, Title: "Homepage graphs"},
	{Slug: configSectionSyslog, Title: "Syslog & traps"},
	{Slug: configSectionFiles, Title: "Files & history"},
}

func knownConfigSection(slug string) bool {
	for _, item := range configNav {
		if item.Slug == slug {
			return true
		}
	}
	return false
}

func configNavItems(active string) []configNavItem {
	out := make([]configNavItem, 0, len(configNav))
	for _, item := range configNav {
		item.Href = "/config?section=" + item.Slug
		item.On = item.Slug == active
		out = append(out, item)
	}
	return out
}

// configSectionFromRequest chooses the /config section to render.
// An explicit section wins. An unknown section falls back to General.
// Edit, check, and Starlink query links keep working without a section.
// A POST uses the form field or the handler path.
func configSectionFromRequest(r *http.Request) string {
	if r == nil {
		return configSectionGeneral
	}
	if slug := strings.TrimSpace(r.URL.Query().Get("section")); slug != "" {
		if knownConfigSection(slug) {
			return slug
		}
		return configSectionGeneral
	}
	if slug := strings.TrimSpace(r.FormValue("section")); slug != "" {
		if knownConfigSection(slug) {
			return slug
		}
		return configSectionGeneral
	}
	query := r.URL.Query()
	if strings.TrimSpace(query.Get("edit")) != "" {
		return configSectionTargets
	}
	if strings.TrimSpace(query.Get("starlink")) != "" {
		return configSectionStarlink
	}
	if strings.TrimSpace(query.Get("check")) != "" {
		return configSectionChecks
	}
	if section := configSectionFromPath(r.URL.Path); section != "" {
		return section
	}
	return configSectionGeneral
}

const configFlashCookie = "barnacle_config_flash"

type configFlash struct {
	Notice  string   `json:"notice,omitempty"`
	Restart []string `json:"restart,omitempty"`
}

func configReturnURL(r *http.Request) string {
	section := configSectionFromRequest(r)
	query := url.Values{}
	query.Set("section", section)
	if section == configSectionHomeGraphs {
		if target := strings.TrimSpace(r.FormValue("target")); target != "" {
			query.Set("target", target)
		}
	}
	return "/config?" + query.Encode()
}

func (s *Server) writeConfigFlash(w http.ResponseWriter, r *http.Request, flash configFlash) {
	data, err := json.Marshal(flash)
	if err != nil {
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     configFlashCookie,
		Value:    base64.RawURLEncoding.EncodeToString(data),
		Path:     "/config",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   s.cookieSecure(r),
		MaxAge:   60,
	})
}

func (s *Server) readConfigFlash(w http.ResponseWriter, r *http.Request) configFlash {
	if r == nil || r.Method != http.MethodGet {
		return configFlash{}
	}
	cookie, err := r.Cookie(configFlashCookie)
	if err != nil || cookie.Value == "" {
		return configFlash{}
	}
	http.SetCookie(w, &http.Cookie{
		Name:     configFlashCookie,
		Value:    "",
		Path:     "/config",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   s.cookieSecure(r),
		MaxAge:   -1,
	})
	raw, err := base64.RawURLEncoding.DecodeString(cookie.Value)
	if err != nil {
		return configFlash{}
	}
	var flash configFlash
	if err := json.Unmarshal(raw, &flash); err != nil {
		return configFlash{}
	}
	return flash
}

func configSectionFromPath(path string) string {
	switch path {
	case "/config/general":
		return configSectionGeneral
	case "/config/auth":
		return configSectionAuth
	case "/config/host":
		return configSectionHost
	case "/config/target", "/config/target/delete", "/config/target/interface", "/config/target/snmp-discover":
		return configSectionTargets
	case "/config/starlink", "/config/starlink/delete":
		return configSectionStarlink
	case "/config/check", "/config/check/delete":
		return configSectionChecks
	case "/config/homegraphs", "/config/homegraphs/target":
		return configSectionHomeGraphs
	case "/config/syslog", "/config/traps", "/config/rule", "/config/rule/delete":
		return configSectionSyslog
	case "/config/export", "/config/upload", "/config/history/restore", "/config/named/save", "/config/named/restore":
		return configSectionFiles
	default:
		return ""
	}
}
