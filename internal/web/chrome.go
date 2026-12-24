// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package web

import (
	"net/http"
	"strings"
)

// chrome is the shared header data on every HTML page: the status line,
// the signed-in user, and the current menu section.
type chrome struct {
	Status []StatusItem
	User   string
	Nav    string
}

func (s *Server) withChrome(r *http.Request, name string, data any) (any, error) {
	status, err := s.loadStatus(r)
	if err != nil {
		if name != "login" {
			return data, err
		}
		s.logf("login status: %v", err)
		status = nil
	}
	return applyChrome(data, chrome{
		Status: status,
		User:   s.user(r),
		Nav:    navFor(r),
	}), nil
}

func navFor(r *http.Request) string {
	if r == nil || r.URL == nil {
		return ""
	}
	path := r.URL.Path
	switch {
	case path == "/" || path == "":
		return "home"
	case path == "/logs" || strings.HasPrefix(path, "/logs/"):
		return "logs"
	case path == "/config" || strings.HasPrefix(path, "/config/"):
		return "config"
	case path == "/probe" || strings.HasPrefix(path, "/probe/"):
		return "probe"
	case path == "/status":
		return "status"
	case path == "/report":
		return "report"
	case path == "/keys" || strings.HasPrefix(path, "/keys/"):
		return "keys"
	case path == "/preflight" || strings.HasPrefix(path, "/preflight/"):
		return "preflight"
	case strings.HasPrefix(path, "/graph/"):
		return "graph"
	case strings.HasPrefix(path, "/device/"):
		return "device"
	case path == "/login":
		return "login"
	default:
		return ""
	}
}

func applyChrome(data any, c chrome) any {
	switch v := data.(type) {
	case homeView:
		v.Status = c.Status
		v.User = c.User
		v.Nav = c.Nav
		return v
	case logsView:
		v.Status = c.Status
		v.User = c.User
		v.Nav = c.Nav
		return v
	case statusView:
		v.Status = c.Status
		v.User = c.User
		v.Nav = c.Nav
		return v
	case configView:
		v.Status = c.Status
		v.User = c.User
		v.Nav = c.Nav
		return v
	case probeView:
		v.Status = c.Status
		v.User = c.User
		v.Nav = c.Nav
		return v
	case graphPage:
		v.Status = c.Status
		v.User = c.User
		v.Nav = c.Nav
		return v
	case targetView:
		v.Status = c.Status
		v.User = c.User
		v.Nav = c.Nav
		return v
	case detailView:
		v.Status = c.Status
		v.User = c.User
		v.Nav = c.Nav
		return v
	case ifaceView:
		v.Status = c.Status
		v.User = c.User
		v.Nav = c.Nav
		return v
	case reportView:
		v.Status = c.Status
		v.User = c.User
		v.Nav = c.Nav
		return v
	case keysPage:
		v.Status = c.Status
		v.User = c.User
		v.Nav = c.Nav
		return v
	case preflightPage:
		v.Status = c.Status
		v.User = c.User
		v.Nav = c.Nav
		return v
	case scanView:
		v.Status = c.Status
		v.User = c.User
		v.Nav = c.Nav
		return v
	case loginView:
		v.Status = c.Status
		v.User = c.User
		v.Nav = c.Nav
		return v
	default:
		return data
	}
}
