// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package web

import (
	"context"
	"net/http"
	"time"

	"github.com/seanmcadam/barnacle/internal/collect"
	"github.com/seanmcadam/barnacle/internal/model"
)

const (
	logWindow = 24 * time.Hour
	logLimit  = 200
)

type logsView struct {
	Title  string
	Logs   []logRow
	Traps  []trapRow
	Links  []namedLink
	Status []StatusItem
	User   string
	Nav    string
}

type logRow struct {
	When     string
	Host     string
	Facility string
	Severity string
	Message  string
}

type trapRow struct {
	When   string
	Source string
	OID    string
	Name   string
	Binds  string
}

type namedLink struct {
	Device string
	Name   string
	State  string
}

func (s *Server) logs(w http.ResponseWriter, r *http.Request) {
	view, err := s.loadLogs(r)
	if err != nil {
		s.fail(w, "logs", err)
		return
	}
	s.render(w, r, "logs", view)
}

func (s *Server) loadLogs(r *http.Request) (logsView, error) {
	now := s.now()
	start := now.Add(-logWindow)
	// A sender clock a little ahead of this process still belongs on the page.
	end := now.Add(5 * time.Minute)
	ctx := r.Context()
	logs, err := s.store.ListLogsTail(ctx, start, end, logLimit)
	if err != nil {
		return logsView{}, err
	}
	rows := make([]logRow, 0, len(logs))
	for i := len(logs) - 1; i >= 0; i-- {
		event := logs[i]
		when, err := s.stamp(event.Time)
		if err != nil {
			return logsView{}, err
		}
		rows = append(rows, logRow{
			When:     when,
			Host:     event.Host,
			Facility: facilityName(event.Facility),
			Severity: severityName(event.Severity),
			Message:  event.Message,
		})
	}
	traps, err := s.store.QueryTraps(ctx, start, end)
	if err != nil {
		return logsView{}, err
	}
	if len(traps) > logLimit {
		traps = traps[len(traps)-logLimit:]
	}
	trapRows := make([]trapRow, 0, len(traps))
	for i := len(traps) - 1; i >= 0; i-- {
		event := traps[i]
		when, err := s.stamp(event.Time)
		if err != nil {
			return logsView{}, err
		}
		name := event.Name
		if name == "" {
			name = "-"
		}
		trapRows = append(trapRows, trapRow{
			When:   when,
			Source: event.Source,
			OID:    event.OID,
			Name:   name,
			Binds:  bindText(event.VarBinds),
		})
	}
	links, err := s.allLinks(ctx)
	if err != nil {
		return logsView{}, err
	}
	status, err := s.loadStatus(r)
	if err != nil {
		return logsView{}, err
	}
	return logsView{Title: "Logs", Logs: rows, Traps: trapRows, Links: links, Status: status}, nil
}

func (s *Server) linkRows(ctx context.Context, device string) ([]linkRow, error) {
	var rows []linkRow
	for _, target := range s.config().Targets {
		if target.SNMP == nil {
			continue
		}
		id := collect.LiteralIdentity(device)
		if target.Name != device && target.ScheduleName() != device && target.Address != device && (id == "" || collect.LiteralIdentity(target.Address) != id) {
			continue
		}
		key := s.pageKey(target.Address)
		if key == "" {
			continue
		}
		for _, iface := range target.SNMP.Interfaces {
			state, err := s.linkState(ctx, model.LinkTarget(key, iface.Name))
			if err != nil {
				return nil, err
			}
			rows = append(rows, linkRow{Name: iface.DisplayName(), State: state})
		}
	}
	return rows, nil
}

func (s *Server) allLinks(ctx context.Context) ([]namedLink, error) {
	var rows []namedLink
	for _, target := range s.config().Targets {
		if target.SNMP == nil {
			continue
		}
		key := s.pageKey(target.Address)
		if key == "" {
			continue
		}
		for _, iface := range target.SNMP.Interfaces {
			state, err := s.linkState(ctx, model.LinkTarget(key, iface.Name))
			if err != nil {
				return nil, err
			}
			rows = append(rows, namedLink{Device: target.Name, Name: iface.DisplayName(), State: state})
		}
	}
	return rows, nil
}

func (s *Server) linkState(ctx context.Context, target string) (string, error) {
	return s.linkStateAt(ctx, target, s.now())
}

func (s *Server) linkStateAt(ctx context.Context, target string, now time.Time) (string, error) {
	outages, err := s.store.ListOutages(ctx, target)
	if err != nil {
		return "", err
	}
	open := false
	for _, outage := range outages {
		if outage.End.IsZero() {
			open = true
			break
		}
	}
	key, iface, ok := model.SplitLinkTarget(target)
	if !ok {
		return model.InterfaceState(open, false, 0), nil
	}
	window := s.interval() * freshIntervals
	sample, fresh, err := s.latestIfaceSample(ctx, key, iface, model.MetricSNMPOK, now.Add(-window), now.Add(time.Second))
	if err != nil {
		return "", err
	}
	return model.InterfaceState(open, fresh, sample.Value), nil
}

func tailLogs(events []model.LogEvent, n int) []model.LogEvent {
	if len(events) <= n {
		return events
	}
	return events[len(events)-n:]
}

func bindText(binds []model.VarBind) string {
	if len(binds) == 0 {
		return ""
	}
	out := make([]byte, 0, 64)
	for i, vb := range binds {
		if i > 0 {
			out = append(out, ' ')
		}
		out = append(out, vb.OID...)
		out = append(out, '=')
		out = append(out, vb.Value...)
	}
	return string(out)
}

func facilityName(n int) string {
	names := []string{
		"kern", "user", "mail", "daemon", "auth", "syslog", "lpr", "news",
		"uucp", "cron", "authpriv", "ftp", "ntp", "audit", "alert", "clock",
		"local0", "local1", "local2", "local3", "local4", "local5", "local6", "local7",
	}
	if n >= 0 && n < len(names) {
		return names[n]
	}
	return "unknown"
}

func severityName(n int) string {
	names := []string{"emerg", "alert", "crit", "err", "warning", "notice", "info", "debug"}
	if n >= 0 && n < len(names) {
		return names[n]
	}
	return "unknown"
}
