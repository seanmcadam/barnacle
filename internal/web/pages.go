// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package web

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/seanmcadam/barnacle/internal/auth"
	"github.com/seanmcadam/barnacle/internal/collect/starlink"
	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/model"
)

var errBadRange = errors.New("web: bad range")

type detailView struct {
	Title    string
	Status   []StatusItem
	User     string
	Nav      string
	Name     string
	Mode     string
	Since    string
	Day      string
	Week     string
	Month    string
	Outages  []outageRow
	Links    []linkRow
	Sections []sectionView
	Starlink *starlinkView
}

type starlinkView struct {
	Info    []metricRow
	Outages []starlinkOutageRow
	MapHref string
}

type starlinkOutageRow struct {
	Cause    string
	Start    string
	Duration string
}

type linkRow struct {
	Name  string
	Href  string
	State string
}

type sectionView struct {
	Title string
	Rows  []metricRow
}

type metricRow struct {
	Name  string
	Value string
}

type outageRow struct {
	Check    string
	Start    string
	End      string
	Duration string
}

type reportView struct {
	Title   string
	Status  []StatusItem
	User    string
	Nav     string
	From    string
	To      string
	Rows    []reportRow
	Outages []namedOutage
}

type reportRow struct {
	Name   string
	Href   string
	Day    string
	Week   string
	Month  string
	Custom string
}

type namedOutage struct {
	Name     string
	Start    string
	End      string
	Duration string
}

type statusView struct {
	Title  string
	Status []StatusItem
	User   string
	Nav    string
	Alerts []alertRow
}

type alertRow struct {
	When    string
	Target  string
	Name    string
	State   string
	Message string
}

type graphPage struct {
	Title   string
	Status  []StatusItem
	User    string
	Nav     string
	Band    graphView
	Choices []choiceView
	Charts  bool
	Note    string
	CSRF    string
}

type loginView struct {
	Title    string
	Status   []StatusItem
	User     string
	Nav      string
	Error    string
	Username string
}

func (s *Server) home(w http.ResponseWriter, r *http.Request) {
	view, err := s.loadHome(r)
	if err != nil {
		s.fail(w, "home", err)
		return
	}
	token := s.csrfToken(w, r)
	view.Uplink.CSRF = token
	view.Bandwidth.CSRF = token
	for i := range view.TargetGraphs {
		view.TargetGraphs[i].CSRF = token
	}
	view.CSRF = token
	view.Next = safeNext(r.URL.RequestURI())
	s.render(w, r, "home", view)
}

func (s *Server) device(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if target, ok := s.configuredTarget(name); ok {
		view, err := s.loadTarget(r, target)
		if err != nil {
			s.fail(w, "device", err)
			return
		}
		view.CSRF = s.csrfToken(w, r)
		view.Next = safeNext(r.URL.RequestURI())
		s.render(w, r, "target", view)
		return
	}
	if !s.known(name) {
		http.NotFound(w, r)
		return
	}
	view, err := s.loadDevice(r, name)
	if err != nil {
		s.fail(w, "device", err)
		return
	}
	s.render(w, r, "detail", view)
}

func (s *Server) report(w http.ResponseWriter, r *http.Request) {
	view, err := s.loadReport(r)
	if err != nil {
		if errors.Is(err, errBadRange) {
			http.Error(w, "bad range", http.StatusBadRequest)
			return
		}
		s.fail(w, "report", err)
		return
	}
	s.render(w, r, "report", view)
}

func (s *Server) status(w http.ResponseWriter, r *http.Request) {
	home, err := s.loadHome(r)
	if err != nil {
		s.fail(w, "status", err)
		return
	}
	alerts, err := s.store.QueryAlerts(r.Context(), time.Time{}, time.Time{})
	if err != nil {
		s.fail(w, "status", err)
		return
	}
	if len(alerts) > recentAlertRows {
		alerts = alerts[len(alerts)-recentAlertRows:]
	}
	rows := make([]alertRow, 0, len(alerts))
	for i := len(alerts) - 1; i >= 0; i-- {
		al := alerts[i]
		when, err := s.stamp(al.Time)
		if err != nil {
			s.fail(w, "status", err)
			return
		}
		rows = append(rows, alertRow{
			When:    when,
			Target:  model.DisplayTarget(al.Target),
			Name:    al.Name,
			State:   string(al.State),
			Message: al.Message,
		})
	}
	s.render(w, r, "status", statusView{Title: "Status", Status: home.Status, Alerts: rows})
}

func (s *Server) graph(w http.ResponseWriter, r *http.Request) {
	kind := r.PathValue("kind")
	var title string
	switch kind {
	case "uplink":
		title = "Uplink latency"
	case "bandwidth":
		title = "Interface bandwidth"
	default:
		http.NotFound(w, r)
		return
	}
	cfg := s.config()
	var series []seriesView
	if kind == "uplink" {
		series = uplinkSeries(cfg, s.targetKey)
	} else {
		series = bandwidthSeries(cfg, s.targetKey)
	}
	_, note := s.effective(r, cfg)
	band := s.bandForRequest(r, cfg, kind, title, series)
	token := s.csrfToken(w, r)
	band.CSRF = token
	s.render(w, r, "graph", graphPage{
		Title:   title,
		Band:    band,
		Choices: s.choices(kind, cfg),
		Charts:  band.Renderer == "native" && len(series) > 0,
		Note:    note,
		CSRF:    token,
	})
}

func (s *Server) loginGet(w http.ResponseWriter, r *http.Request) {
	if name, ok := s.login.User(r); ok && name != "" {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	s.render(w, r, "login", loginView{Title: "Sign in"})
}

func (s *Server) loginPost(w http.ResponseWriter, r *http.Request) {
	if err := parseForm(w, r, maxFormBytes); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	name := r.PostFormValue("username")
	password := r.PostFormValue("password")
	if err := s.login.Login(w, r, name, password); err != nil {
		if errors.Is(err, auth.ErrCredentials) {
			if len(name) > 128 {
				name = name[:128]
			}
			s.render(w, r, "login", loginView{
				Title:    "Sign in",
				Error:    "Invalid username or password.",
				Username: name,
			})
			return
		}
		s.fail(w, "login", err)
		return
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	s.login.Logout(w, r)
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func (s *Server) loadDevice(r *http.Request, name string) (detailView, error) {
	now := s.now()
	ctx := r.Context()
	monitors := s.config().Monitors()
	monitor, ok := findMonitor(s.config(), name)
	if !ok {
		monitor = config.Monitor{Name: name, Kind: config.KindPing, Display: config.DisplayStatus}
	}
	gates, err := s.gateInfo(ctx, monitors)
	if err != nil {
		return detailView{}, err
	}
	key := s.monitorKey(monitor)
	outages, err := s.store.ListOutages(ctx, key)
	if err != nil {
		return detailView{}, err
	}
	alerts, err := s.store.QueryAlerts(ctx, time.Time{}, time.Time{})
	if err != nil {
		return detailView{}, err
	}
	window := s.interval() * freshIntervals
	sample, fresh, err := s.latestMonitorSample(ctx, monitor, key, now.Add(-window), now.Add(time.Second))
	if err != nil {
		return detailView{}, err
	}
	upSince, err := s.monitorUpSince(ctx, monitor, key)
	if err != nil {
		return detailView{}, err
	}
	tile := classify(name, key, now, outages, latestAlerts(alerts), sample, fresh, upSince)
	if gates.gated[key] {
		tile = upstreamTile(name, now, gates.since[key])
	}
	sections, err := s.metricSections(ctx, key, now.Add(-24*time.Hour), now.Add(time.Second))
	if err != nil {
		return detailView{}, err
	}
	day, week, month := s.periods(now, outages)
	rows := make([]outageRow, 0, len(outages))
	for _, outage := range outages {
		row, err := s.outageRow(outage, now)
		if err != nil {
			return detailView{}, err
		}
		rows = append(rows, row)
	}
	links, err := s.linkRows(ctx, name)
	if err != nil {
		return detailView{}, err
	}
	star, err := s.starlinkDetail(ctx, name, key)
	if err != nil {
		return detailView{}, err
	}
	return detailView{
		Title:    name,
		Name:     name,
		Mode:     modeLabel(monitor.Display),
		Since:    tile.Since,
		Day:      day,
		Week:     week,
		Month:    month,
		Outages:  rows,
		Links:    links,
		Sections: sections,
		Starlink: star,
	}, nil
}

func (s *Server) starlinkDetail(ctx context.Context, name, key string) (*starlinkView, error) {
	infoBlob, ok, err := s.store.LatestBlob(ctx, key, model.BlobStarlinkInfo)
	if err != nil {
		return nil, err
	}
	mapBlob, mapOK, err := s.store.LatestBlob(ctx, key, model.BlobStarlinkMap)
	if err != nil {
		return nil, err
	}
	outBlob, outOK, err := s.store.LatestBlob(ctx, key, model.BlobStarlinkOutages)
	if err != nil {
		return nil, err
	}
	if !ok && !mapOK && !outOK {
		return nil, nil
	}
	view := &starlinkView{}
	if ok {
		var info starlink.Info
		if err := json.Unmarshal(infoBlob.Data, &info); err != nil {
			return nil, err
		}
		view.Info = []metricRow{
			{Name: "device id", Value: info.ID},
			{Name: "hardware", Value: info.HardwareVersion},
			{Name: "firmware", Value: info.SoftwareVersion},
			{Name: "country", Value: info.CountryCode},
			{Name: "board rev", Value: strconv.FormatUint(uint64(info.BoardRev), 10)},
			{Name: "state", Value: info.State},
			{Name: "location", Value: info.Location},
		}
		if info.Location == "enabled" {
			view.Info = append(view.Info,
				metricRow{Name: "latitude", Value: strconv.FormatFloat(info.Latitude, 'f', -1, 64)},
				metricRow{Name: "longitude", Value: strconv.FormatFloat(info.Longitude, 'f', -1, 64)},
				metricRow{Name: "altitude", Value: strconv.FormatFloat(info.Altitude, 'f', -1, 64)},
				metricRow{Name: "location source", Value: info.LocationSource},
			)
		}
	}
	if outOK {
		var outages []starlink.Outage
		if err := json.Unmarshal(outBlob.Data, &outages); err != nil {
			return nil, err
		}
		for _, o := range outages {
			start, err := s.stamp(o.Start)
			if err != nil {
				return nil, err
			}
			view.Outages = append(view.Outages, starlinkOutageRow{Cause: o.Cause, Start: start, Duration: o.Duration})
		}
	}
	if mapOK && len(mapBlob.Data) > 0 {
		view.MapHref = "/device/" + name + "/obstruction.png"
	}
	return view, nil
}

func (s *Server) obstructionPNG(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	monitor, known := findMonitor(s.config(), name)
	if !known {
		http.NotFound(w, r)
		return
	}
	blob, ok, err := s.store.LatestBlob(r.Context(), s.monitorKey(monitor), model.BlobStarlinkMap)
	if err != nil {
		s.fail(w, "obstruction", err)
		return
	}
	if !ok {
		http.NotFound(w, r)
		return
	}
	png, err := starlink.RenderMapPNG(blob.Data)
	if err != nil {
		s.fail(w, "obstruction", err)
		return
	}
	w.Header().Set("Content-Type", "image/png")
	_, _ = w.Write(png)
}

func (s *Server) loadReport(r *http.Request) (reportView, error) {
	now := s.now()
	loc := s.location()
	dayStart, dayEnd := dayWindow(now, loc)
	weekStart, weekEnd := weekWindow(now, loc)
	monthStart, monthEnd := monthWindow(now, loc)
	customStart, customEnd, err := s.customWindow(r, dayStart, dayEnd)
	if err != nil {
		return reportView{}, err
	}
	cfg := s.config()
	monitors := cfg.Monitors()
	rows := make([]reportRow, 0, len(monitors))
	var listed []namedOutage
	for _, monitor := range monitors {
		outages, err := s.store.ListOutages(r.Context(), s.monitorKey(monitor))
		if err != nil {
			return reportView{}, err
		}
		rows = append(rows, reportRow{
			Name:   monitor.Name,
			Href:   "/device/" + monitor.Name,
			Day:    uptimeText(dayEnd.Sub(dayStart), downtime(outages, dayStart, dayEnd, now)),
			Week:   uptimeText(weekEnd.Sub(weekStart), downtime(outages, weekStart, weekEnd, now)),
			Month:  uptimeText(monthEnd.Sub(monthStart), downtime(outages, monthStart, monthEnd, now)),
			Custom: uptimeText(customEnd.Sub(customStart), downtime(outages, customStart, customEnd, now)),
		})
		for _, outage := range outages {
			row, err := s.outageRow(outage, now)
			if err != nil {
				return reportView{}, err
			}
			listed = append(listed, namedOutage{Name: monitor.Name, Start: row.Start, End: row.End, Duration: row.Duration})
		}
	}
	return reportView{
		Title:   "Uptime",
		From:    customStart.UTC().Format(time.RFC3339),
		To:      customEnd.UTC().Format(time.RFC3339),
		Rows:    rows,
		Outages: listed,
	}, nil
}

func (s *Server) periods(now time.Time, outages []model.Outage) (day, week, month string) {
	loc := s.location()
	dayStart, dayEnd := dayWindow(now, loc)
	weekStart, weekEnd := weekWindow(now, loc)
	monthStart, monthEnd := monthWindow(now, loc)
	return uptimeText(dayEnd.Sub(dayStart), downtime(outages, dayStart, dayEnd, now)),
		uptimeText(weekEnd.Sub(weekStart), downtime(outages, weekStart, weekEnd, now)),
		uptimeText(monthEnd.Sub(monthStart), downtime(outages, monthStart, monthEnd, now))
}

func (s *Server) outageRow(outage model.Outage, now time.Time) (outageRow, error) {
	start, err := s.stamp(outage.Start)
	if err != nil {
		return outageRow{}, err
	}
	end, err := s.stamp(outage.End)
	if err != nil {
		return outageRow{}, err
	}
	dur := outage.Duration().String()
	if outage.End.IsZero() {
		dur = formatFor(age(now, outage.Start))
	}
	return outageRow{Start: start, End: end, Duration: dur}, nil
}

func (s *Server) customWindow(r *http.Request, dayStart, dayEnd time.Time) (time.Time, time.Time, error) {
	from := r.URL.Query().Get("from")
	to := r.URL.Query().Get("to")
	if from == "" && to == "" {
		return dayStart, dayEnd, nil
	}
	if from == "" || to == "" {
		return time.Time{}, time.Time{}, errBadRange
	}
	start, err := time.Parse(time.RFC3339, from)
	if err != nil {
		return time.Time{}, time.Time{}, errBadRange
	}
	end, err := time.Parse(time.RFC3339, to)
	if err != nil {
		return time.Time{}, time.Time{}, errBadRange
	}
	if !start.Before(end) || end.Sub(start) > maxCustomWindow {
		return time.Time{}, time.Time{}, errBadRange
	}
	return start, end, nil
}

func (s *Server) fail(w http.ResponseWriter, where string, err error) {
	s.logf("%s: %v", where, err)
	http.Error(w, "storage", http.StatusInternalServerError)
}
