// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

// Package web is the home page, device detail, downtime report, login,
// and the Prometheus HTTP API subset.
//
// Sample pages read Store. They do not call collectors. Warn and critical
// colors come from alerts already stored by the scheduler. Auth is the
// Authenticator passed in, so this package does not import a concrete
// backend. Home graphs draw the series chosen in config. native reads the
// Prometheus API in the page. grafana emits d-solo URLs.
package web

import (
	"context"
	"embed"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/seanmcadam/barnacle/internal/auth"
	"github.com/seanmcadam/barnacle/internal/clock"
	"github.com/seanmcadam/barnacle/internal/collect/snmp"
	"github.com/seanmcadam/barnacle/internal/collect/ssh"
	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/keystore"
	"github.com/seanmcadam/barnacle/internal/probe"
	"github.com/seanmcadam/barnacle/internal/storage"
	"github.com/seanmcadam/barnacle/internal/timefmt"
)

//go:embed templates static
var assets embed.FS

const (
	readHeaderTimeout = 5 * time.Second
	readTimeout       = 15 * time.Second
	writeTimeout      = 15 * time.Second
	idleTimeout       = 60 * time.Second
	shutdownTimeout   = 5 * time.Second
	maxFormBytes      = 1 << 16
	maxCustomWindow   = 366 * 24 * time.Hour
	// preflightWriteBudget covers the 15s SSH session plus time to write
	// the report. SMART disk reads use smartWriteBudget instead.
	preflightWriteBudget = 30 * time.Second
	// installWriteBudget covers the 25s password session, the following
	// preflight, and the response. SMART install uses smartWriteBudget.
	installWriteBudget = 60 * time.Second
	// smartWriteBudget covers SMART disk reads after the opening
	// preflight session, which have their own timeout per disk.
	smartWriteBudget = 2 * time.Minute
	// scanWriteBudget covers the 15s scan plus the on-demand SNMP
	// counter pause and the two counter reads.
	scanWriteBudget = 20 * time.Second
)

// Options configures a Server. Store and Auth are required.
// A nil Clock is the host clock. A nil Location is the host zone.
// Persistent is whether the config directory is a mount (requirement 4.6).
// Extra status items are appended to the status line.
type Options struct {
	Store      storage.Store
	Config     config.Config
	Clock      clock.Clock
	Location   *time.Location
	Persistent bool
	Auth       auth.Authenticator
	Login      auth.Login
	Log        *log.Logger
	Extra      []StatusItem
	// ConfigPath is where save-as-default and graph selection write pretty JSON.
	ConfigPath string
	// Probe checks Grafana. Nil uses an HTTP GET of {url}/api/health.
	Probe Reachability
	// Keys is the private-key store. Nil disables key routes.
	// Inline mode reads the private key from the config instead.
	Keys keystore.KeyStore
	// SSH is the live signer and host-key pin for each target.
	SSH *ssh.Slots
	// Runner dials SSH for preflight. Nil uses the real client.
	Runner ssh.Runner
	// Apply reloads collectors after a config save. Nil only updates the file.
	Apply ApplyFunc
	// Configs is the named-config directory shared with scripts/dev.sh.
	// Empty uses config.NamedDir of ConfigPath.
	Configs string
	// Transport is the probe network. Nil dials for real.
	Transport probe.Transport
	// Password installs an SSH monitoring key. Nil dials with a password.
	Password ssh.PasswordRunner
	// Resolve turns a hostname into an IP. Nil uses the host resolver.
	// IP literals never reach Resolve. The result is canonicalized.
	Resolve func(context.Context, string) (string, error)
	// SampleWait pauses between the two on-demand counter reads.
	// Nil sleeps for the interval, or until ctx is done.
	SampleWait func(context.Context, time.Duration) error
}

// Server serves the web UI. It reads the store and does not poll.
type Server struct {
	store      storage.Store
	cfg        config.Config
	clock      clock.Clock
	loc        *time.Location
	persistent bool
	authn      auth.Authenticator
	login      auth.Login
	log        *log.Logger
	extra      []StatusItem
	path       string
	probe      Reachability
	keys       keystore.KeyStore
	sshSlots   *ssh.Slots
	runner     ssh.Runner
	password   ssh.PasswordRunner
	apply      ApplyFunc
	configs    string
	transport  probe.Transport
	limiter    *probe.Limiter
	outbound   chan struct{}
	held       probeHold
	scans      scanHold
	counters   snmp.CounterHold
	sampleWait func(context.Context, time.Duration) error
	resolve    func(context.Context, string) (string, error)
	keysMu     sync.Mutex
	resolved   map[string]resolvedAddr
	resolving  map[string]struct{}
	mu         sync.RWMutex
	saveMu     sync.Mutex
	reach      grafanaCache
	tmpl       *template.Template
	static     http.Handler
	handler    http.Handler
}

// New parses the embedded templates and routes.
func New(opt Options) (*Server, error) {
	if opt.Store == nil {
		return nil, errors.New("web: nil store")
	}
	if opt.Auth == nil {
		return nil, errors.New("web: nil auth")
	}
	tmpl, err := template.ParseFS(assets, "templates/*.html")
	if err != nil {
		return nil, fmt.Errorf("web: templates: %w", err)
	}
	sub, err := fs.Sub(assets, "static")
	if err != nil {
		return nil, fmt.Errorf("web: static: %w", err)
	}
	clk := opt.Clock
	if clk == nil {
		clk = clock.Real{}
	}
	s := &Server{
		store:      opt.Store,
		cfg:        opt.Config,
		clock:      clk,
		loc:        opt.Location,
		persistent: opt.Persistent,
		authn:      opt.Auth,
		login:      opt.Login,
		log:        opt.Log,
		extra:      append([]StatusItem(nil), opt.Extra...),
		path:       opt.ConfigPath,
		probe:      opt.Probe,
		keys:       opt.Keys,
		sshSlots:   opt.SSH,
		runner:     opt.Runner,
		password:   opt.Password,
		apply:      opt.Apply,
		configs:    opt.Configs,
		transport:  opt.Transport,
		sampleWait: opt.SampleWait,
		resolve:    opt.Resolve,
		limiter:    probe.NewLimiter(probe.RateWindow, clk),
		outbound:   make(chan struct{}, outboundLimit),
		tmpl:       tmpl,
		static:     http.FileServer(http.FS(sub)),
	}
	s.handler = s.routes()
	return s, nil
}

// Handler is the HTTP handler. It is safe for concurrent use.
func (s *Server) Handler() http.Handler { return s.handler }

func (s *Server) httpServer(ctx context.Context) *http.Server {
	return &http.Server{
		Handler:           s.Handler(),
		ReadHeaderTimeout: readHeaderTimeout,
		ReadTimeout:       readTimeout,
		WriteTimeout:      writeTimeout,
		IdleTimeout:       idleTimeout,
		BaseContext:       func(net.Listener) context.Context { return ctx },
		ErrorLog:          s.log,
	}
}

// Serve listens on addr until ctx is cancelled, then shuts down.
// The bound address is logged, which is the address to open when addr
// used port 0.
func (s *Server) Serve(ctx context.Context, addr string) error {
	if addr == "" {
		return errors.New("web: empty listen address")
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("web: listen %s: %w", addr, err)
	}
	s.logf("listen %s", ln.Addr().String())
	httpSrv := s.httpServer(ctx)
	errCh := make(chan error, 1)
	go func() {
		serveErr := httpSrv.Serve(ln)
		if errors.Is(serveErr, http.ErrServerClosed) {
			serveErr = nil
		}
		errCh <- serveErr
	}()
	select {
	case <-ctx.Done():
		shut, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
		defer cancel()
		if err := httpSrv.Shutdown(shut); err != nil {
			s.logf("http shutdown: %v", err)
		}
		return <-errCh
	case err := <-errCh:
		return err
	}
}

func (s *Server) routes() http.Handler {
	protected := http.NewServeMux()
	protected.HandleFunc("GET /{$}", s.home)
	protected.HandleFunc("GET /device/{name}", s.device)
	protected.HandleFunc("POST /device/{name}/disabled", s.targetDisabled)
	protected.HandleFunc("POST /device/{name}/home-graph", s.targetHomeGraph)
	protected.HandleFunc("POST /targets/order", s.targetOrder)
	protected.HandleFunc("POST /home-graphs/order", s.homeGraphOrder)
	protected.HandleFunc("GET /device/{name}/scan", s.scanPage)
	protected.HandleFunc("POST /device/{name}/scan", s.scanPost)
	protected.HandleFunc("POST /device/{name}/scan/apply", s.scanApply)
	protected.HandleFunc("GET /device/{name}/interface/{iface...}", s.ifacePage)
	protected.HandleFunc("GET /device/{name}/obstruction.png", s.obstructionPNG)
	protected.HandleFunc("GET /report", s.report)
	protected.HandleFunc("GET /status", s.status)
	protected.HandleFunc("GET /logs", s.logs)
	protected.HandleFunc("GET /graph/{kind}", s.graph)
	protected.HandleFunc("POST /graph/renderer", s.postRenderer)
	protected.HandleFunc("POST /graph/{kind}/selection", s.postSelection)
	protected.HandleFunc("GET /api/v1/query", s.promQuery)
	protected.HandleFunc("GET /api/v1/query_range", s.promQueryRange)
	protected.HandleFunc("GET /api/v1/labels", s.promLabels)
	protected.HandleFunc("GET /api/v1/label/{name}/values", s.promLabelValues)
	protected.HandleFunc("GET /api/v1/series", s.promSeries)
	protected.HandleFunc("GET /api/v1/status/buildinfo", s.promBuildInfo)
	protected.HandleFunc("GET /keys", s.keysPage)
	protected.HandleFunc("POST /keys", s.keysPost)
	protected.HandleFunc("POST /api/keys", s.keysPost)
	protected.HandleFunc("POST /keys/{id}/delete", s.keysDelete)
	protected.HandleFunc("POST /api/keys/export", s.keysExport)
	protected.HandleFunc("GET /preflight", s.preflightPage)
	protected.HandleFunc("POST /preflight", s.preflightPost)
	protected.HandleFunc("POST /api/preflight", s.preflightPost)
	protected.HandleFunc("POST /preflight/install", s.installPost)
	protected.HandleFunc("POST /api/preflight/install", s.installPost)
	protected.HandleFunc("GET /config", s.configPage)
	protected.HandleFunc("POST /config/general", s.configGeneral)
	protected.HandleFunc("POST /config/auth", s.configAuth)
	protected.HandleFunc("POST /config/host", s.configHost)
	protected.HandleFunc("POST /config/target", s.configTarget)
	protected.HandleFunc("POST /config/target/delete", s.configTargetDelete)
	protected.HandleFunc("POST /config/target/interface", s.configTargetIface)
	protected.HandleFunc("POST /config/target/snmp-discover", s.configTargetSNMPDiscover)
	protected.HandleFunc("POST /config/check", s.configCheck)
	protected.HandleFunc("POST /config/check/delete", s.configCheckDelete)
	protected.HandleFunc("POST /config/starlink", s.configStarlink)
	protected.HandleFunc("POST /config/starlink/delete", s.configStarlinkDelete)
	protected.HandleFunc("POST /config/syslog", s.configSyslog)
	protected.HandleFunc("POST /config/traps", s.configTraps)
	protected.HandleFunc("POST /config/homegraphs", s.configHomeGraphs)
	protected.HandleFunc("POST /config/homegraphs/target", s.configHomeGraphPick)
	protected.HandleFunc("POST /config/rule", s.configRule)
	protected.HandleFunc("POST /config/rule/delete", s.configRuleDelete)
	protected.HandleFunc("GET /config/download", s.configDownload)
	protected.HandleFunc("POST /config/export", s.configExport)
	protected.HandleFunc("POST /config/upload", s.configUpload)
	protected.HandleFunc("POST /config/history/restore", s.configRestore)
	protected.HandleFunc("POST /config/named/save", s.configNamedSave)
	protected.HandleFunc("POST /config/named/restore", s.configNamedRestore)
	protected.HandleFunc("GET /api/config", s.configDownload)
	protected.HandleFunc("POST /api/config/target", s.configTarget)
	protected.HandleFunc("GET /api/config/history", s.configHistory)
	protected.HandleFunc("POST /api/config/history/restore", s.configRestore)
	protected.HandleFunc("POST /api/config/named", s.configNamedSave)
	protected.HandleFunc("POST /api/config/named/restore", s.configNamedRestore)
	protected.HandleFunc("GET /probe", s.probePage)
	protected.HandleFunc("POST /probe", s.probePost)
	protected.HandleFunc("POST /probe/apply", s.probeApply)
	protected.HandleFunc("POST /api/probe", s.probePost)
	protected.HandleFunc("POST /api/probe/apply", s.probeApply)

	root := http.NewServeMux()
	root.Handle("GET /static/", http.StripPrefix("/static/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-cache")
		s.static.ServeHTTP(w, r)
	})))
	root.HandleFunc("GET /favicon.ico", s.favicon)
	if s.login != nil {
		root.HandleFunc("GET /login", s.loginGet)
		root.HandleFunc("POST /login", s.loginPost)
		root.HandleFunc("POST /logout", s.logout)
	}
	root.Handle("/", s.authn.Wrap(protected))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", s.csp())
		if _, err := s.snapshotConfig(); err != nil {
			s.logf("config: %v", err)
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		root.ServeHTTP(w, r)
	})
}

func (s *Server) csp() string {
	frame := "'none'"
	if origin := grafanaOrigin(s.config().Grafana.URL); origin != "" {
		frame = origin
	}
	return "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; form-action 'self'; base-uri 'self'; frame-ancestors 'none'; frame-src " + frame
}

func grafanaOrigin(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") || strings.ContainsAny(u.Host, " ;") {
		return ""
	}
	return u.Scheme + "://" + u.Host
}

func (s *Server) render(w http.ResponseWriter, r *http.Request, name string, data any) {
	s.renderStatus(w, r, http.StatusOK, name, data)
}

func (s *Server) renderStatus(w http.ResponseWriter, r *http.Request, status int, name string, data any) {
	filled, err := s.withChrome(r, name, data)
	if err != nil {
		s.fail(w, name, err)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	if err := s.tmpl.ExecuteTemplate(w, name, filled); err != nil {
		s.logf("render %s: %v", name, err)
	}
}

func (s *Server) favicon(w http.ResponseWriter, r *http.Request) {
	b, err := assets.ReadFile("static/favicon.ico")
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "image/x-icon")
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(b)
}

func (s *Server) logf(format string, args ...any) {
	if s.log != nil {
		s.log.Printf(format, args...)
	}
}

func (s *Server) now() time.Time { return s.clock.Now() }

func (s *Server) location() *time.Location {
	s.mu.RLock()
	loc := s.loc
	s.mu.RUnlock()
	if loc != nil {
		return loc
	}
	return time.Local
}

func (s *Server) namedDir() string {
	if s.configs != "" {
		return s.configs
	}
	if s.path == "" {
		return ""
	}
	return config.NamedDir(s.path)
}

func (s *Server) interval() time.Duration {
	d, err := s.config().PollInterval()
	if err != nil || d <= 0 {
		return 30 * time.Second
	}
	return d
}

func (s *Server) user(r *http.Request) string {
	if s.login == nil || r == nil {
		return ""
	}
	name, ok := s.login.User(r)
	if !ok {
		return ""
	}
	return name
}

func (s *Server) known(name string) bool {
	if _, ok := findConfiguredTarget(s.config(), name); ok {
		return true
	}
	_, ok := findMonitor(s.config(), name)
	return ok
}

func (s *Server) stamp(t time.Time) (string, error) {
	if t.IsZero() {
		return "open", nil
	}
	return timefmt.Format(t, s.location(), s.config().Clock)
}
