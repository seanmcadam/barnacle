// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/seanmcadam/barnacle/internal/alert"
	"github.com/seanmcadam/barnacle/internal/auth"
	"github.com/seanmcadam/barnacle/internal/auth/local"
	"github.com/seanmcadam/barnacle/internal/auth/none"
	"github.com/seanmcadam/barnacle/internal/clock"
	"github.com/seanmcadam/barnacle/internal/collect"
	"github.com/seanmcadam/barnacle/internal/collect/dns"
	"github.com/seanmcadam/barnacle/internal/collect/hoststat"
	httpcheck "github.com/seanmcadam/barnacle/internal/collect/http"
	"github.com/seanmcadam/barnacle/internal/collect/ping"
	"github.com/seanmcadam/barnacle/internal/collect/smart"
	"github.com/seanmcadam/barnacle/internal/collect/snmp"
	"github.com/seanmcadam/barnacle/internal/collect/ssh"
	"github.com/seanmcadam/barnacle/internal/collect/starlink"
	"github.com/seanmcadam/barnacle/internal/collect/syslog"
	"github.com/seanmcadam/barnacle/internal/collect/trap"
	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/keystore"
	"github.com/seanmcadam/barnacle/internal/model"
	"github.com/seanmcadam/barnacle/internal/notify"
	"github.com/seanmcadam/barnacle/internal/notify/null"
	"github.com/seanmcadam/barnacle/internal/parse"
	"github.com/seanmcadam/barnacle/internal/preflight"
	"github.com/seanmcadam/barnacle/internal/storage"
	"github.com/seanmcadam/barnacle/internal/timefmt"
	"github.com/seanmcadam/barnacle/internal/web"
	gossh "golang.org/x/crypto/ssh"
)

func buildScheduler(cfg config.Config, store storage.Store, clk clock.Clock, logger *log.Logger, slots *ssh.Slots) (*collect.Scheduler, error) {
	return buildSchedulerWith(cfg, store, clk, logger, ping.Exec{}, snmp.GoSNMP{}, slots, ssh.ClientRunner{})
}

func buildSchedulerWith(cfg config.Config, store storage.Store, clk clock.Clock, logger *log.Logger, pinger ping.Pinger, dialer snmp.Dialer, slots *ssh.Slots, runner ssh.Runner) (*collect.Scheduler, error) {
	interval, cols, policies, n, err := planCollectors(cfg, store, clk, logger, pinger, dialer, slots, runner)
	if err != nil {
		return nil, err
	}
	return collect.New(collect.Options{
		Store: store, Notifier: n, Clock: clk, Interval: interval,
		Collectors: cols, Policies: policies, Log: logger,
	})
}

func planCollectors(cfg config.Config, store storage.Store, clk clock.Clock, logger *log.Logger, pinger ping.Pinger, dialer snmp.Dialer, slots *ssh.Slots, runner ssh.Runner) (time.Duration, []collect.Collector, map[string]collect.Policy, notify.Notifier, error) {
	n, err := notifierFrom(cfg, logger)
	if err != nil {
		return 0, nil, nil, nil, err
	}
	interval, err := cfg.PollInterval()
	if err != nil {
		return 0, nil, nil, nil, err
	}
	count, period, timeout, err := cfg.Ping.Burst()
	if err != nil {
		return 0, nil, nil, nil, err
	}
	checks := cfg.Checks()
	cols := make([]collect.Collector, 0, len(cfg.Targets)+len(checks)+len(cfg.Starlink)+1)
	policies := make(map[string]collect.Policy, len(cfg.Targets)+len(checks)+len(cfg.Starlink)+1)
	parents := cfg.Parents()
	for _, target := range cfg.Targets {
		if target.Disabled {
			continue
		}
		name := target.ScheduleName()
		var parts []collect.Collector
		if target.Pinged() {
			pingCol, err := ping.New(ping.Options{
				Name:    name,
				Address: target.Address,
				Count:   count,
				Period:  period,
				Timeout: timeout,
				Pinger:  pinger,
				Clock:   clk,
			})
			if err != nil {
				return 0, nil, nil, nil, err
			}
			parts = append(parts, pingCol)
		}
		if target.SNMP != nil {
			snmpCol, err := snmpCollector(target, dialer, clk)
			if err != nil {
				return 0, nil, nil, nil, err
			}
			parts = append(parts, snmpCol)
		}
		if target.SSH != nil {
			if target.SSH.BannerOn() {
				bannerCol, err := bannerCollector(target, clk)
				if err != nil {
					return 0, nil, nil, nil, err
				}
				parts = append(parts, bannerCol)
			}
			sshCol, err := sshCollector(target, slots, runner, clk)
			if err != nil {
				return 0, nil, nil, nil, err
			}
			parts = append(parts, sshCol)
			if target.SSH.SMART != nil && target.SSH.SMART.Enabled {
				smartCol, err := smartCollector(target, slots, runner, clk)
				if err != nil {
					return 0, nil, nil, nil, err
				}
				parts = append(parts, smartCol)
			}
		}
		if len(parts) == 0 {
			continue
		}
		col := joinCollectors(name, parts...)
		if target.SSH != nil {
			copied := target
			col = &recheck{name: name, inner: col, log: logger, run: func(ctx context.Context) {
				runPreflight(ctx, logger, copied, slots, runner)
			}}
		}
		cols = append(cols, col)
		policy := policyFor(target)
		policy.Parent = parents[name]
		policies[name] = policy
	}
	disabledCheck := disabledChecks(cfg)
	for _, check := range checks {
		if disabledCheck[check.Name] {
			continue
		}
		col, err := checkCollector(check, clk)
		if err != nil {
			return 0, nil, nil, nil, err
		}
		cols = append(cols, col)
		policies[col.Name()] = policyForCheck(check)
	}
	for _, dish := range cfg.Starlink {
		col, err := starlinkCollector(dish, clk)
		if err != nil {
			return 0, nil, nil, nil, err
		}
		cols = append(cols, col)
		policies[dish.Name] = collect.Policy{DownAfter: dish.DownAfter, UpAfter: dish.UpAfter}
	}
	if cfg.Host.Enabled {
		host, err := hoststat.New(hoststat.Options{
			Name:    config.HostName,
			Proc:    os.DirFS(cfg.Host.Proc),
			Sys:     os.DirFS(cfg.Host.Sys),
			Disks:   cfg.Host.Disks,
			SkipNet: cfg.Host.SkipNet,
			Clock:   clk,
		})
		if err != nil {
			return 0, nil, nil, nil, err
		}
		cols = append(cols, host)
		policies[config.HostName] = collect.Policy{DownAfter: 1, UpAfter: 1}
	}
	return interval, cols, policies, n, nil
}

// joined runs one target's checks in order. Ping is the join gate: a
// failed ping skips later parts. HTTP and DNS checks are separate
// collectors and still run when ping fails.
func joinCollectors(name string, parts ...collect.Collector) collect.Collector {
	if len(parts) == 1 {
		return parts[0]
	}
	return joined{name: name, parts: parts}
}

type joined struct {
	name  string
	parts []collect.Collector
}

func (j joined) Name() string { return j.name }

func (j joined) Identity() string {
	if len(j.parts) == 0 {
		return ""
	}
	return j.parts[0].Identity()
}

func (j joined) Collect(ctx context.Context) (collect.Result, error) {
	var out collect.Result
	var problems []error
	firstOK := true
	for i, part := range j.parts {
		// The device is unavailable. Downstream checks need a path to it,
		// so they are not started and they contribute nothing.
		if i > 0 && !firstOK {
			break
		}
		res, err := part.Collect(ctx)
		if err != nil {
			return collect.Result{}, err
		}
		if i == 0 {
			out.Success = res.Success
			firstOK = res.Success
		} else if !res.Success {
			// A later liveness part, such as the SSH banner check, can
			// mark the target down while ping still answers. Sample
			// collectors keep Success true and do not change this.
			out.Success = false
		}
		problems = append(problems, res.Problem)
		out.Samples = append(out.Samples, res.Samples...)
		out.Alerts = append(out.Alerts, res.Alerts...)
		out.Blobs = append(out.Blobs, res.Blobs...)
	}
	// Join every problem from a part that ran, so an SSH or SNMP error on
	// a reachable device is still logged and can trigger preflight.
	out.Problem = errors.Join(problems...)
	return out, nil
}

// Keep the compiler checking Identity on joined collectors.
var _ collect.Collector = joined{}
var _ collect.Collector = (*recheck)(nil)

type recheck struct {
	name  string
	inner collect.Collector
	log   *log.Logger
	once  sync.Once
	run   func(context.Context)
}

func (r *recheck) Name() string { return r.name }

func (r *recheck) Identity() string { return r.inner.Identity() }

func (r *recheck) Collect(ctx context.Context) (collect.Result, error) {
	res, err := r.inner.Collect(ctx)
	if err == nil && res.Problem != nil && strings.Contains(strings.ToLower(res.Problem.Error()), "permission denied") {
		r.once.Do(func() {
			if r.log != nil {
				r.log.Printf("ssh permission error on %s; running preflight", r.name)
			}
			if r.run != nil {
				r.run(ctx)
			}
		})
	}
	return res, err
}

func runPreflight(ctx context.Context, logger *log.Logger, target config.Target, slots *ssh.Slots, runner ssh.Runner) {
	if target.SSH == nil || slots == nil || runner == nil || logger == nil {
		return
	}
	slot, ok := slots.Get(target.ScheduleName())
	if !ok || slot.Signer == nil {
		logger.Printf("preflight %s: key is not loaded", target.ScheduleName())
		return
	}
	pub, err := sshPublic(slot.Signer)
	if err != nil {
		logger.Printf("preflight %s: %v", target.ScheduleName(), err)
		return
	}
	report, err := preflight.Run(ctx, runner, preflight.Request{
		Address: target.Address,
		Port:    target.SSH.Port,
		User:    target.SSH.User,
		Profile: target.SSH.Profile,
		Signer:  slot.Signer,
		Pinned:  slot.Pinned,
		Public:  pub,
		From:    target.SSH.From,
		SMART:   target.SSH.SMART != nil && target.SSH.SMART.Enabled,
		Timeout: 15 * time.Second,
	})
	if err != nil {
		logger.Printf("preflight %s: %v", target.ScheduleName(), err)
		return
	}
	for _, check := range report.Checks {
		if check.Status == preflight.StatusFail || check.Status == preflight.StatusWarn {
			logger.Printf("preflight %s %s %s: %s", target.ScheduleName(), check.Name, check.Status, check.Detail)
		}
	}
}

func sshPublic(signer gossh.Signer) (string, error) {
	return string(gossh.MarshalAuthorizedKey(signer.PublicKey())), nil
}

func bannerCollector(target config.Target, clk clock.Clock) (*ssh.Banner, error) {
	raw := target.SSH.BannerTimeout
	if raw == "" {
		raw = config.DefaultSSHBannerTimeout
	}
	timeout, err := time.ParseDuration(raw)
	if err != nil {
		return nil, err
	}
	return ssh.NewBanner(ssh.BannerOptions{
		Name: target.ScheduleName(), Address: target.Address, Port: target.SSH.Port,
		Timeout: timeout, Clock: clk,
	})
}

func sshCollector(target config.Target, slots *ssh.Slots, runner ssh.Runner, clk clock.Clock) (*ssh.Collector, error) {
	timeout, err := time.ParseDuration(target.SSH.Timeout)
	if err != nil {
		return nil, err
	}
	return ssh.New(ssh.Options{
		Name: target.ScheduleName(), Address: target.Address, Port: target.SSH.Port,
		User: target.SSH.User, Profile: target.SSH.Profile, Timeout: timeout,
		Slots: slots, Runner: runner, Clock: clk,
	})
}

func smartCollector(target config.Target, slots *ssh.Slots, runner ssh.Runner, clk clock.Clock) (*smart.Collector, error) {
	timeout, err := time.ParseDuration(target.SSH.Timeout)
	if err != nil {
		return nil, err
	}
	interval, err := time.ParseDuration(target.SSH.SMART.Interval)
	if err != nil {
		return nil, err
	}
	var temp *alert.Threshold
	if target.SSH.SMART.Temperature != nil {
		temp = &alert.Threshold{Warn: target.SSH.SMART.Temperature.Warn, Critical: target.SSH.SMART.Temperature.Critical}
	}
	return smart.New(smart.Options{
		Name: target.ScheduleName(), Address: target.Address, Port: target.SSH.Port,
		User: target.SSH.User, Profile: target.SSH.Profile, Timeout: timeout,
		Interval: interval, Temperature: temp, Slots: slots, Runner: runner, Clock: clk,
	})
}

func snmpCollector(target config.Target, dialer snmp.Dialer, clk clock.Clock) (*snmp.Collector, error) {
	timeout, err := time.ParseDuration(target.SNMP.Timeout)
	if err != nil {
		return nil, err
	}
	ifaces := make([]snmp.Iface, len(target.SNMP.Interfaces))
	for i, iface := range target.SNMP.Interfaces {
		ifaces[i] = snmp.Iface{Name: iface.Name, Index: iface.Index}
	}
	return snmp.New(snmp.Options{
		Name: target.ScheduleName(),
		Target: snmp.Target{
			Address:      target.Address,
			Port:         uint16(target.SNMP.Port),
			Version:      target.SNMP.Version,
			Community:    target.SNMP.Community,
			User:         target.SNMP.User,
			AuthProtocol: target.SNMP.AuthProtocol,
			AuthPass:     target.SNMP.AuthPass,
			PrivProtocol: target.SNMP.PrivProtocol,
			PrivPass:     target.SNMP.PrivPass,
			Timeout:      timeout,
			Retries:      target.SNMP.Retries,
		},
		Interfaces: ifaces,
		Dialer:     dialer,
		Clock:      clk,
	})
}

func policyFor(target config.Target) collect.Policy {
	policy := collect.Policy{DownAfter: target.DownAfter, UpAfter: target.UpAfter}
	if target.Latency != nil {
		policy.Metrics = append(policy.Metrics, collect.Metric{
			Series:    ping.SeriesRTTAvg,
			Name:      alert.NameLatency,
			Threshold: alert.Threshold{Warn: target.Latency.Warn, Critical: target.Latency.Critical},
		})
	}
	if target.Loss != nil {
		policy.Metrics = append(policy.Metrics, collect.Metric{
			Series:    ping.SeriesLoss,
			Name:      alert.NameLoss,
			Threshold: alert.Threshold{Warn: target.Loss.Warn, Critical: target.Loss.Critical},
		})
	}
	if target.Unreachable != nil {
		policy.Metrics = append(policy.Metrics, collect.Metric{
			Series:    ping.SeriesUnreachable,
			Name:      alert.NameUnreachable,
			Threshold: alert.Threshold{Warn: target.Unreachable.Warn, Critical: target.Unreachable.Critical},
		})
	}
	if target.SNMP != nil {
		for _, iface := range target.SNMP.Interfaces {
			// Match the interface on this poll's samples. The collector
			// writes the canonical IP after lookup; baking a plan-time
			// hostname or a failed lookup into the label misses those rows.
			labels := []model.Label{
				{Name: model.LabelInterface, Value: iface.Name},
			}
			if iface.Bandwidth != nil {
				th := alert.Threshold{Warn: iface.Bandwidth.Warn, Critical: iface.Bandwidth.Critical}
				policy.Metrics = append(policy.Metrics,
					collect.Metric{Series: model.MetricIfInOctets, Labels: labels, Name: "bandwidth-in/" + iface.Name, Threshold: th},
					collect.Metric{Series: model.MetricIfOutOctets, Labels: append([]model.Label(nil), labels...), Name: "bandwidth-out/" + iface.Name, Threshold: th},
				)
			}
			if iface.Errors != nil {
				th := alert.Threshold{Warn: iface.Errors.Warn, Critical: iface.Errors.Critical}
				policy.Metrics = append(policy.Metrics,
					collect.Metric{Series: model.MetricIfInErrors, Labels: append([]model.Label(nil), labels...), Name: "errors-in/" + iface.Name, Threshold: th},
					collect.Metric{Series: model.MetricIfOutErrors, Labels: append([]model.Label(nil), labels...), Name: "errors-out/" + iface.Name, Threshold: th},
				)
			}
		}
	}
	return policy
}

func starlinkCollector(dish config.StarlinkDish, clk clock.Clock) (*starlink.Collector, error) {
	timeout, err := time.ParseDuration(dish.Timeout)
	if err != nil {
		return nil, err
	}
	statusEvery, err := time.ParseDuration(dish.StatusInterval)
	if err != nil {
		return nil, err
	}
	historyEvery, err := time.ParseDuration(dish.HistoryInterval)
	if err != nil {
		return nil, err
	}
	mapEvery, err := time.ParseDuration(dish.MapInterval)
	if err != nil {
		return nil, err
	}
	return starlink.New(starlink.Options{
		Name: dish.Name, Address: dish.Address, SourceIP: dish.SourceIP,
		Timeout: timeout, StatusInterval: statusEvery,
		HistoryInterval: historyEvery, MapInterval: mapEvery, Clock: clk,
	})
}

func checkCollector(check config.Check, clk clock.Clock) (collect.Collector, error) {
	timeout, err := time.ParseDuration(check.Timeout)
	if err != nil {
		return nil, err
	}
	switch check.Kind {
	case config.KindDNS:
		return dns.New(dns.Options{
			Name:     check.Name,
			Check:    check.Name,
			Server:   check.Server,
			Query:    check.Query,
			Type:     check.Type,
			Expected: check.Expected,
			Timeout:  timeout,
			Liveness: check.Liveness,
			Clock:    clk,
		})
	case config.KindHTTP:
		kind, expr := "", ""
		if check.Match != nil {
			kind = check.Match.Kind
			expr = check.Match.Expr
		}
		return httpcheck.New(httpcheck.Options{
			Name:            check.Name,
			Check:           check.Name,
			URL:             check.URL,
			Method:          check.Method,
			Status:          check.Status,
			Timeout:         timeout,
			FollowRedirects: check.FollowRedirects,
			MatchKind:       kind,
			Match:           expr,
			SkipVerify:      check.SkipVerify,
			Liveness:        check.Liveness,
			Clock:           clk,
		})
	default:
		return nil, fmt.Errorf("barnacle: check %s kind %q", check.Name, check.Kind)
	}
}

func policyForCheck(check config.Check) collect.Policy {
	policy := collect.Policy{DownAfter: check.DownAfter, UpAfter: check.UpAfter}
	// Match the check on this poll's samples. The collector writes the
	// canonical IP after lookup; a plan-time hostname misses those rows.
	labels := []model.Label{
		{Name: model.LabelCheck, Value: check.Name},
	}
	if !check.Liveness {
		policy.Metrics = append(policy.Metrics, collect.Metric{
			Series:    model.MetricProbeFail,
			Labels:    append([]model.Label(nil), labels...),
			Name:      alert.NameCheck,
			Threshold: alert.Threshold{Warn: 1, Critical: 1},
		})
	}
	if check.Slow != nil {
		policy.Metrics = append(policy.Metrics, collect.Metric{
			Series:    model.MetricHTTPTotal,
			Labels:    append([]model.Label(nil), labels...),
			Name:      alert.NameSlow,
			Threshold: alert.Threshold{Warn: check.Slow.Warn, Critical: check.Slow.Critical},
		})
	}
	if check.CertDays != nil {
		policy.Metrics = append(policy.Metrics, collect.Metric{
			Series:    model.MetricHTTPCertDays,
			Labels:    append([]model.Label(nil), labels...),
			Name:      alert.NameCertExpiry,
			Threshold: alert.Threshold{Warn: check.CertDays.Warn, Critical: check.CertDays.Critical, Below: true},
		})
	}
	return policy
}

func namedConfigDir(path string) string {
	if dir := os.Getenv("BARNACLE_CONFIGS"); dir != "" {
		return dir
	}
	return config.NamedDir(path)
}

func buildWeb(cfg config.Config, path string, store storage.Store, clk clock.Clock, persistent bool, logger *log.Logger, keys keystore.KeyStore, slots *ssh.Slots) (*web.Server, error) {
	loc, err := timefmt.LoadZone(cfg.Timezone)
	if err != nil {
		return nil, err
	}
	authenticator, login, err := buildAuth(cfg, clk)
	if err != nil {
		return nil, err
	}
	return web.New(web.Options{
		Store:      store,
		Config:     cfg,
		Clock:      clk,
		Location:   loc,
		Persistent: persistent,
		Auth:       authenticator,
		Login:      login,
		Log:        logger,
		ConfigPath: path,
		Keys:       keys,
		SSH:        slots,
		Runner:     ssh.ClientRunner{},
		Extra: []web.StatusItem{
			{Class: "status-editor", Text: "config", Href: "/config"},
			{Class: "status-probe", Text: "probe", Href: "/probe"},
			{Class: "status-keys", Text: "keys", Href: "/keys"},
			{Class: "status-preflight", Text: "preflight", Href: "/preflight"},
		},
		Configs: namedConfigDir(path),
	})
}

func buildAuth(cfg config.Config, clk clock.Clock) (auth.Authenticator, auth.Login, error) {
	switch cfg.Auth.Mode {
	case "", config.AuthNone:
		return none.Authenticator{}, nil, nil
	case config.AuthLocal:
		users := make([]local.User, len(cfg.Auth.Users))
		for i, user := range cfg.Auth.Users {
			users[i] = local.User{Name: user.Name, Hash: user.PasswordHash}
		}
		a, err := local.New(local.Options{Users: users, Clock: clk, SecureCookies: cfg.SecureCookies})
		if err != nil {
			return nil, nil, err
		}
		return a, a, nil
	default:
		return nil, nil, fmt.Errorf("barnacle: auth %q", cfg.Auth.Mode)
	}
}

func notifierFrom(cfg config.Config, logger *log.Logger) (notify.Notifier, error) {
	switch cfg.Notifier {
	case "", config.NotifierNull:
		return null.Notifier{Debug: debugEnabled(), Log: logger}, nil
	default:
		return nil, fmt.Errorf("barnacle: notifier %q", cfg.Notifier)
	}
}

// listener is a syslog or trap receiver. It writes to the store and does
// not read it. Bind opens the socket. Serve blocks until ctx is cancelled.
type listener interface {
	Bind() error
	Serve(ctx context.Context) error
	Close() error
}

func buildReceivers(cfg config.Config, store storage.Store, clk clock.Clock, sched *collect.Scheduler, logger *log.Logger) ([]listener, error) {
	rules, err := compileRules(cfg.Rules)
	if err != nil {
		return nil, err
	}
	var out []listener
	if cfg.Syslog.On() {
		out = append(out, &syslog.Receiver{
			UDP:    cfg.Syslog.UDP,
			TCP:    cfg.Syslog.TCP,
			Store:  store,
			Clock:  clk,
			Rules:  rules,
			Alerts: sched,
			Log:    logger,
		})
	}
	if cfg.Traps.On() {
		out = append(out, &trap.Receiver{
			Listen:   cfg.Traps.Listen,
			Store:    store,
			Clock:    clk,
			Rules:    rules,
			Alerts:   sched,
			Links:    sched,
			Devices:  trapDevices(cfg),
			Security: trapSecurity(cfg.Traps),
			Log:      logger,
		})
	}
	return out, nil
}

func compileRules(rules []config.Rule) ([]alert.Rule, error) {
	specs := make([]alert.RuleSpec, len(rules))
	for i, rule := range rules {
		specs[i] = alert.RuleSpec{
			Name:     rule.Name,
			Host:     rule.Host,
			Severity: rule.Severity,
			Facility: rule.Facility,
			OID:      rule.OID,
			Message:  rule.Message,
		}
	}
	return alert.Compile(specs)
}

func trapDevices(cfg config.Config) []trap.Device {
	var devices []trap.Device
	for _, target := range cfg.Targets {
		if target.Disabled || target.SNMP == nil {
			continue
		}
		dev := trap.Device{Name: target.ScheduleName(), Address: target.Address}
		for _, iface := range target.SNMP.Interfaces {
			dev.Ifaces = append(dev.Ifaces, trap.Iface{Name: iface.Name, Index: iface.Index})
		}
		if len(dev.Ifaces) > 0 {
			devices = append(devices, dev)
		}
	}
	return devices
}

func trapSecurity(cfg config.Traps) parse.Security {
	return parse.Security{
		Community:    cfg.Community,
		User:         cfg.User,
		AuthProtocol: cfg.AuthProtocol,
		AuthPass:     cfg.AuthPass,
		PrivProtocol: cfg.PrivProtocol,
		PrivPass:     cfg.PrivPass,
		EngineID:     cfg.EngineID,
	}
}

func disabledChecks(cfg config.Config) map[string]bool {
	out := map[string]bool{}
	for _, target := range cfg.Targets {
		if !target.Disabled {
			continue
		}
		for _, check := range target.Checks {
			out[check.Name] = true
		}
	}
	return out
}

// identityLookup resolves a hostname for monitorIdentity. Tests replace
// it with a fake. Nil uses the host resolver.
var identityLookup collect.LookupIP

func monitorIdentity(address string) string {
	if id := collect.LiteralIdentity(address); id != "" {
		return id
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	id, err := collect.ResolveIdentity(ctx, address, identityLookup)
	if err != nil {
		return ""
	}
	return id
}

func debugEnabled() bool {
	switch os.Getenv("BARNACLE_DEBUG") {
	case "1", "true", "TRUE":
		return true
	default:
		return false
	}
}
