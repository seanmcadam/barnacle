// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package main

import (
	"fmt"
	"log"
	"os"

	"github.com/seanmcadam/barnacle/internal/alert"
	"github.com/seanmcadam/barnacle/internal/auth"
	"github.com/seanmcadam/barnacle/internal/auth/local"
	"github.com/seanmcadam/barnacle/internal/auth/none"
	"github.com/seanmcadam/barnacle/internal/clock"
	"github.com/seanmcadam/barnacle/internal/collect"
	"github.com/seanmcadam/barnacle/internal/collect/ping"
	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/notify"
	"github.com/seanmcadam/barnacle/internal/notify/null"
	"github.com/seanmcadam/barnacle/internal/storage"
	"github.com/seanmcadam/barnacle/internal/timefmt"
	"github.com/seanmcadam/barnacle/internal/web"
)

func buildScheduler(cfg config.Config, store storage.Store, clk clock.Clock, logger *log.Logger) (*collect.Scheduler, error) {
	n, err := notifierFrom(cfg, logger)
	if err != nil {
		return nil, err
	}
	interval, err := cfg.PollInterval()
	if err != nil {
		return nil, err
	}
	count, period, timeout, err := cfg.Ping.Burst()
	if err != nil {
		return nil, err
	}
	cols := make([]collect.Collector, 0, len(cfg.Targets))
	policies := make(map[string]collect.Policy, len(cfg.Targets))
	pinger := ping.Exec{}
	for _, target := range cfg.Targets {
		col, err := ping.New(ping.Options{
			Name:    target.Name,
			Address: target.Address,
			Count:   count,
			Period:  period,
			Timeout: timeout,
			Pinger:  pinger,
			Clock:   clk,
		})
		if err != nil {
			return nil, err
		}
		cols = append(cols, col)
		policies[target.Name] = policyFor(target)
	}
	return collect.New(collect.Options{
		Store:      store,
		Notifier:   n,
		Clock:      clk,
		Interval:   interval,
		Collectors: cols,
		Policies:   policies,
		Log:        logger,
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
	return policy
}

func buildWeb(cfg config.Config, store storage.Store, clk clock.Clock, persistent bool, logger *log.Logger) (*web.Server, error) {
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
		a, err := local.New(local.Options{Users: users, Clock: clk})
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

func debugEnabled() bool {
	switch os.Getenv("BARNACLE_DEBUG") {
	case "1", "true", "TRUE":
		return true
	default:
		return false
	}
}
