// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package web

import (
	"fmt"
	"net/url"
	"strings"

	"github.com/seanmcadam/barnacle/internal/config"
)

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
