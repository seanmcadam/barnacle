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

	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/timefmt"
)

// ApplyFunc installs cfg on the running collectors and receivers.
// Restart lists changes that stay on disk until the process starts again.
type ApplyFunc func(context.Context, config.Config) (ApplyResult, error)

// ApplyResult is what a hot reload could not switch.
type ApplyResult struct {
	Restart []string
}

func (s *Server) snapshotConfig() (config.Config, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return roundTripConfig(s.cfg)
}

func (s *Server) config() config.Config {
	cfg, err := s.snapshotConfig()
	if err != nil {
		s.logf("config: %v", err)
		return config.Config{}
	}
	return cfg
}

func (s *Server) updateConfig(fn func(*config.Config) error) error {
	_, err := s.commit(context.Background(), fn)
	return err
}

// SetApply installs the hot-reload hook. It is called once at startup,
// before requests are served.
func (s *Server) SetApply(fn ApplyFunc) {
	s.mu.Lock()
	s.apply = fn
	s.mu.Unlock()
}

// commit writes the config file and reloads collectors.
// saveMu orders overlapping commits. mu is held only to publish cfg, so a
// password hash or collector reload does not block readers.
func (s *Server) commit(ctx context.Context, fn func(*config.Config) error) (ApplyResult, error) {
	s.saveMu.Lock()
	defer s.saveMu.Unlock()

	s.mu.RLock()
	path := s.path
	apply := s.apply
	current := s.cfg
	s.mu.RUnlock()
	if path == "" {
		return ApplyResult{}, errNoConfig
	}
	prev, err := roundTripConfig(current)
	if err != nil {
		return ApplyResult{}, err
	}
	next, err := roundTripConfig(current)
	if err != nil {
		return ApplyResult{}, err
	}
	if err := fn(&next); err != nil {
		return ApplyResult{}, err
	}
	// Marshal no longer writes defaults into next. Apply and the file both
	// need the prepared document, which is what Unmarshal returns.
	raw, err := config.Marshal(next)
	if err != nil {
		return ApplyResult{}, err
	}
	normalized, err := config.Unmarshal(raw)
	if err != nil {
		return ApplyResult{}, err
	}
	next = normalized
	var note ApplyResult
	if apply != nil {
		note, err = apply(ctx, next)
		if err != nil {
			// The file is still prev. Put collectors and SSH slots back
			// there too, including when Apply failed after publishing some
			// of the new config.
			_, _ = apply(ctx, prev)
			return ApplyResult{}, err
		}
	}
	if err := config.SaveKeeping(path, next, s.clock.Now()); err != nil {
		if apply != nil {
			_, _ = apply(ctx, prev)
		}
		return ApplyResult{}, err
	}
	// next is already the prepared document Apply installed and
	// SaveKeeping wrote. Publishing it keeps s.cfg aligned with disk
	// and the live collectors without a second read of the file.
	loc, locErr := timefmt.LoadZone(next.Timezone)
	s.mu.Lock()
	s.cfg = next
	if locErr == nil {
		s.loc = loc
	}
	s.mu.Unlock()
	return note, nil
}

type errNoPath struct{}

func (errNoPath) Error() string { return "web: no config path" }

var errNoConfig = errNoPath{}

// roundTripConfig copies cfg through JSON so a new pointer field cannot
// alias the stored config. Marshal runs on the detached copy. A config the
// pages still render, but Marshal rejects, is returned as that copy.
func roundTripConfig(cfg config.Config) (config.Config, error) {
	data, err := json.Marshal(cfg)
	if err != nil {
		return config.Config{}, err
	}
	var detached config.Config
	if err := json.Unmarshal(data, &detached); err != nil {
		return config.Config{}, err
	}
	normalized, err := config.Marshal(detached)
	if err == nil {
		out, err := config.Unmarshal(normalized)
		if err == nil {
			return out, nil
		}
	}
	var raw config.Config
	if err := json.Unmarshal(data, &raw); err != nil {
		return config.Config{}, err
	}
	return raw, nil
}
