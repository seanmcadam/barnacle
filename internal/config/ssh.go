// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package config

import (
	"fmt"
	"strings"
	"time"
)

func (k KeyRef) validate() error {
	switch k.Profile {
	case "", ProfileLinux, ProfileMacOS, ProfileWindows:
	default:
		return fmt.Errorf("config: key %s profile %q", k.ID, k.Profile)
	}
	if err := validFrom(k.From); err != nil {
		return fmt.Errorf("config: key %s %w", k.ID, err)
	}
	return nil
}

func (s SSH) validate(target string, keyIDs map[string]struct{}) error {
	if err := validSSHUser(s.User); err != nil {
		return fmt.Errorf("config: %s %w", target, err)
	}
	if s.Port < 1 || s.Port > 65535 {
		return fmt.Errorf("config: %s ssh port %d", target, s.Port)
	}
	if err := ValidKeyID(s.KeyID); err != nil {
		return err
	}
	if _, ok := keyIDs[s.KeyID]; !ok {
		return fmt.Errorf("config: %s ssh key %q is not in keyStore.keys", target, s.KeyID)
	}
	switch s.Profile {
	case ProfileLinux, ProfileMacOS, ProfileWindows:
	default:
		return fmt.Errorf("config: %s ssh profile %q", target, s.Profile)
	}
	if err := validFingerprint(s.HostKey); err != nil {
		return fmt.Errorf("config: %s %w", target, err)
	}
	if err := positiveDuration(target+" ssh.timeout", s.Timeout, time.Second, 2*time.Minute); err != nil {
		return err
	}
	if s.BannerTimeout != "" {
		if err := positiveDuration(target+" ssh.bannerTimeout", s.BannerTimeout, 100*time.Millisecond, time.Minute); err != nil {
			return err
		}
	}
	if err := validFrom(s.From); err != nil {
		return fmt.Errorf("config: %s %w", target, err)
	}
	if s.SMART != nil {
		if err := positiveDuration(target+" smart.interval", s.SMART.Interval, time.Minute, 24*time.Hour); err != nil {
			return err
		}
		if err := validBoundedThreshold(target+" smart.temperature", s.SMART.Temperature, maxTemperatureC); err != nil {
			return err
		}
	}
	return nil
}

func validSSHUser(user string) error {
	if user == "" || len(user) > 64 || strings.Contains(user, "..") {
		return fmt.Errorf("ssh user %q", user)
	}
	for _, r := range user {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case r == '-' || r == '_' || r == '.' || r == '@' || r == '\\':
		default:
			return fmt.Errorf("ssh user %q", user)
		}
	}
	return nil
}

func validFingerprint(fp string) error {
	if fp == "" {
		return nil
	}
	const prefix = "SHA256:"
	if !strings.HasPrefix(fp, prefix) || len(fp) != len(prefix)+43 {
		return fmt.Errorf("host key %q", fp)
	}
	for _, r := range fp[len(prefix):] {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '+', r == '/':
		default:
			return fmt.Errorf("host key %q", fp)
		}
	}
	return nil
}

func validFrom(from string) error {
	if from == "" {
		return nil
	}
	if len(from) > 256 {
		return fmt.Errorf("ssh from %q", from)
	}
	for _, part := range strings.Split(from, ",") {
		if err := validFromToken(part); err != nil {
			return fmt.Errorf("ssh from %q", from)
		}
	}
	return nil
}
