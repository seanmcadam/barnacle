// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package config

import (
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
)

const (
	// KindStarlink is a Starlink dish gRPC collector.
	KindStarlink = "starlink"
	// DefaultStarlinkAddress is the dish gRPC endpoint when address is empty.
	DefaultStarlinkAddress = "192.168.100.1:9200"
	// DefaultStarlinkStatusInterval is the get_status poll period.
	DefaultStarlinkStatusInterval = "15s"
	// DefaultStarlinkHistoryInterval is the get_history poll period.
	DefaultStarlinkHistoryInterval = "5m"
	// DefaultStarlinkMapInterval is the obstruction-map poll period.
	DefaultStarlinkMapInterval = "1h"
	// DefaultStarlinkTimeout is one Handle RPC budget.
	DefaultStarlinkTimeout = "5s"
)

// StarlinkDish is one named dish collector. Address is host:port so several
// dishes can sit behind NAT. SourceIP, when set, binds the outbound dialer.
type StarlinkDish struct {
	Name            string `json:"name"`
	Address         string `json:"address"`
	SourceIP        string `json:"sourceIp,omitempty"`
	Display         string `json:"display"`
	DownAfter       int    `json:"downAfter"`
	UpAfter         int    `json:"upAfter"`
	Timeout         string `json:"timeout"`
	StatusInterval  string `json:"statusInterval"`
	HistoryInterval string `json:"historyInterval"`
	MapInterval     string `json:"mapInterval"`
}

func (d *StarlinkDish) prepare() {
	if d.Address == "" {
		d.Address = DefaultStarlinkAddress
	}
	if d.Display == "" {
		d.Display = DisplayStatus
	}
	if d.DownAfter == 0 {
		d.DownAfter = DefaultDownAfter
	}
	if d.UpAfter == 0 {
		d.UpAfter = DefaultUpAfter
	}
	if d.Timeout == "" {
		d.Timeout = DefaultStarlinkTimeout
	}
	if d.StatusInterval == "" {
		d.StatusInterval = DefaultStarlinkStatusInterval
	}
	if d.HistoryInterval == "" {
		d.HistoryInterval = DefaultStarlinkHistoryInterval
	}
	if d.MapInterval == "" {
		d.MapInterval = DefaultStarlinkMapInterval
	}
}

func (d StarlinkDish) validate() error {
	if d.DownAfter < 1 || d.UpAfter < 1 {
		return fmt.Errorf("config: starlink %s downAfter %d upAfter %d", d.Name, d.DownAfter, d.UpAfter)
	}
	if err := validDisplay(d.Display); err != nil {
		return fmt.Errorf("config: starlink %s %w", d.Name, err)
	}
	host, err := validStarlinkAddress(d.Address)
	if err != nil {
		return fmt.Errorf("config: starlink %s %w", d.Name, err)
	}
	if err := validStarlinkSourceIP(d.SourceIP, host); err != nil {
		return fmt.Errorf("config: starlink %s %w", d.Name, err)
	}
	if err := positiveDuration(d.Name+" timeout", d.Timeout, 100*time.Millisecond, time.Minute); err != nil {
		return err
	}
	if err := positiveDuration(d.Name+" statusInterval", d.StatusInterval, MinInterval, 24*time.Hour); err != nil {
		return err
	}
	if err := positiveDuration(d.Name+" historyInterval", d.HistoryInterval, MinInterval, 24*time.Hour); err != nil {
		return err
	}
	if err := positiveDuration(d.Name+" mapInterval", d.MapInterval, MinInterval, 24*time.Hour); err != nil {
		return err
	}
	return nil
}

func validStarlinkAddress(address string) (string, error) {
	if address == "" || len(address) > 256 {
		return "", fmt.Errorf("address %q", address)
	}
	host, port, err := net.SplitHostPort(address)
	if err != nil || host == "" {
		return "", fmt.Errorf("address %q", address)
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return "", fmt.Errorf("address %q", address)
	}
	if ip := net.ParseIP(host); ip != nil {
		return host, nil
	}
	if err := validStarlinkHost(host); err != nil {
		return "", fmt.Errorf("address %q", address)
	}
	return host, nil
}

func validStarlinkHost(host string) error {
	if host == "" || len(host) > 253 || strings.HasPrefix(host, "-") {
		return fmt.Errorf("host %q", host)
	}
	for _, r := range host {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case r == '.' || r == '-' || r == '_':
		default:
			return fmt.Errorf("host %q", host)
		}
	}
	return nil
}

func validStarlinkSourceIP(source, host string) error {
	if source == "" {
		return nil
	}
	ip := net.ParseIP(source)
	if ip == nil {
		return fmt.Errorf("sourceIp %q", source)
	}
	target := net.ParseIP(host)
	if target == nil {
		return nil
	}
	src4, dst4 := ip.To4() != nil, target.To4() != nil
	if src4 != dst4 {
		return fmt.Errorf("sourceIp %q does not match address family of %s", source, host)
	}
	return nil
}
