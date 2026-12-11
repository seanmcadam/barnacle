// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package ping

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os/exec"
	"strconv"
	"time"
)

// Spec is one fping -C burst.
type Spec struct {
	Address string
	Count   int
	Period  time.Duration
	Timeout time.Duration
}

// Pinger runs one burst and returns the summary text.
// fping writes the -C summary to stderr. Implementations return that
// text. Exit status 1 (some hosts unreachable) and 2 (name not found)
// are results, not errors. Tests use a canned Pinger.
type Pinger interface {
	Ping(ctx context.Context, spec Spec) ([]byte, error)
}

// Exec runs the fping binary.
// Path defaults to "fping". The burst is IPv4 unless Address is an IPv6
// literal. Retries are disabled so Count is the number of probes.
type Exec struct {
	Path string
}

var _ Pinger = Exec{}

// Ping runs fping -C. The returned bytes are the summary lines.
func (e Exec) Ping(ctx context.Context, spec Spec) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if spec.Address == "" || spec.Count < 1 {
		return nil, errors.New("ping: address and count are required")
	}
	period := spec.Period.Milliseconds()
	timeout := spec.Timeout.Milliseconds()
	if period < 1 || timeout < 1 {
		return nil, errors.New("ping: period and timeout must be at least 1ms")
	}
	path := e.Path
	if path == "" {
		path = "fping"
	}
	family := "-4"
	if ip := net.ParseIP(spec.Address); ip != nil && ip.To4() == nil {
		family = "-6"
	}
	args := []string{
		family,
		"-C", strconv.Itoa(spec.Count),
		"-q",
		"-r", "0",
		"-p", strconv.FormatInt(period, 10),
		"-t", strconv.FormatInt(timeout, 10),
		spec.Address,
	}
	budget := time.Duration(spec.Count)*(spec.Period+spec.Timeout) + 2*time.Second
	runCtx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	cmd := exec.CommandContext(runCtx, path, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if runCtx.Err() != nil {
		return nil, fmt.Errorf("ping: %w", runCtx.Err())
	}
	return classify(err, summary(stdout.Bytes(), stderr.Bytes()))
}

func summary(stdout, stderr []byte) []byte {
	if bytes.Contains(stderr, []byte(" : ")) {
		return stderr
	}
	if bytes.Contains(stdout, []byte(" : ")) {
		return stdout
	}
	out := make([]byte, 0, len(stderr)+len(stdout))
	out = append(out, stderr...)
	out = append(out, stdout...)
	return out
}

func classify(err error, out []byte) ([]byte, error) {
	if err == nil {
		return out, nil
	}
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		switch exit.ExitCode() {
		case 1, 2:
			return out, nil
		default:
			return out, fmt.Errorf("ping: fping: %w", err)
		}
	}
	return nil, fmt.Errorf("ping: %w", err)
}
