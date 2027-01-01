// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package ssh

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"syscall"
	"time"

	"github.com/seanmcadam/barnacle/internal/clock"
	"github.com/seanmcadam/barnacle/internal/collect"
	"github.com/seanmcadam/barnacle/internal/model"
)

const (
	bannerPrefix   = "SSH-"
	bannerMaxLine  = 255
	bannerMaxLines = 16
)

// BannerReason is the short liveness reason stored for a failed probe.
const (
	BannerTimeout = "ssh banner timeout"
	BannerReset   = "ssh banner reset"
	BannerRefused = "ssh banner refused"
	BannerInvalid = "ssh banner invalid"
)

// BannerOptions configures the SSH banner liveness collector.
// Timeout default is 5s. Clock nil uses the host clock.
type BannerOptions struct {
	Name    string
	Address string
	Port    int
	Timeout time.Duration
	Lookup  collect.LookupIP
	Clock   clock.Clock
}

// Banner connects to the SSH port and requires a banner starting with
// SSH- within Timeout. It does not log in and does not check a host key:
// the banner is read before key exchange.
type Banner struct {
	name     string
	identity string
	address  string
	port     int
	timeout  time.Duration
	lookup   collect.LookupIP
	clock    clock.Clock
}

var _ collect.Collector = (*Banner)(nil)

// NewBanner returns a banner liveness collector.
func NewBanner(opt BannerOptions) (*Banner, error) {
	if opt.Name == "" || opt.Address == "" {
		return nil, errors.New("ssh: banner name and address are required")
	}
	port := opt.Port
	if port == 0 {
		port = 22
	}
	timeout := opt.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	clk := opt.Clock
	if clk == nil {
		clk = clock.Real{}
	}
	return &Banner{
		name: opt.Name, identity: collect.LiteralIdentity(opt.Address),
		address: opt.Address, port: port, timeout: timeout, lookup: opt.Lookup, clock: clk,
	}, nil
}

// Name is the target name. The scheduler joins this collector with ping.
func (b *Banner) Name() string { return b.name }

// Identity is the canonical IP written on banner samples.
func (b *Banner) Identity() string { return b.identity }

// Collect dials the SSH port and reads the identification banner.
// A cancelled context is returned and nothing is stored. Any other
// failure is Success false so the joined target can go down.
func (b *Banner) Collect(ctx context.Context) (collect.Result, error) {
	if err := ctx.Err(); err != nil {
		return collect.Result{}, err
	}
	if id, err := collect.ResolveIdentity(ctx, b.address, b.lookup); err != nil {
		if ctx.Err() != nil {
			return collect.Result{}, ctx.Err()
		}
		return b.fail(err), nil
	} else {
		b.identity = id
	}
	err := ProbeBanner(ctx, b.address, b.port, b.timeout)
	if err != nil {
		if errors.Is(ctx.Err(), context.Canceled) {
			return collect.Result{}, ctx.Err()
		}
		return b.fail(err), nil
	}
	return b.ok(), nil
}

func (b *Banner) label() string {
	return collect.SampleTarget(b.identity, b.name)
}

func (b *Banner) ok() collect.Result {
	now := b.clock.Now()
	id := b.label()
	return collect.Result{
		Success: true,
		Samples: []model.Sample{bannerSample(id, now, 1)},
		Blobs:   []model.Blob{bannerBlob(id, now, model.CollectNote{})},
	}
}

func (b *Banner) fail(err error) collect.Result {
	now := b.clock.Now()
	reason := BannerReason(err)
	id := b.label()
	return collect.Result{
		Success: false,
		Problem: errors.New(reason),
		Samples: []model.Sample{bannerSample(id, now, 0)},
		Blobs:   []model.Blob{bannerBlob(id, now, model.CollectNote{Error: reason, Since: now})},
	}
}

func bannerSample(identity string, now time.Time, value float64) model.Sample {
	return model.Sample{
		Series: model.Series{
			Name:   model.MetricSSHBannerOK,
			Labels: []model.Label{{Name: model.LabelTarget, Value: identity}},
		},
		Time:  now,
		Value: value,
	}
}

func bannerBlob(identity string, now time.Time, note model.CollectNote) model.Blob {
	data, _ := json.Marshal(note)
	return model.Blob{Target: identity, Kind: model.BlobSSHBanner, Time: now, Data: data}
}

// ProbeBanner dials address:port and reads an SSH identification line.
// The host key is not requested. timeout bounds the dial and the read.
func ProbeBanner(ctx context.Context, address string, port int, timeout time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	addr := sshAddr(address, port)
	d := net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			if errors.Is(ctx.Err(), context.Canceled) {
				_ = conn.Close()
			}
		case <-done:
		}
	}()
	defer close(done)
	err = readBanner(conn)
	if err != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	return err
}

func readBanner(conn net.Conn) error {
	r := bufio.NewReader(conn)
	for i := 0; i < bannerMaxLines; i++ {
		line, err := r.ReadString('\n')
		if err != nil {
			if len(line) > 0 && strings.HasPrefix(strings.TrimRight(line, "\r\n"), bannerPrefix) {
				return nil
			}
			return err
		}
		if len(line) > bannerMaxLine {
			return errors.New(BannerInvalid)
		}
		text := strings.TrimRight(line, "\r\n")
		if strings.HasPrefix(text, bannerPrefix) {
			return nil
		}
	}
	return errors.New(BannerInvalid)
}

// BannerReason maps a probe error to the short light and page reason.
func BannerReason(err error) string {
	if err == nil {
		return ""
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, os.ErrDeadlineExceeded) {
		return BannerTimeout
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return BannerTimeout
	}
	if errors.Is(err, syscall.ECONNRESET) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return BannerReset
	}
	if errors.Is(err, syscall.ECONNREFUSED) {
		return BannerRefused
	}
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "timeout") || strings.Contains(msg, "deadline"):
		return BannerTimeout
	case strings.Contains(msg, "reset"):
		return BannerReset
	case strings.Contains(msg, "refused"):
		return BannerRefused
	case strings.Contains(msg, BannerInvalid) || strings.Contains(msg, "invalid"):
		return BannerInvalid
	default:
		return fmt.Sprintf("ssh banner: %s", err.Error())
	}
}
