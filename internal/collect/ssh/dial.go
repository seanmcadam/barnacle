// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package ssh

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	gossh "golang.org/x/crypto/ssh"
)

const maxOutput = 2 << 20

// Dial is one SSH login. Pinned is the stored or operator-confirmed
// SHA256 fingerprint. Empty means the presented key is reported and the
// login is refused until that fingerprint is confirmed.
type Dial struct {
	Address string
	Port    int
	User    string
	Signer  gossh.Signer
	Timeout time.Duration
	Pinned  string
}

// CommandResult is one remote command. Output is kept when the command
// exits non-zero, because smartctl uses its exit status as a bit field
// and still prints JSON.
type CommandResult struct {
	Output []byte
	Err    error
}

// Result is one connection. HostKey is the presented SHA256 fingerprint.
type Result struct {
	HostKey  string
	Commands []CommandResult
}

// Runner runs commands on one SSH server and reports the host key.
// A fake returns canned output. ClientRunner dials with golang.org/x/crypto/ssh.
type Runner interface {
	Run(ctx context.Context, dial Dial, commands []string) (Result, error)
}

// ClientRunner is the real SSH client. One call is one connection.
type ClientRunner struct{}

var _ Runner = ClientRunner{}

// Run dials, checks the host key, and runs each command on that connection.
// ErrHostKey means the presented key did not match dial.Pinned. The
// returned HostKey is the presented fingerprint in either case. The
// caller's stored pin is not modified here.
func (ClientRunner) Run(ctx context.Context, dial Dial, commands []string) (Result, error) {
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	if dial.Signer == nil {
		return Result{}, errors.New("ssh: no signer")
	}
	if dial.User == "" || dial.Address == "" || dial.Port < 1 {
		return Result{}, errors.New("ssh: dial is incomplete")
	}
	timeout := dial.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	var presented gossh.PublicKey
	cfg := &gossh.ClientConfig{
		User: dial.User,
		Auth: []gossh.AuthMethod{gossh.PublicKeys(dial.Signer)},
		HostKeyCallback: func(_ string, _ net.Addr, key gossh.PublicKey) error {
			presented = key
			_, err := Pin(dial.Pinned, key)
			return err
		},
		Timeout: timeout,
	}
	addr := net.JoinHostPort(dial.Address, fmt.Sprintf("%d", dial.Port))
	d := net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return Result{}, fmt.Errorf("ssh: dial %s: %w", addr, err)
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	cconn, chans, reqs, err := gossh.NewClientConn(conn, addr, cfg)
	fp := ""
	if presented != nil {
		fp = gossh.FingerprintSHA256(presented)
	}
	if err != nil {
		_ = conn.Close()
		if errors.Is(err, ErrHostKey) {
			return Result{HostKey: fp}, ErrHostKey
		}
		if errors.Is(err, ErrUnconfirmed) {
			return Result{HostKey: fp}, ErrUnconfirmed
		}
		return Result{HostKey: fp}, fmt.Errorf("ssh: %w", err)
	}
	client := gossh.NewClient(cconn, chans, reqs)
	defer func() { _ = client.Close() }()
	res := Result{HostKey: fp}
	for _, cmd := range commands {
		if err := ctx.Err(); err != nil {
			return res, err
		}
		out, runErr := combined(ctx, client, cmd)
		res.Commands = append(res.Commands, CommandResult{Output: out, Err: runErr})
	}
	return res, nil
}

func combined(ctx context.Context, client *gossh.Client, cmd string) ([]byte, error) {
	session, err := client.NewSession()
	if err != nil {
		return nil, err
	}
	defer func() { _ = session.Close() }()
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			_ = session.Close()
		case <-done:
		}
	}()
	var stdout, stderr limited
	stdout.max = maxOutput
	stderr.max = maxOutput
	session.Stdout = &stdout
	session.Stderr = &stderr
	runErr := session.Run(cmd)
	out := stdout.buf.Bytes()
	if errors.Is(stdout.err, errOutput) || errors.Is(stderr.err, errOutput) {
		return out, errOutput
	}
	if ctx.Err() != nil {
		return out, ctx.Err()
	}
	return out, attachStderr(runErr, stderr.buf.Bytes())
}

// attachStderr keeps diagnostics out of the bytes parsers read.
// An empty stderr leaves runErr as it is, including a nil success.
// A warning is still returned, including when the command exits zero,
// so a stale mount is visible without dropping the stdout samples.
func attachStderr(runErr error, stderr []byte) error {
	text := strings.TrimSpace(string(stderr))
	if text == "" {
		return runErr
	}
	text = strings.Join(strings.Fields(text), " ")
	if len(text) > 512 {
		text = text[:512]
	}
	if runErr == nil {
		return errors.New(text)
	}
	return fmt.Errorf("%w: %s", runErr, text)
}

var errOutput = errors.New("ssh: command output exceeded 2MiB")

type limited struct {
	buf bytes.Buffer
	n   int
	max int
	err error
}

func (l *limited) Write(p []byte) (int, error) {
	if l.err != nil {
		return 0, l.err
	}
	if l.n+len(p) > l.max {
		l.err = errOutput
		return 0, errOutput
	}
	n, err := l.buf.Write(p)
	l.n += n
	return n, err
}
