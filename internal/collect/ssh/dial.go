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
	"strings"
	"sync"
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
		User:            dial.User,
		Auth:            []gossh.AuthMethod{gossh.PublicKeys(dial.Signer)},
		HostKeyCallback: hostKeyCallback(dial.Pinned, &presented),
		Timeout:         timeout,
	}
	conn, addr, err := dialSSH(ctx, dial.Address, dial.Port, timeout)
	if err != nil {
		return Result{}, fmt.Errorf("ssh: dial %s: %w", addr, err)
	}
	client, fp, err := handshakeSSH(conn, addr, cfg, &presented)
	if err != nil {
		if res, mapped, ok := hostKeyFailure(fp, err); ok {
			return res, mapped
		}
		return Result{HostKey: fp}, fmt.Errorf("ssh: %w", err)
	}
	defer func() { _ = client.Close() }()
	res := Result{HostKey: fp}
	for _, cmd := range commands {
		if err := ctx.Err(); err != nil {
			return res, err
		}
		out, runErr := runSession(ctx, client, cmd, nil, false)
		res.Commands = append(res.Commands, CommandResult{Output: out, Err: runErr})
		if err := ctx.Err(); err != nil {
			return res, err
		}
	}
	return res, nil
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
	mu  sync.Mutex
	buf bytes.Buffer
	n   int
	max int
	err error
}

func (l *limited) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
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

func (l *limited) bytes() []byte {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]byte(nil), l.buf.Bytes()...)
}

func (l *limited) limitErr() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.err
}
