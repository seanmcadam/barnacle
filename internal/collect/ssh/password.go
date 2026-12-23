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
	"time"

	gossh "golang.org/x/crypto/ssh"
)

// ErrAuth is a refused password. The password is not part of the error.
var ErrAuth = errors.New("ssh: authentication failed")

// PasswordDial is one password login. Password is used only to
// authenticate this call. Callers should wipe it when the call returns.
// Pinned is the stored or operator-confirmed SHA256 fingerprint. Empty
// means the presented key is reported and the login is refused until
// that fingerprint is confirmed.
type PasswordDial struct {
	Address  string
	Port     int
	User     string
	Password []byte
	Timeout  time.Duration
	Pinned   string
}

// Command is one remote command. Stdin is written to the command and is
// not included in Result. It is how sudo -S receives a password without
// putting that password in the command text.
type Command struct {
	Text  string
	Stdin []byte
}

// PasswordRunner dials with password authentication.
// A fake returns canned output. ClientPassword dials with golang.org/x/crypto/ssh.
type PasswordRunner interface {
	Run(ctx context.Context, dial PasswordDial, commands []Command) (Result, error)
}

// ClientPassword is the real password client. One call is one connection.
type ClientPassword struct{}

var _ PasswordRunner = ClientPassword{}

// Run dials with the password, checks the host key, and runs each command.
// ErrHostKey means the presented key did not match dial.Pinned.
// ErrAuth means the server refused the password. Neither error includes
// the password. The caller's stored pin is not modified here.
func (ClientPassword) Run(ctx context.Context, dial PasswordDial, commands []Command) (Result, error) {
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	if len(dial.Password) == 0 || dial.User == "" || dial.Address == "" || dial.Port < 1 {
		return Result{}, ErrAuth
	}
	timeout := dial.Timeout
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	var presented gossh.PublicKey
	cfg := &gossh.ClientConfig{
		User: dial.User,
		Auth: []gossh.AuthMethod{gossh.Password(string(dial.Password))},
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
		return Result{}, fmt.Errorf("ssh: dial %s: %w", addr, scrubError(err, dial.Password))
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
		if authFailed(err) {
			return Result{HostKey: fp}, ErrAuth
		}
		return Result{HostKey: fp}, fmt.Errorf("ssh: %s", scrub(err.Error(), dial.Password))
	}
	client := gossh.NewClient(cconn, chans, reqs)
	defer func() { _ = client.Close() }()
	res := Result{HostKey: fp}
	for _, cmd := range commands {
		if err := ctx.Err(); err != nil {
			return res, err
		}
		out, runErr := combinedStdin(ctx, client, cmd.Text, cmd.Stdin)
		if runErr != nil {
			runErr = fmt.Errorf("%s", scrub(runErr.Error(), dial.Password))
		}
		res.Commands = append(res.Commands, CommandResult{Output: scrubBytes(out, dial.Password), Err: runErr})
	}
	return res, nil
}

func combinedStdin(ctx context.Context, client *gossh.Client, cmd string, stdin []byte) ([]byte, error) {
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
	if len(stdin) > 0 {
		session.Stdin = bytes.NewReader(stdin)
	}
	var buf limited
	buf.max = maxOutput
	session.Stdout = &buf
	session.Stderr = &buf
	runErr := session.Run(cmd)
	if errors.Is(buf.err, errOutput) {
		return buf.buf.Bytes(), errOutput
	}
	if ctx.Err() != nil {
		return buf.buf.Bytes(), ctx.Err()
	}
	return buf.buf.Bytes(), runErr
}

func authFailed(err error) bool {
	if err == nil {
		return false
	}
	text := err.Error()
	return bytes.Contains([]byte(text), []byte("authenticate")) || bytes.Contains([]byte(text), []byte("unable to authenticate"))
}

func scrub(text string, secret []byte) string {
	if len(secret) == 0 || text == "" {
		return text
	}
	return string(bytes.ReplaceAll([]byte(text), secret, []byte("***")))
}

func scrubBytes(out, secret []byte) []byte {
	if len(secret) == 0 || len(out) == 0 {
		return out
	}
	return bytes.ReplaceAll(out, secret, []byte("***"))
}

func scrubError(err error, secret []byte) error {
	if err == nil {
		return nil
	}
	return errors.New(scrub(err.Error(), secret))
}
