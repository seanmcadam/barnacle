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
	"time"

	"github.com/seanmcadam/barnacle/internal/secret"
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
	defer secret.Wipe(dial.Password)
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
		User:            dial.User,
		Auth:            []gossh.AuthMethod{gossh.Password(string(dial.Password))},
		HostKeyCallback: hostKeyCallback(dial.Pinned, &presented),
		Timeout:         timeout,
	}
	conn, addr, err := dialSSH(ctx, dial.Address, dial.Port, timeout)
	if err != nil {
		return Result{}, fmt.Errorf("ssh: dial %s: %w", addr, scrubError(err, dial.Password))
	}
	client, fp, err := handshakeSSH(conn, addr, cfg, &presented)
	if err != nil {
		if res, mapped, ok := hostKeyFailure(fp, err); ok {
			return res, mapped
		}
		if authFailed(err) {
			return Result{HostKey: fp}, ErrAuth
		}
		return Result{HostKey: fp}, fmt.Errorf("ssh: %s", scrub(err.Error(), dial.Password))
	}
	defer func() { _ = client.Close() }()
	res := Result{HostKey: fp}
	for _, cmd := range commands {
		if err := ctx.Err(); err != nil {
			return res, err
		}
		out, runErr := runSession(ctx, client, cmd.Text, cmd.Stdin, true)
		if runErr != nil {
			runErr = fmt.Errorf("%s", scrub(runErr.Error(), dial.Password))
		}
		res.Commands = append(res.Commands, CommandResult{Output: scrubBytes(out, dial.Password), Err: runErr})
		if err := ctx.Err(); err != nil {
			return res, err
		}
	}
	return res, nil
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
