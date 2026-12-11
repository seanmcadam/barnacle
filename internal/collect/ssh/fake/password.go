// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package fake

import (
	"context"
	"errors"

	"github.com/seanmcadam/barnacle/internal/collect/ssh"
	gossh "golang.org/x/crypto/ssh"
)

// Password implements ssh.PasswordRunner. AuthErr refuses the password.
// FailSudo makes every sudo -S command fail. Key is the presented host key.
// Calls records command text only, never stdin, so a test can show the
// password was not placed on the command line.
type Password struct {
	Key      gossh.PublicKey
	AuthErr  error
	FailSudo bool
	Calls    []string
	sudoSeen int
}

var _ ssh.PasswordRunner = (*Password)(nil)

// Run checks the pin, then returns success for each command unless FailSudo
// is set. Stdin is not retained.
func (p *Password) Run(ctx context.Context, dial ssh.PasswordDial, commands []ssh.Command) (ssh.Result, error) {
	if err := ctx.Err(); err != nil {
		return ssh.Result{}, err
	}
	fp := ""
	if p.Key != nil {
		next, err := ssh.Pin(dial.Pinned, p.Key)
		fp = gossh.FingerprintSHA256(p.Key)
		if err != nil {
			return ssh.Result{HostKey: fp}, err
		}
		_ = next
	}
	if p.AuthErr != nil {
		return ssh.Result{HostKey: fp}, p.AuthErr
	}
	if len(dial.Password) == 0 {
		return ssh.Result{HostKey: fp}, ssh.ErrAuth
	}
	res := ssh.Result{HostKey: fp}
	for _, cmd := range commands {
		p.Calls = append(p.Calls, cmd.Text)
		if p.FailSudo && containsSudo(cmd.Text) {
			p.sudoSeen++
			res.Commands = append(res.Commands, ssh.CommandResult{
				Output: []byte("Sorry, try again\n"),
				Err:    errors.New("exit status 1"),
			})
			continue
		}
		res.Commands = append(res.Commands, ssh.CommandResult{Output: []byte("ok\n")})
	}
	return res, nil
}

func containsSudo(text string) bool {
	return len(text) >= 8 && (text[:8] == "sudo -S " || contains(text, " sudo -S "))
}

func contains(s, sub string) bool {
	return len(sub) > 0 && len(s) >= len(sub) && (s == sub || len(s) > len(sub) && (indexOf(s, sub) >= 0))
}

func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}
