// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

// Package fake is an SSH runner that returns canned command output.
package fake

import (
	"context"
	"errors"
	"sync"

	"github.com/seanmcadam/barnacle/internal/collect/ssh"
	gossh "golang.org/x/crypto/ssh"
)

// Runner implements ssh.Runner. Out maps a command to its output.
// A command that is not in Out returns "denied" and a non-zero status,
// which is what a command= restriction does. DialErr fails the connection
// after the host key check. Key is the presented host key.
type Runner struct {
	mu      sync.Mutex
	Key     gossh.PublicKey
	Out     map[string][]byte
	Fail    map[string]error
	DialErr error
	Calls   []string
}

var _ ssh.Runner = (*Runner)(nil)

// Run checks the pin, then returns canned output for each command.
func (r *Runner) Run(ctx context.Context, dial ssh.Dial, commands []string) (ssh.Result, error) {
	if err := ctx.Err(); err != nil {
		return ssh.Result{}, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.Calls = append(r.Calls, commands...)
	fp := ""
	if r.Key != nil {
		next, err := ssh.Pin(dial.Pinned, r.Key)
		fp = gossh.FingerprintSHA256(r.Key)
		if err != nil {
			return ssh.Result{HostKey: fp}, err
		}
		_ = next
	}
	if r.DialErr != nil {
		return ssh.Result{HostKey: fp}, r.DialErr
	}
	res := ssh.Result{HostKey: fp}
	for _, cmd := range commands {
		out, ok := r.Out[cmd]
		if !ok {
			res.Commands = append(res.Commands, ssh.CommandResult{
				Output: []byte("denied\n"),
				Err:    errors.New("exit status 1"),
			})
			continue
		}
		var err error
		if r.Fail != nil {
			err = r.Fail[cmd]
		}
		res.Commands = append(res.Commands, ssh.CommandResult{Output: append([]byte(nil), out...), Err: err})
	}
	return res, nil
}
