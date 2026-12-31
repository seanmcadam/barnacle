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
	"testing"

	"github.com/seanmcadam/barnacle/internal/collect/ssh"
	gossh "golang.org/x/crypto/ssh"
)

func TestRunnerFailMapAndPasswordAuth(t *testing.T) {
	host := testKey(t)
	fp := gossh.FingerprintSHA256(host.PublicKey())
	runner := &Runner{
		Key:  host.PublicKey(),
		Out:  map[string][]byte{"uname": []byte("Linux\n")},
		Fail: map[string]error{"uname": errors.New("exit 1")},
	}
	res, err := runner.Run(context.Background(), ssh.Dial{Pinned: fp}, []string{"uname"})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Commands) != 1 || res.Commands[0].Err == nil {
		t.Fatalf("fail map %+v", res)
	}

	p := &Password{Key: host.PublicKey(), AuthErr: errors.New("auth")}
	if _, err := p.Run(context.Background(), ssh.PasswordDial{Pinned: "SHA256:other", Password: []byte("secret")}, nil); !errors.Is(err, ssh.ErrHostKey) {
		t.Fatalf("pin %v", err)
	}
	if _, err := p.Run(context.Background(), ssh.PasswordDial{Pinned: fp, Password: []byte("secret")}, nil); err == nil {
		t.Fatal("auth error ignored")
	}
}

func TestPasswordCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	p := &Password{}
	if _, err := p.Run(ctx, ssh.PasswordDial{Password: []byte("secret")}, []ssh.Command{{Text: "id"}}); err == nil {
		t.Fatal("cancelled password run succeeded")
	}
}
