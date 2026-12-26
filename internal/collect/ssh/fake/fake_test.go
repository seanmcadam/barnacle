// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package fake

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"

	"github.com/seanmcadam/barnacle/internal/collect/ssh"
	gossh "golang.org/x/crypto/ssh"
)

func TestRunnerPinAndCannedOutput(t *testing.T) {
	host := testKey(t)
	fp := gossh.FingerprintSHA256(host.PublicKey())
	runner := &Runner{
		Key: host.PublicKey(),
		Out: map[string][]byte{"uname": []byte("Linux\n")},
	}
	if _, err := runner.Run(context.Background(), ssh.Dial{}, []string{"uname"}); !errors.Is(err, ssh.ErrUnconfirmed) {
		t.Fatalf("unconfirmed %v", err)
	}
	if _, err := runner.Run(context.Background(), ssh.Dial{Pinned: "SHA256:other"}, []string{"uname"}); !errors.Is(err, ssh.ErrHostKey) {
		t.Fatalf("changed pin %v", err)
	}
	res, err := runner.Run(context.Background(), ssh.Dial{Pinned: fp}, []string{"uname", "missing"})
	if err != nil {
		t.Fatal(err)
	}
	if res.HostKey != fp || len(res.Commands) != 2 || string(res.Commands[0].Output) != "Linux\n" {
		t.Fatalf("%+v", res)
	}
	if res.Commands[1].Err == nil || string(res.Commands[1].Output) != "denied\n" {
		t.Fatalf("missing command %+v", res.Commands[1])
	}
	runner.DialErr = errors.New("dial")
	if _, err := runner.Run(context.Background(), ssh.Dial{Pinned: fp}, []string{"uname"}); err == nil {
		t.Fatal("dial error ignored")
	}
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := runner.Run(canceled, ssh.Dial{Pinned: fp}, []string{"uname"}); err == nil {
		t.Fatal("canceled run succeeded")
	}
}

func TestPasswordRunner(t *testing.T) {
	host := testKey(t)
	fp := gossh.FingerprintSHA256(host.PublicKey())
	p := &Password{Key: host.PublicKey(), FailSudo: true}
	if _, err := p.Run(context.Background(), ssh.PasswordDial{Pinned: fp}, []ssh.Command{{Text: "id"}}); !errors.Is(err, ssh.ErrAuth) {
		t.Fatalf("empty password %v", err)
	}
	res, err := p.Run(context.Background(), ssh.PasswordDial{Pinned: fp, Password: []byte("secret")}, []ssh.Command{
		{Text: "id"},
		{Text: "sudo -S -p '' smartctl --scan-open -j"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Commands) != 2 || res.Commands[1].Err == nil {
		t.Fatalf("%+v", res)
	}
	if len(p.Calls) != 2 || p.Calls[1] != "sudo -S -p '' smartctl --scan-open -j" {
		t.Fatalf("calls %v", p.Calls)
	}
}

func testKey(t *testing.T) gossh.Signer {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := gossh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return signer
}
