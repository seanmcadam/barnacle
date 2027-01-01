// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package ssh_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/seanmcadam/barnacle/internal/clock"
	"github.com/seanmcadam/barnacle/internal/collect/ssh"
	"github.com/seanmcadam/barnacle/internal/collect/ssh/fake"
	gossh "golang.org/x/crypto/ssh"
)

func TestIssue307CollectHostnamePin(t *testing.T) {
	t.Run("collect: a hostname address still enforces the saved pin", func(t *testing.T) {
		saved := signer(t)
		presented := signer(t)
		user := signer(t)
		slots := ssh.NewSlots()
		slots.Put(ssh.Slot{Target: "nas", KeyID: "ci", Signer: user, Pinned: gossh.FingerprintSHA256(saved.PublicKey())})
		col, err := ssh.New(ssh.Options{
			Name: "nas", Address: "localhost", User: "barnacle", Profile: ssh.ProfileLinux,
			Slots: slots, Runner: &fake.Runner{Key: presented.PublicKey()},
			Clock: clock.NewFake(time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)),
		})
		if err != nil {
			t.Fatal(err)
		}
		res, err := col.Collect(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if res.Problem == nil || !strings.Contains(res.Problem.Error(), "host key") {
			t.Fatalf("hostname collect accepted a different key: %v", res.Problem)
		}
	})

	t.Run("collect: a matching pin on a hostname address succeeds", func(t *testing.T) {
		host := signer(t)
		user := signer(t)
		command, _, batched, err := ssh.PollCommand(ssh.ProfileLinux)
		if err != nil || !batched {
			t.Fatal(err)
		}
		body := linuxBatch(t, "Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/sda1 1000 400 500 45% /\n", "")
		slots := ssh.NewSlots()
		slots.Put(ssh.Slot{Target: "nas", KeyID: "ci", Signer: user, Pinned: gossh.FingerprintSHA256(host.PublicKey())})
		col, err := ssh.New(ssh.Options{
			Name: "nas", Address: "localhost", User: "barnacle", Profile: ssh.ProfileLinux,
			Slots: slots, Runner: &fake.Runner{Key: host.PublicKey(), Out: map[string][]byte{command: []byte(body)}},
			Clock: clock.NewFake(time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)),
		})
		if err != nil {
			t.Fatal(err)
		}
		res, err := col.Collect(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if res.Problem != nil {
			t.Fatal(res.Problem)
		}
	})

	t.Run("collect: an empty pin stays a problem and does not accept the presented key", func(t *testing.T) {
		host := signer(t)
		user := signer(t)
		slots := ssh.NewSlots()
		slots.Put(ssh.Slot{Target: "nas", KeyID: "ci", Signer: user})
		col, err := ssh.New(ssh.Options{
			Name: "nas", Address: "localhost", User: "barnacle", Profile: ssh.ProfileLinux,
			Slots: slots, Runner: &fake.Runner{Key: host.PublicKey()},
			Clock: clock.NewFake(time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)),
		})
		if err != nil {
			t.Fatal(err)
		}
		res, err := col.Collect(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if res.Problem == nil || !strings.Contains(res.Problem.Error(), "not pinned") {
			t.Fatalf("unpinned collect %v", res.Problem)
		}
	})
}
