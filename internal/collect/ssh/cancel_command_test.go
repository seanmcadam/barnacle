// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package ssh

import (
	"context"
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	gossh "golang.org/x/crypto/ssh"
)

func TestCancelBeforeCommandRuns(t *testing.T) {
	host := testKey(t)
	userPub, userSigner := testUser(t)
	pin := gossh.FingerprintSHA256(host.PublicKey())

	t.Run("ssh: a cancel after login stops the command list", func(t *testing.T) {
		ready := make(chan struct{})
		release := make(chan struct{})
		addr, stop := handshakeGateServer(t, host, userPub, nil, ready, release)
		defer stop()
		hostName, port := splitHost(t, addr)
		ctx := &gateCtx{Context: context.Background()}
		done := make(chan error, 1)
		go func() {
			_, err := ClientRunner{}.Run(ctx, Dial{
				Address: hostName, Port: port, User: "barnacle", Signer: userSigner, Pinned: pin, Timeout: 5 * time.Second,
			}, []string{"echo ok"})
			done <- err
		}()
		select {
		case <-ready:
		case <-time.After(3 * time.Second):
			t.Fatal("login did not finish")
		}
		ctx.cancel()
		close(release)
		select {
		case err := <-done:
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("run %v", err)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("canceled command list did not return")
		}
	})

	t.Run("ssh: a cancel after password login stops the command list", func(t *testing.T) {
		ready := make(chan struct{})
		release := make(chan struct{})
		addr, stop := handshakeGateServer(t, host, nil, []byte("secret"), ready, release)
		defer stop()
		hostName, port := splitHost(t, addr)
		ctx := &gateCtx{Context: context.Background()}
		done := make(chan error, 1)
		go func() {
			_, err := (ClientPassword{}).Run(ctx, PasswordDial{
				Address: hostName, Port: port, User: "barnacle", Password: []byte("secret"), Pinned: pin, Timeout: 5 * time.Second,
			}, []Command{{Text: "echo ok"}})
			done <- err
		}()
		select {
		case <-ready:
		case <-time.After(3 * time.Second):
			t.Fatal("password login did not finish")
		}
		ctx.cancel()
		close(release)
		select {
		case err := <-done:
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("password run %v", err)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("canceled password command list did not return")
		}
	})
}

type gateCtx struct {
	context.Context
	mu       sync.Mutex
	canceled bool
}

func (g *gateCtx) cancel() {
	g.mu.Lock()
	g.canceled = true
	g.mu.Unlock()
}

func (g *gateCtx) Err() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.canceled {
		return context.Canceled
	}
	return nil
}

func handshakeGateServer(t *testing.T, host gossh.Signer, user gossh.PublicKey, password []byte, ready, release chan struct{}) (string, func()) {
	t.Helper()
	cfg := &gossh.ServerConfig{}
	if user != nil {
		cfg.PublicKeyCallback = func(meta gossh.ConnMetadata, key gossh.PublicKey) (*gossh.Permissions, error) {
			if meta.User() != "barnacle" || string(key.Marshal()) != string(user.Marshal()) {
				return nil, errors.New("rejected")
			}
			return &gossh.Permissions{}, nil
		}
	}
	if password != nil {
		cfg.PasswordCallback = func(meta gossh.ConnMetadata, got []byte) (*gossh.Permissions, error) {
			if meta.User() != "barnacle" || string(got) != string(password) {
				return nil, errors.New("rejected")
			}
			return &gossh.Permissions{}, nil
		}
	}
	cfg.AddHostKey(host)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		sconn, chans, reqs, err := gossh.NewServerConn(conn, cfg)
		if err != nil {
			_ = conn.Close()
			return
		}
		close(ready)
		<-release
		go gossh.DiscardRequests(reqs)
		for ch := range chans {
			_ = ch.Reject(gossh.Prohibited, "canceled")
		}
		_ = sconn.Close()
	}()
	return ln.Addr().String(), func() { _ = ln.Close() }
}
