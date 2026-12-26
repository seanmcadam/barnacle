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
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	gossh "golang.org/x/crypto/ssh"
)

func TestPasswordMergedOutputConcurrentStreams(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	host, err := gossh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &gossh.ServerConfig{
		PasswordCallback: func(meta gossh.ConnMetadata, password []byte) (*gossh.Permissions, error) {
			if meta.User() != "barnacle" || string(password) != "secret" {
				return nil, errors.New("rejected")
			}
			return &gossh.Permissions{}, nil
		},
	}
	cfg.AddHostKey(host)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go servePasswordBoth(conn, cfg)
		}
	}()
	hostName, port := splitHost(t, ln.Addr().String())
	pin, err := Pin("", host.PublicKey())
	if !errors.Is(err, ErrUnconfirmed) {
		t.Fatal(err)
	}
	res, err := (ClientPassword{}).Run(context.Background(), PasswordDial{
		Address: hostName, Port: port, User: "barnacle", Password: []byte("secret"),
		Timeout: 5 * time.Second, Pinned: pin,
	}, []Command{{Text: "both"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Commands) != 1 || res.Commands[0].Err != nil {
		t.Fatalf("commands = %+v", res.Commands)
	}
	out := res.Commands[0].Output
	if bytes.Count(out, []byte("o")) != 200*64 || bytes.Count(out, []byte("e")) != 200*64 {
		t.Fatalf("merged output len=%d stdout=%d stderr=%d", len(out), bytes.Count(out, []byte("o")), bytes.Count(out, []byte("e")))
	}
}

func servePasswordBoth(conn net.Conn, cfg *gossh.ServerConfig) {
	sconn, chans, reqs, err := gossh.NewServerConn(conn, cfg)
	if err != nil {
		_ = conn.Close()
		return
	}
	defer func() { _ = sconn.Close() }()
	go gossh.DiscardRequests(reqs)
	for ch := range chans {
		if ch.ChannelType() != "session" {
			_ = ch.Reject(gossh.UnknownChannelType, "unsupported")
			continue
		}
		channel, requests, err := ch.Accept()
		if err != nil {
			continue
		}
		go func() {
			defer func() { _ = channel.Close() }()
			for req := range requests {
				if req.Type != "exec" {
					if req.WantReply {
						_ = req.Reply(false, nil)
					}
					continue
				}
				if req.WantReply {
					_ = req.Reply(true, nil)
				}
				var wg sync.WaitGroup
				wg.Add(2)
				go func() {
					defer wg.Done()
					for i := 0; i < 200; i++ {
						_, _ = channel.Write(bytes.Repeat([]byte("o"), 64))
					}
				}()
				go func() {
					defer wg.Done()
					for i := 0; i < 200; i++ {
						_, _ = channel.Stderr().Write(bytes.Repeat([]byte("e"), 64))
					}
				}()
				wg.Wait()
				_, _ = channel.SendRequest("exit-status", false, gossh.Marshal(struct{ Status uint32 }{0}))
				return
			}
		}()
	}
}
