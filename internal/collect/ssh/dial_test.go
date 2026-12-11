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
	"testing"
	"time"

	gossh "golang.org/x/crypto/ssh"
)

func TestPinHostKey(t *testing.T) {
	t.Run("ssh: a new host key is returned as a pin; a different key on the next call fails and the pin is unchanged", func(t *testing.T) {
		first := testKey(t)
		second := testKey(t)
		pin, err := Pin("", first.PublicKey())
		if err != nil {
			t.Fatal(err)
		}
		if pin != gossh.FingerprintSHA256(first.PublicKey()) || pin == "" {
			t.Fatalf("pin %q", pin)
		}
		next, err := Pin(pin, second.PublicKey())
		if !errors.Is(err, ErrHostKey) {
			t.Fatalf("err %v", err)
		}
		if next != pin {
			t.Fatalf("pin changed to %q", next)
		}
		same, err := Pin(pin, first.PublicKey())
		if err != nil || same != pin {
			t.Fatalf("same %q %v", same, err)
		}

		userPub, userSigner := testUser(t)
		good, stopGood := testServer(t, first, userPub, func(string) (string, int) { return "hi\n", 0 })
		defer stopGood()
		bad, stopBad := testServer(t, second, userPub, func(string) (string, int) { return "no\n", 0 })
		defer stopBad()

		host, port := splitHost(t, good)
		runner := ClientRunner{}
		res, err := runner.Run(context.Background(), Dial{
			Address: host,
			Port:    port,
			User:    "barnacle",
			Signer:  userSigner,
			Timeout: 5 * time.Second,
		}, []string{"echo hi"})
		if err != nil {
			t.Fatal(err)
		}
		if res.HostKey != pin {
			t.Fatalf("dial pin %q want %q", res.HostKey, pin)
		}
		if len(res.Commands) != 1 || string(res.Commands[0].Output) != "hi\n" {
			t.Fatalf("output %+v", res.Commands)
		}
		stored := res.HostKey
		bhost, bport := splitHost(t, bad)
		res, err = runner.Run(context.Background(), Dial{
			Address: bhost,
			Port:    bport,
			User:    "barnacle",
			Signer:  userSigner,
			Timeout: 5 * time.Second,
			Pinned:  stored,
		}, []string{"echo hi"})
		if !errors.Is(err, ErrHostKey) {
			t.Fatalf("second dial %v %+v", err, res)
		}
		if stored != pin {
			t.Fatal("stored pin changed")
		}
	})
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

func testUser(t *testing.T) (gossh.PublicKey, gossh.Signer) {
	t.Helper()
	signer := testKey(t)
	return signer.PublicKey(), signer
}

func splitHost(t *testing.T, addr string) (string, int) {
	t.Helper()
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	n, err := net.LookupPort("tcp", port)
	if err != nil {
		t.Fatal(err)
	}
	return host, n
}

func testServer(t *testing.T, host gossh.Signer, user gossh.PublicKey, fn func(string) (string, int)) (string, func()) {
	t.Helper()
	cfg := &gossh.ServerConfig{
		PublicKeyCallback: func(meta gossh.ConnMetadata, key gossh.PublicKey) (*gossh.Permissions, error) {
			if meta.User() != "barnacle" || !bytes.Equal(key.Marshal(), user.Marshal()) {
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
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go serveConn(conn, cfg, fn)
		}
	}()
	return ln.Addr().String(), func() { _ = ln.Close() }
}

func serveConn(conn net.Conn, cfg *gossh.ServerConfig, fn func(string) (string, int)) {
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
				var msg struct{ Command string }
				if err := gossh.Unmarshal(req.Payload, &msg); err != nil {
					if req.WantReply {
						_ = req.Reply(false, nil)
					}
					return
				}
				if req.WantReply {
					_ = req.Reply(true, nil)
				}
				out, code := fn(msg.Command)
				_, _ = channel.Write([]byte(out))
				_, _ = channel.SendRequest("exit-status", false, gossh.Marshal(struct{ Status uint32 }{uint32(code)}))
				return
			}
		}()
	}
}
