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
	"strings"
	"testing"
	"time"

	gossh "golang.org/x/crypto/ssh"
)

func TestPinHostKey(t *testing.T) {
	t.Run("ssh: a new host key is returned as a pin; a different key on the next call fails and the pin is unchanged", func(t *testing.T) {
		first := testKey(t)
		second := testKey(t)
		pin, err := Pin("", first.PublicKey())
		if !errors.Is(err, ErrUnconfirmed) {
			t.Fatalf("unconfirmed %v", err)
		}
		if pin != gossh.FingerprintSHA256(first.PublicKey()) || pin == "" {
			t.Fatalf("pin %q", pin)
		}
		confirmed, err := Pin(pin, first.PublicKey())
		if err != nil || confirmed != pin {
			t.Fatalf("confirmed %q %v", confirmed, err)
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
		good, stopGood := testServer(t, first, userPub, func(string) (string, string, int) { return "hi\n", "", 0 })
		defer stopGood()
		bad, stopBad := testServer(t, second, userPub, func(string) (string, string, int) { return "no\n", "", 0 })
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
		if !errors.Is(err, ErrUnconfirmed) || res.HostKey != pin {
			t.Fatalf("unconfirmed dial %v %+v", err, res)
		}
		res, err = runner.Run(context.Background(), Dial{
			Address: host,
			Port:    port,
			User:    "barnacle",
			Signer:  userSigner,
			Timeout: 5 * time.Second,
			Pinned:  pin,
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

func TestRunSeparatesStderr(t *testing.T) {
	t.Run("ssh: a df warning on stderr stays out of stdout and is returned with the command", func(t *testing.T) {
		host := testKey(t)
		userPub, userSigner := testUser(t)
		const stdout = "Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/sda1 1000 400 500 45% /\n"
		const stderr = "df: /run/user/1000/gvfs: Transport endpoint is not connected\n"
		addr, stop := testServer(t, host, userPub, func(string) (string, string, int) {
			return stdout, stderr, 1
		})
		defer stop()
		hostName, port := splitHost(t, addr)
		res, err := ClientRunner{}.Run(context.Background(), Dial{
			Address: hostName,
			Port:    port,
			User:    "barnacle",
			Signer:  userSigner,
			Timeout: 5 * time.Second,
			Pinned:  gossh.FingerprintSHA256(host.PublicKey()),
		}, []string{"df -P"})
		if err != nil {
			t.Fatal(err)
		}
		if len(res.Commands) != 1 {
			t.Fatalf("commands %d", len(res.Commands))
		}
		cmd := res.Commands[0]
		if string(cmd.Output) != stdout {
			t.Fatalf("stdout %q", cmd.Output)
		}
		if strings.Contains(string(cmd.Output), "Transport endpoint") {
			t.Fatalf("warning leaked into stdout %q", cmd.Output)
		}
		if cmd.Err == nil || !strings.Contains(cmd.Err.Error(), "Transport endpoint is not connected") {
			t.Fatalf("err %v", cmd.Err)
		}
		zero, stopZero := testServer(t, host, userPub, func(string) (string, string, int) {
			return stdout, stderr, 0
		})
		defer stopZero()
		hostName, port = splitHost(t, zero)
		res, err = ClientRunner{}.Run(context.Background(), Dial{
			Address: hostName,
			Port:    port,
			User:    "barnacle",
			Signer:  userSigner,
			Timeout: 5 * time.Second,
			Pinned:  gossh.FingerprintSHA256(host.PublicKey()),
		}, []string{"df -P"})
		if err != nil {
			t.Fatal(err)
		}
		cmd = res.Commands[0]
		if string(cmd.Output) != stdout || cmd.Err == nil || !strings.Contains(cmd.Err.Error(), "Transport endpoint") {
			t.Fatalf("exit 0 output %q err %v", cmd.Output, cmd.Err)
		}
	})
}

func TestConfirmHostKey(t *testing.T) {
	if err := Confirm("", "", ""); err == nil {
		t.Fatal("empty presented key accepted")
	}
	if err := Confirm("SHA256:stored", "SHA256:other", "SHA256:other"); !errors.Is(err, ErrHostKey) {
		t.Fatalf("changed stored pin: %v", err)
	}
	if err := Confirm("SHA256:stored", "", "SHA256:stored"); err != nil {
		t.Fatal(err)
	}
	if err := Confirm("", "", "SHA256:presented"); !errors.Is(err, ErrUnconfirmed) {
		t.Fatalf("unconfirmed: %v", err)
	}
	if err := Confirm("", "SHA256:other", "SHA256:presented"); !errors.Is(err, ErrHostKey) {
		t.Fatalf("mismatched confirm: %v", err)
	}
	if err := Confirm("", "SHA256:presented", "SHA256:presented"); err != nil {
		t.Fatal(err)
	}
	if _, err := Pin("", nil); err == nil {
		t.Fatal("nil presented key accepted")
	}
}

func TestSlots(t *testing.T) {
	var missing *Slots
	missing.Put(Slot{Target: "pc"})
	if names := missing.Names(); names != nil {
		t.Fatalf("nil names %v", names)
	}
	if _, ok := missing.Get("pc"); ok {
		t.Fatal("nil get")
	}
	missing.SetSigner("k", nil)
	missing.SetPinned("pc", "pin")
	missing.Delete("pc")
	missing.ClearKey("k")

	slots := NewSlots()
	signer := testKey(t)
	slots.Put(Slot{Target: "pc", KeyID: "k1", Signer: signer, Pinned: "old"})
	slots.Put(Slot{Target: "nas", KeyID: "k1", Signer: signer})
	if names := slots.Names(); len(names) != 2 {
		t.Fatalf("names %v", names)
	}
	got, ok := slots.Get("pc")
	if !ok || got.Pinned != "old" {
		t.Fatalf("get %+v %v", got, ok)
	}
	slots.SetPinned("gw", "fresh")
	pinned, ok := slots.Get("gw")
	if !ok || pinned.Pinned != "fresh" {
		t.Fatalf("set pinned missing target %+v", pinned)
	}
	slots.SetSigner("k1", nil)
	cleared, _ := slots.Get("pc")
	if cleared.Signer != nil {
		t.Fatal("SetSigner did not replace")
	}
	slots.Put(Slot{Target: "pc", KeyID: "k1", Signer: signer, Pinned: "keep"})
	slots.ClearKey("k1")
	kept, _ := slots.Get("pc")
	if kept.Signer != nil || kept.Pinned != "keep" {
		t.Fatalf("ClearKey %+v", kept)
	}
	slots.Delete("pc")
	if _, ok := slots.Get("pc"); ok {
		t.Fatal("deleted slot remained")
	}
}

func TestPasswordScrub(t *testing.T) {
	secret := []byte("s3cret")
	if scrub("login s3cret failed", secret) != "login *** failed" {
		t.Fatal("scrub")
	}
	if string(scrubBytes([]byte("out s3cret"), secret)) != "out ***" {
		t.Fatal("scrubBytes")
	}
	if scrubError(errors.New("dial s3cret"), secret).Error() != "dial ***" {
		t.Fatal("scrubError")
	}
	if scrub("plain", nil) != "plain" || scrubError(nil, secret) != nil {
		t.Fatal("empty scrub")
	}
	if authFailed(nil) || !authFailed(errors.New("ssh: unable to authenticate")) {
		t.Fatal("authFailed")
	}
	if _, err := (ClientPassword{}).Run(context.Background(), PasswordDial{}, nil); !errors.Is(err, ErrAuth) {
		t.Fatalf("empty password dial: %v", err)
	}
}

func TestLooksLikeSudoFailure(t *testing.T) {
	if !looksLikeSudoFailure("Sorry, try again") || looksLikeSudoFailure("ok") {
		t.Fatal("looksLikeSudoFailure")
	}
	if suWrap("barnacle", "echo hi") == "" {
		t.Fatal("suWrap")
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

func testServer(t *testing.T, host gossh.Signer, user gossh.PublicKey, fn func(string) (string, string, int)) (string, func()) {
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

func serveConn(conn net.Conn, cfg *gossh.ServerConfig, fn func(string) (string, string, int)) {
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
				out, errOut, code := fn(msg.Command)
				if errOut != "" {
					_, _ = channel.Stderr().Write([]byte(errOut))
				}
				_, _ = channel.Write([]byte(out))
				_, _ = channel.SendRequest("exit-status", false, gossh.Marshal(struct{ Status uint32 }{uint32(code)}))
				return
			}
		}()
	}
}
