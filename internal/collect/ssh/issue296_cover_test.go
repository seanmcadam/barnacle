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
	"strings"
	"testing"
	"time"

	"github.com/seanmcadam/barnacle/internal/clock"
	gossh "golang.org/x/crypto/ssh"
)

func TestInstallSudoTextAndRejects(t *testing.T) {
	line := testLine(t)
	if _, err := Install(context.Background(), stubPassword{}, InstallRequest{
		Address: "192.0.2.20", LoginUser: "barnacle", Password: []byte("secret"),
		MonitorUser: "barnacle", Profile: ProfileLinux, Line: "one\ntwo",
	}); err == nil {
		t.Fatal("multiline authorized_keys line accepted")
	}
	if _, err := sudoersScript("bad user"); err == nil {
		t.Fatal("bad sudoers user accepted")
	}

	if got := commandDetail(CommandResult{Err: errors.New("")}, nil, nil, true); got != "" {
		t.Fatalf("empty detail %q", got)
	}

	key := testKey(t)
	pin := gossh.FingerprintSHA256(key.PublicKey())
	root := &recordPassword{
		key:  key.PublicKey(),
		out:  [][]byte{[]byte("added\n"), nil},
		fail: []error{nil, errors.New("")},
	}
	res, err := Install(context.Background(), root, InstallRequest{
		Address: "192.0.2.20", LoginUser: "root", Password: []byte("secret"),
		MonitorUser: "barnacle", Profile: ProfileLinux, Line: line, SMART: true, Pinned: pin,
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.SMARTSudo != "sudoers install failed" {
		t.Fatalf("root sudoers fallback %q", res.SMARTSudo)
	}

	admin := &recordPassword{
		key:  key.PublicKey(),
		out:  [][]byte{[]byte("added\n"), nil},
		fail: []error{nil, errors.New("")},
	}
	res, err = Install(context.Background(), admin, InstallRequest{
		Address: "192.0.2.20", LoginUser: "admin", Password: []byte("secret"),
		MonitorUser: "barnacle", Profile: ProfileLinux, Line: line, SMART: true, Pinned: pin,
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.SMARTSudo != ErrSudo.Error() {
		t.Fatalf("sudo fallback %q", res.SMARTSudo)
	}
}

func TestProfileInternalRejects(t *testing.T) {
	if _, err := unixForce("plan9", false); err == nil {
		t.Fatal("unixForce accepted plan9")
	}
	if _, err := allowedExact("plan9", false); err == nil {
		t.Fatal("allowedExact accepted plan9")
	}
	if _, _, err := windowsClause(0, ""); err == nil {
		t.Fatal("empty windows command accepted")
	}
}

func TestCollectIdentityAndMissingSlot(t *testing.T) {
	slots := NewSlots()
	col, err := New(Options{
		Name: "pc", Address: "invalid host", User: "barnacle", Profile: ProfileLinux,
		Slots: slots, Runner: nopRunner{}, Clock: clock.NewFake(time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)),
	})
	if err != nil {
		t.Fatal(err)
	}
	got, err := col.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got.Problem == nil {
		t.Fatal("bad address collected")
	}

	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := col.Collect(canceled); err == nil {
		t.Fatal("canceled collect succeeded")
	}

	var nilSlots *Slots
	nilSlots.Put(Slot{Target: "pc"})
	empty := &Slots{}
	empty.Put(Slot{Target: "pc", KeyID: "k"})
	if _, ok := empty.Get("pc"); !ok {
		t.Fatal("nil map put failed")
	}
}

func TestClientDialDeadlineAndPasswordErrors(t *testing.T) {
	host := testKey(t)
	userPub, userSigner := testUser(t)
	pin := gossh.FingerprintSHA256(host.PublicKey())
	addr, stop := testServer(t, host, userPub, func(string) (string, string, int) { return "ok\n", "", 0 })
	defer stop()
	hostName, port := splitHost(t, addr)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	res, err := ClientRunner{}.Run(ctx, Dial{
		Address: hostName, Port: port, User: "barnacle", Signer: userSigner, Pinned: pin, Timeout: 5 * time.Second,
	}, []string{"echo ok"})
	if err != nil || len(res.Commands) != 1 {
		t.Fatalf("%v %+v", err, res)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		_, _ = conn.Write([]byte("not ssh\n"))
		_ = conn.Close()
	}()
	badHost, badPort := splitHost(t, ln.Addr().String())
	if _, err := (ClientPassword{}).Run(context.Background(), PasswordDial{
		Address: badHost, Port: badPort, User: "barnacle", Password: []byte("secret"), Timeout: 2 * time.Second,
	}, nil); err == nil || errors.Is(err, ErrAuth) {
		t.Fatalf("non-ssh handshake %v", err)
	}

	started := make(chan struct{})
	hang, stopHang := hangServer(t, host, userPub, started)
	defer stopHang()
	hname, hport := splitHost(t, hang)
	cctx, ccancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, runErr := ClientRunner{}.Run(cctx, Dial{
			Address: hname, Port: hport, User: "barnacle", Signer: userSigner, Timeout: 5 * time.Second, Pinned: pin,
		}, []string{"sleep", "sleep"})
		done <- runErr
	}()
	<-started
	ccancel()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("canceled command list succeeded")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("cancel did not return")
	}
}

func TestPasswordCancelBetweenCommands(t *testing.T) {
	_, privHost := testUser(t)
	cfg := &gossh.ServerConfig{
		PasswordCallback: func(meta gossh.ConnMetadata, password []byte) (*gossh.Permissions, error) {
			if meta.User() != "barnacle" || string(password) != "secret" {
				return nil, errors.New("rejected")
			}
			return &gossh.Permissions{}, nil
		},
	}
	cfg.AddHostKey(privHost)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	started := make(chan struct{})
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go servePasswordHang(conn, cfg, started)
		}
	}()
	hostName, port := splitHost(t, ln.Addr().String())
	pin := gossh.FingerprintSHA256(privHost.PublicKey())
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, runErr := (ClientPassword{}).Run(ctx, PasswordDial{
			Address: hostName, Port: port, User: "barnacle", Password: []byte("secret"), Pinned: pin, Timeout: 5 * time.Second,
		}, []Command{{Text: "sleep"}, {Text: "sleep"}})
		done <- runErr
	}()
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("password command did not start")
	}
	cancel()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("canceled password session succeeded")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("password cancel did not return")
	}
}

type nopRunner struct{}

func (nopRunner) Run(context.Context, Dial, []string) (Result, error) {
	return Result{}, nil
}

func servePasswordHang(conn net.Conn, cfg *gossh.ServerConfig, started chan struct{}) {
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
					_ = req.Reply(false, nil)
					continue
				}
				_ = req.Reply(true, nil)
				select {
				case <-started:
				default:
					close(started)
				}
				time.Sleep(5 * time.Second)
				_, _ = channel.SendRequest("exit-status", false, gossh.Marshal(struct{ Status uint32 }{0}))
				return
			}
		}()
	}
}

func TestPasswordMergedOutputLimit(t *testing.T) {
	_, privHost := testUser(t)
	cfg := &gossh.ServerConfig{
		PasswordCallback: func(meta gossh.ConnMetadata, password []byte) (*gossh.Permissions, error) {
			return &gossh.Permissions{}, nil
		},
	}
	cfg.AddHostKey(privHost)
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
			go servePasswordBig(conn, cfg)
		}
	}()
	hostName, port := splitHost(t, ln.Addr().String())
	pin := gossh.FingerprintSHA256(privHost.PublicKey())
	res, err := (ClientPassword{}).Run(context.Background(), PasswordDial{
		Address: hostName, Port: port, User: "barnacle", Password: []byte("secret"), Pinned: pin, Timeout: 5 * time.Second,
	}, []Command{{Text: "echo"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Commands) != 1 || res.Commands[0].Err == nil || !strings.Contains(res.Commands[0].Err.Error(), "2MiB") {
		t.Fatalf("limit %+v", res.Commands)
	}
}

func servePasswordBig(conn net.Conn, cfg *gossh.ServerConfig) {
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
					_ = req.Reply(false, nil)
					continue
				}
				_ = req.Reply(true, nil)
				_, _ = channel.Write([]byte(strings.Repeat("x", maxOutput+8)))
				_, _ = channel.SendRequest("exit-status", false, gossh.Marshal(struct{ Status uint32 }{0}))
				return
			}
		}()
	}
}
