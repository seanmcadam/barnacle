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
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	gossh "golang.org/x/crypto/ssh"
)

func TestInstallRejectsBadRequests(t *testing.T) {
	line := testLine(t)
	req := InstallRequest{
		Address: "192.0.2.20", LoginUser: "admin", Password: []byte("secret"),
		MonitorUser: "barnacle", Profile: ProfileLinux, Line: line,
	}
	if _, err := Install(context.Background(), nil, req); err == nil {
		t.Fatal("nil runner accepted")
	}
	bad := req
	bad.Profile = "plan9"
	if _, err := Install(context.Background(), stubPassword{}, bad); err == nil {
		t.Fatal("unknown profile accepted")
	}
	bad = req
	bad.LoginUser = "bad user"
	if _, err := Install(context.Background(), stubPassword{}, bad); err == nil {
		t.Fatal("bad login user accepted")
	}
	bad = req
	bad.Line = "  "
	if _, err := Install(context.Background(), stubPassword{}, bad); err == nil {
		t.Fatal("empty line accepted")
	}
	bad = req
	bad.Password = nil
	if _, err := Install(context.Background(), stubPassword{}, bad); !errors.Is(err, ErrAuth) {
		t.Fatalf("empty password %v", err)
	}
}

func TestInstallLoginShapesAndFailures(t *testing.T) {
	line := testLine(t)
	key := testKey(t)
	pin := gossh.FingerprintSHA256(key.PublicKey())

	t.Run("login as the monitor user writes the key without sudo", func(t *testing.T) {
		runner := &recordPassword{key: key.PublicKey(), out: [][]byte{[]byte("added\n")}}
		res, err := Install(context.Background(), runner, InstallRequest{
			Address: "192.0.2.20", LoginUser: "barnacle", Password: []byte("secret"),
			MonitorUser: "barnacle", Profile: ProfileMacOS, Line: line, Pinned: pin,
		})
		if err != nil {
			t.Fatal(err)
		}
		if res.Key != "added" {
			t.Fatalf("key %q", res.Key)
		}
		if len(runner.calls) != 1 || strings.Contains(runner.calls[0], "sudo") {
			t.Fatalf("calls %q", runner.calls)
		}
	})

	t.Run("login as root uses su and writes sudoers without sudo", func(t *testing.T) {
		runner := &recordPassword{key: key.PublicKey(), out: [][]byte{[]byte("present\n"), []byte("sudoers-added\n")}}
		res, err := Install(context.Background(), runner, InstallRequest{
			Address: "192.0.2.20", LoginUser: "root", Password: []byte("secret"),
			MonitorUser: "barnacle", Profile: ProfileLinux, Line: line, SMART: true, Pinned: pin,
		})
		if err != nil {
			t.Fatal(err)
		}
		if res.Key != "present" {
			t.Fatalf("key %q", res.Key)
		}
		if len(runner.calls) != 2 || !strings.Contains(runner.calls[0], "su -s") || strings.Contains(runner.calls[1], "sudo") {
			t.Fatalf("calls %q", runner.calls)
		}
	})

	t.Run("unconfirmed host key returns the presented pin", func(t *testing.T) {
		runner := &recordPassword{key: key.PublicKey(), err: ErrUnconfirmed, host: pin}
		res, err := Install(context.Background(), runner, InstallRequest{
			Address: "192.0.2.20", LoginUser: "barnacle", Password: []byte("secret"),
			MonitorUser: "barnacle", Profile: ProfileLinux, Line: line,
		})
		if !errors.Is(err, ErrUnconfirmed) || res.Pin != pin {
			t.Fatalf("%v %+v", err, res)
		}
	})

	t.Run("a generic runner error is scrubbed", func(t *testing.T) {
		runner := &recordPassword{key: key.PublicKey(), err: errors.New("dial secret failed"), host: pin}
		_, err := Install(context.Background(), runner, InstallRequest{
			Address: "192.0.2.20", Port: 0, Timeout: 0, LoginUser: "barnacle", Password: []byte("secret"),
			MonitorUser: "barnacle", Profile: ProfileLinux, Line: line, Pinned: pin,
		})
		if err == nil || strings.Contains(err.Error(), "secret") {
			t.Fatalf("err %v", err)
		}
	})

	t.Run("a non-sudo key failure is reported", func(t *testing.T) {
		runner := &recordPassword{
			key:  key.PublicKey(),
			out:  [][]byte{[]byte("mkdir failed\n")},
			fail: []error{errors.New("exit status 1")},
		}
		_, err := Install(context.Background(), runner, InstallRequest{
			Address: "192.0.2.20", LoginUser: "barnacle", Password: []byte("secret"),
			MonitorUser: "barnacle", Profile: ProfileLinux, Line: line, Pinned: pin,
		})
		if err == nil || !strings.Contains(err.Error(), "key install failed") {
			t.Fatalf("err %v", err)
		}
	})

	t.Run("sudoers failure with empty output still names the step", func(t *testing.T) {
		runner := &recordPassword{
			key:  key.PublicKey(),
			out:  [][]byte{[]byte("added\n"), nil},
			fail: []error{nil, errors.New("exit status 1")},
		}
		res, err := Install(context.Background(), runner, InstallRequest{
			Address: "192.0.2.20", LoginUser: "root", Password: []byte("secret"),
			MonitorUser: "barnacle", Profile: ProfileLinux, Line: line, SMART: true, Pinned: pin,
		})
		if err != nil {
			t.Fatal(err)
		}
		if res.SMARTSudo != "exit status 1" {
			t.Fatalf("smart sudo %q", res.SMARTSudo)
		}
	})

	t.Run("sudoers sudo failure with empty output uses ErrSudo", func(t *testing.T) {
		runner := &recordPassword{
			key:  key.PublicKey(),
			out:  [][]byte{[]byte("added\n"), nil},
			fail: []error{nil, errors.New("exit status 1")},
		}
		res, err := Install(context.Background(), runner, InstallRequest{
			Address: "192.0.2.20", LoginUser: "admin", Password: []byte("secret"),
			MonitorUser: "barnacle", Profile: ProfileLinux, Line: line, SMART: true, Pinned: pin,
		})
		if err != nil {
			t.Fatal(err)
		}
		if res.SMARTSudo != "exit status 1" {
			t.Fatalf("smart sudo %q", res.SMARTSudo)
		}
	})

	t.Run("unexpected key output is reported as installed", func(t *testing.T) {
		runner := &recordPassword{key: key.PublicKey(), out: [][]byte{[]byte("done\n")}}
		res, err := Install(context.Background(), runner, InstallRequest{
			Address: "192.0.2.20", LoginUser: "barnacle", Password: []byte("secret"),
			MonitorUser: "barnacle", Profile: ProfileLinux, Line: line, Pinned: pin,
		})
		if err != nil || res.Key != "installed" {
			t.Fatalf("%v %+v", err, res)
		}
	})
}

func TestInstallHelpers(t *testing.T) {
	if _, err := keyScript("line\nwith break"); err == nil {
		t.Fatal("multiline key line accepted")
	}
	if err := safeUser(""); err == nil {
		t.Fatal("empty user accepted")
	}
	if err := safeUser("ok.user-1"); err != nil {
		t.Fatal(err)
	}
	if err := safeUser("bad/user"); err == nil {
		t.Fatal("slash user accepted")
	}
	if firstMeaningfulLine("\n***\n") != "" {
		t.Fatal("blank meaningful line")
	}
	if firstNonEmptyLine("\n\n") != "" {
		t.Fatal("blank first line")
	}
	if firstMatchingLine("ok\n", "missing") != "" {
		t.Fatal("missing match")
	}
	if stripSudoWrapper("") != "" {
		t.Fatal("empty wrapper")
	}
	long := strings.Repeat("x", 250)
	if got := oneLine(long + "\nmore"); len(got) != 200 {
		t.Fatalf("oneLine %d", len(got))
	}
	detail := commandDetail(CommandResult{Err: errors.New("secret boom")}, nil, []byte("secret"), false)
	if !strings.Contains(detail, "***") || strings.Contains(detail, "secret") {
		t.Fatalf("detail %q", detail)
	}
	if commandDetail(CommandResult{Err: errors.New("sudo: a password is required")}, nil, nil, true) != "sudo: a password is required" {
		t.Fatal("sudo detail from error")
	}
	if stripBase64Runs(strings.Repeat("A", 40)+" tail") != " tail" {
		t.Fatalf("base64 strip %q", stripBase64Runs(strings.Repeat("A", 40)+" tail"))
	}
}

func TestProfileRejectsUnknownAndUnsafe(t *testing.T) {
	if _, err := OSCommand("plan9"); err == nil {
		t.Fatal("os command")
	}
	if _, err := RootCommand("plan9"); err == nil {
		t.Fatal("root command")
	}
	if _, err := PollSections("plan9"); err == nil {
		t.Fatal("poll sections")
	}
	if _, _, _, err := PollCommand("plan9"); err == nil {
		t.Fatal("poll command")
	}
	if _, err := ForceCommand("plan9", false); err == nil {
		t.Fatal("force")
	}
	if err := ValidDevice("/dev/"); err == nil {
		t.Fatal("empty unix device")
	}
	if err := ValidDevice("/dev/sda$"); err == nil {
		t.Fatal("unsafe unix device")
	}
	if err := ValidDevice(`\\.\PhysicalDrive`); err == nil {
		t.Fatal("empty windows device")
	}
	if err := ValidDevice(`\\.\PhysicalDriveX`); err == nil {
		t.Fatal("non-numeric windows device")
	}
	if err := ValidDevice("sda"); err == nil {
		t.Fatal("relative device")
	}
	if _, err := SmartDiskCommand(ProfileLinux, "sda", ""); err == nil {
		t.Fatal("bad disk command")
	}
	if _, err := Batch(nil); err == nil {
		t.Fatal("empty batch")
	}
	if _, err := Batch([]Section{{Name: "bad name", Command: "true"}}); err == nil {
		t.Fatal("bad section name")
	}
	if _, err := Batch([]Section{{Name: "ok", Command: "echo 'x'"}}); err == nil {
		t.Fatal("quoted command")
	}
	if err := ParseSection("sysctl", []byte("8\n17179869184\n16384\n{ 1.25 0.5 0.25 }\n")); err != nil {
		t.Fatal(err)
	}
	if err := ParseSection("vmstat", []byte("Mach Virtual Memory Statistics: (page size of 16384 bytes)\nPages free: 1.\nPages speculative: 1.\n")); err != nil {
		t.Fatal(err)
	}
	if err := ParseSection("netstat", []byte("Name Mtu Network Address Ipkts Ierrs Ibytes Opkts Oerrs Obytes Coll\nen0 1500 <Link#6> 00:00:00:00:00:00 1 0 2 1 0 3 0\n")); err != nil {
		t.Fatal(err)
	}
	if err := ParseSection("cim", []byte("cpu.load=1\nmem.total_kb=1\nmem.free_kb=1\n")); err != nil {
		t.Fatal(err)
	}
	if err := ParseSection("nope", nil); err == nil {
		t.Fatal("unknown section")
	}
	if _, err := AuthorizedLine("ssh-rsa AAAA", ProfileLinux, "", false); err == nil {
		t.Fatal("rsa key accepted")
	}
	if _, err := AuthorizedLine("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFakeKeyForTheLineOnly barnacle", ProfileLinux, "bad\"from", false); err == nil {
		t.Fatal("quoted from accepted")
	}
	if _, err := CommandOf("ssh-ed25519 AAAA"); err == nil {
		t.Fatal("missing command=")
	}
	if _, err := CommandOf(`command="unterminated`); err == nil {
		t.Fatal("unclosed command=")
	}
	force, err := ForceCommand(ProfileWindows, false)
	if err != nil || strings.Contains(force, "smartctl") {
		t.Fatalf("windows force %s %v", force, err)
	}
	if expected("plan9") != nil {
		t.Fatal("unknown expected")
	}
	if _, _, err := windowsClause(0, "echo hi&whoami"); err == nil {
		t.Fatal("unsafe windows command accepted")
	}
	if got := psExpr("O'Brien"); !strings.Contains(got, "''") {
		t.Fatalf("psExpr %s", got)
	}
}

func TestClientRunnerGuardsAndSession(t *testing.T) {
	if _, err := (ClientRunner{}).Run(canceled(), Dial{}, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled %v", err)
	}
	if _, err := (ClientRunner{}).Run(context.Background(), Dial{User: "barnacle", Address: "127.0.0.1", Port: 22}, nil); err == nil {
		t.Fatal("missing signer accepted")
	}
	user := testKey(t)
	if _, err := (ClientRunner{}).Run(context.Background(), Dial{Signer: user, Address: "127.0.0.1"}, nil); err == nil {
		t.Fatal("incomplete dial accepted")
	}

	host := testKey(t)
	userPub, userSigner := testUser(t)
	pin := gossh.FingerprintSHA256(host.PublicKey())
	addr, stop := testServer(t, host, userPub, func(string) (string, string, int) { return "ok\n", "", 0 })
	defer stop()
	hostName, port := splitHost(t, addr)
	res, err := ClientRunner{}.Run(context.Background(), Dial{
		Address: hostName, Port: port, User: "barnacle", Signer: userSigner, Pinned: pin,
	}, []string{"echo ok"})
	if err != nil || len(res.Commands) != 1 || string(res.Commands[0].Output) != "ok\n" {
		t.Fatalf("%v %+v", err, res)
	}

	_, err = ClientRunner{}.Run(context.Background(), Dial{
		Address: hostName, Port: port, User: "other", Signer: userSigner, Timeout: 2 * time.Second, Pinned: pin,
	}, []string{"echo ok"})
	if err == nil {
		t.Fatal("wrong user accepted")
	}

	started := make(chan struct{})
	hang, stopHang := hangServer(t, host, userPub, started)
	defer stopHang()
	hname, hport := splitHost(t, hang)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan Result, 1)
	errc := make(chan error, 1)
	go func() {
		got, runErr := ClientRunner{}.Run(ctx, Dial{
			Address: hname, Port: hport, User: "barnacle", Signer: userSigner, Timeout: 5 * time.Second, Pinned: pin,
		}, []string{"sleep"})
		done <- got
		errc <- runErr
	}()
	<-started
	cancel()
	got := <-done
	runErr := <-errc
	if runErr == nil && (len(got.Commands) == 0 || got.Commands[0].Err == nil) {
		t.Fatalf("cancelled command succeeded: %v %+v", runErr, got)
	}

	big, stopBig := testServer(t, host, userPub, func(string) (string, string, int) {
		return strings.Repeat("x", maxOutput+8), "", 0
	})
	defer stopBig()
	bname, bport := splitHost(t, big)
	res, err = ClientRunner{}.Run(context.Background(), Dial{
		Address: bname, Port: bport, User: "barnacle", Signer: userSigner, Timeout: 5 * time.Second, Pinned: pin,
	}, []string{"big"})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Commands) != 1 || res.Commands[0].Err == nil || !strings.Contains(res.Commands[0].Err.Error(), "2MiB") {
		t.Fatalf("limit %+v", res.Commands)
	}

	longErr := attachStderr(nil, []byte(strings.Repeat("warn ", 200)))
	if longErr == nil || len(longErr.Error()) != 512 {
		t.Fatalf("stderr truncate %v", longErr)
	}

	var buf limited
	buf.max = 4
	if _, err := buf.Write([]byte("abcd")); err != nil {
		t.Fatal(err)
	}
	if _, err := buf.Write([]byte("e")); !errors.Is(err, errOutput) {
		t.Fatalf("overflow %v", err)
	}
	if _, err := buf.Write([]byte("f")); !errors.Is(err, errOutput) {
		t.Fatalf("repeat overflow %v", err)
	}
}

func TestClientPasswordPaths(t *testing.T) {
	if _, err := (ClientPassword{}).Run(canceled(), PasswordDial{Password: []byte("secret"), User: "barnacle", Address: "127.0.0.1", Port: 22}, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled %v", err)
	}

	_, privHost := testUser(t)
	host := privHost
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
			go servePasswordEcho(conn, cfg)
		}
	}()
	hostName, port := splitHost(t, ln.Addr().String())
	pin := gossh.FingerprintSHA256(host.PublicKey())

	res, err := (ClientPassword{}).Run(context.Background(), PasswordDial{
		Address: hostName, Port: port, User: "barnacle", Password: []byte("secret"), Pinned: pin,
	}, []Command{{Text: "echo", Stdin: []byte("secret\n")}})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Commands) != 1 || !bytes.Contains(res.Commands[0].Output, []byte("***")) {
		t.Fatalf("scrubbed %+v", res.Commands)
	}

	_, err = (ClientPassword{}).Run(context.Background(), PasswordDial{
		Address: hostName, Port: port, User: "barnacle", Password: []byte("wrong"), Timeout: 2 * time.Second, Pinned: pin,
	}, []Command{{Text: "echo"}})
	if !errors.Is(err, ErrAuth) {
		t.Fatalf("auth %v", err)
	}

	_, err = (ClientPassword{}).Run(context.Background(), PasswordDial{
		Address: hostName, Port: port, User: "barnacle", Password: []byte("secret"), Timeout: 2 * time.Second,
	}, []Command{{Text: "echo"}})
	if !errors.Is(err, ErrUnconfirmed) {
		t.Fatalf("unconfirmed %v", err)
	}

	if scrubBytes(nil, []byte("secret")) != nil {
		t.Fatal("empty scrubBytes")
	}
}

func canceled() context.Context {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	return ctx
}

type stubPassword struct{}

func (stubPassword) Run(context.Context, PasswordDial, []Command) (Result, error) {
	return Result{}, nil
}

type recordPassword struct {
	key   gossh.PublicKey
	host  string
	err   error
	out   [][]byte
	fail  []error
	calls []string
}

func (r *recordPassword) Run(_ context.Context, dial PasswordDial, commands []Command) (Result, error) {
	fp := r.host
	if r.key != nil {
		next, err := Pin(dial.Pinned, r.key)
		fp = gossh.FingerprintSHA256(r.key)
		if err != nil {
			return Result{HostKey: fp}, err
		}
		_ = next
	}
	if r.err != nil {
		return Result{HostKey: fp}, r.err
	}
	res := Result{HostKey: fp}
	for i, cmd := range commands {
		r.calls = append(r.calls, cmd.Text)
		var out []byte
		if i < len(r.out) {
			out = r.out[i]
		}
		var cmdErr error
		if i < len(r.fail) {
			cmdErr = r.fail[i]
		}
		res.Commands = append(res.Commands, CommandResult{Output: out, Err: cmdErr})
	}
	return res, nil
}

func hangServer(t *testing.T, host gossh.Signer, user gossh.PublicKey, started chan struct{}) (string, func()) {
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
			go serveHang(conn, cfg, started)
		}
	}()
	return ln.Addr().String(), func() { _ = ln.Close() }
}

func serveHang(conn net.Conn, cfg *gossh.ServerConfig, started chan struct{}) {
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
				select {
				case <-started:
				default:
					close(started)
				}
				buf := make([]byte, 1)
				_, _ = channel.Read(buf)
				return
			}
		}()
	}
}

func servePasswordEcho(conn net.Conn, cfg *gossh.ServerConfig) {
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
				buf := make([]byte, 64)
				n, _ := channel.Read(buf)
				_, _ = channel.Write(buf[:n])
				_, _ = channel.Stderr().Write([]byte("warn\n"))
				_, _ = channel.SendRequest("exit-status", false, gossh.Marshal(struct{ Status uint32 }{1}))
				return
			}
		}()
	}
}
