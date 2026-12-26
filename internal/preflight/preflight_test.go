// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package preflight

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/seanmcadam/barnacle/internal/collect/ssh"
	"github.com/seanmcadam/barnacle/internal/collect/ssh/fake"
	gossh "golang.org/x/crypto/ssh"
)

func TestParserFailureBlocksSave(t *testing.T) {
	t.Run("preflight: parser failure on a profile command is a fail and save is refused", func(t *testing.T) {
		report := runLinux(t, func(out map[string][]byte) {
			out[mustCmd(t, "df")] = []byte("not df\n")
		}, false)
		check := find(t, report, "command:df")
		if check.Status != StatusFail {
			t.Fatalf("%+v", check)
		}
		if err := AllowSave(report, true); !errors.Is(err, ErrRefused) {
			t.Fatalf("save %v", err)
		}
	})
}

func TestRootWarn(t *testing.T) {
	t.Run("preflight: root login is a warn; save works after acknowledgement and is refused before it", func(t *testing.T) {
		report := runLinux(t, func(out map[string][]byte) {
			out[mustCmd(t, "root")] = []byte("0\n")
		}, false)
		check := find(t, report, "root")
		if check.Status != StatusWarn || !strings.Contains(strings.ToLower(check.Detail), "root") {
			t.Fatalf("%+v", check)
		}
		if err := AllowSave(report, false); !errors.Is(err, ErrRefused) {
			t.Fatalf("before ack %v", err)
		}
		if err := AllowSave(report, true); err != nil {
			t.Fatal(err)
		}
	})
}

func TestShellInfo(t *testing.T) {
	t.Run("preflight: shell wider than the monitoring command is info and does not block", func(t *testing.T) {
		report := runLinux(t, func(out map[string][]byte) {
			out[ssh.ShellProbe()] = []byte("ok\n")
		}, false)
		check := find(t, report, "shell")
		if check.Status != StatusInfo {
			t.Fatalf("%+v", check)
		}
		if err := AllowSave(report, false); err != nil {
			t.Fatal(err)
		}
	})
}

func TestSmartVersion(t *testing.T) {
	t.Run("preflight: smartctl version below 7 is a fail", func(t *testing.T) {
		report := runLinux(t, func(out map[string][]byte) {
			out[ssh.SmartVersionCommand(ssh.ProfileLinux)] = []byte("smartctl 6.6 2017-11-05 r4594\n")
		}, true)
		check := find(t, report, "smart-version")
		if check.Status != StatusFail || !strings.Contains(check.Detail, "6.6") {
			t.Fatalf("%+v", check)
		}
		if err := AllowSave(report, true); !errors.Is(err, ErrRefused) {
			t.Fatal(err)
		}
	})

	t.Run("preflight: sudo -n smartctl --version with no password is a pass when SMART is on", func(t *testing.T) {
		report := runLinux(t, func(out map[string][]byte) {
			out[ssh.SmartVersionCommand(ssh.ProfileLinux)] = []byte("smartctl 7.4 2023-08-01 r5530 [x86_64-linux] (local build)\n")
			out[ssh.SmartScanCommand(ssh.ProfileLinux)] = []byte(`{"devices":[{"name":"/dev/sda","type":"ata"}]}`)
			cmd, err := ssh.SmartDiskCommand(ssh.ProfileLinux, "/dev/sda", "ata")
			if err != nil {
				t.Fatal(err)
			}
			out[cmd] = []byte(`{"device":{"name":"/dev/sda","type":"ata"},"smart_status":{"passed":true}}`)
		}, true)
		check := find(t, report, "smart-version")
		if check.Status != StatusPass || !strings.Contains(check.Detail, "7.4") || !strings.Contains(check.Detail, "sudo -n") {
			t.Fatalf("%+v", check)
		}
		if !strings.Contains(ssh.SudoersLine("barnacle"), "NOPASSWD: /usr/sbin/smartctl") {
			t.Fatal(ssh.SudoersLine("barnacle"))
		}
		if err := AllowSave(report, false); err != nil {
			t.Fatal(err)
		}
	})
}

func TestSmartMultiDiskFitsTimeout(t *testing.T) {
	t.Run("preflight: three disks still pass when the first session and each disk would exhaust one shared budget", func(t *testing.T) {
		host := key(t)
		user := key(t)
		out := linuxOut(t)
		out[ssh.SmartVersionCommand(ssh.ProfileLinux)] = []byte("smartctl 7.4\n")
		out[ssh.SmartScanCommand(ssh.ProfileLinux)] = []byte(`{"devices":[{"name":"/dev/sda","type":"ata"},{"name":"/dev/sdb","type":"ata"},{"name":"/dev/sdc","type":"ata"}]}`)
		disk := []byte(`{"device":{"name":"/dev/sda","type":"ata"},"smart_status":{"passed":true}}`)
		diskCmds := make([]string, 0, 3)
		for _, name := range []string{"/dev/sda", "/dev/sdb", "/dev/sdc"} {
			cmd, err := ssh.SmartDiskCommand(ssh.ProfileLinux, name, "ata")
			if err != nil {
				t.Fatal(err)
			}
			out[cmd] = disk
			diskCmds = append(diskCmds, cmd)
		}
		inner := &fake.Runner{Key: host.PublicKey(), Out: out}
		runner := &delayRunner{inner: inner, first: 80 * time.Millisecond, disk: 40 * time.Millisecond, diskCmds: diskCmds}
		report, err := Run(context.Background(), runner, Request{
			Address: "pc", User: "barnacle", Profile: ssh.ProfileLinux,
			Signer: user, SMART: true, Timeout: 150 * time.Millisecond,
			Pinned: gossh.FingerprintSHA256(host.PublicKey()),
		})
		if err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"/dev/sda", "/dev/sdb", "/dev/sdc"} {
			check := find(t, report, "smart:"+name)
			if check.Status != StatusPass {
				t.Fatalf("%s %+v", name, check)
			}
			if strings.Contains(strings.ToLower(check.Hint), "sudoers") {
				t.Fatalf("timeout hint %+v", check)
			}
		}
		if err := AllowSave(report, false); err != nil {
			t.Fatal(err)
		}
		if runner.diskRuns != 1 {
			t.Fatalf("disk sessions %d, want one batched run", runner.diskRuns)
		}
	})
}

func TestSmartHintDistinguishesTimeout(t *testing.T) {
	t.Run("preflight: a SMART timeout does not suggest a sudoers line", func(t *testing.T) {
		hint := smartHint("barnacle", "", context.DeadlineExceeded)
		if strings.Contains(strings.ToLower(hint), "sudoers") {
			t.Fatalf("hint %q", hint)
		}
		if !strings.Contains(strings.ToLower(hint), "timed out") && !strings.Contains(strings.ToLower(hint), "timeout") {
			t.Fatalf("hint %q", hint)
		}
		sudo := smartHint("barnacle", "sudo: a password is required", errors.New("exit status 1"))
		if !strings.Contains(sudo, ssh.SudoersLine("barnacle")) {
			t.Fatalf("sudo hint %q", sudo)
		}
	})
}

func TestHostKeyMismatchKeepsPin(t *testing.T) {
	host := key(t)
	user := key(t)
	other := key(t)
	runner := &fake.Runner{Key: other.PublicKey(), Out: linuxOut(t)}
	pinned := gossh.FingerprintSHA256(host.PublicKey())
	report, err := Run(context.Background(), runner, Request{
		Address: "pc", User: "barnacle", Profile: ssh.ProfileLinux,
		Signer: user, Pinned: pinned,
	})
	if err != nil {
		t.Fatal(err)
	}
	check := find(t, report, "hostkey")
	if check.Status != StatusFail || report.Pin != pinned {
		t.Fatalf("pin %q check %+v", report.Pin, check)
	}
	if err := AllowSave(report, true); !errors.Is(err, ErrRefused) {
		t.Fatal(err)
	}
}

func TestRunRejectsInvalidRequest(t *testing.T) {
	user := key(t)
	if _, err := Run(context.Background(), nil, Request{User: "barnacle", Address: "pc", Signer: user}); err == nil {
		t.Fatal("nil runner accepted")
	}
	runner := &fake.Runner{}
	if _, err := Run(context.Background(), runner, Request{User: "barnacle", Address: "pc"}); err == nil {
		t.Fatal("nil signer accepted")
	}
	if _, err := Run(context.Background(), runner, Request{Address: "pc", Signer: user}); err == nil {
		t.Fatal("empty user accepted")
	}
	if _, err := Run(context.Background(), runner, Request{User: "barnacle", Signer: user}); err == nil {
		t.Fatal("empty address accepted")
	}
}

func TestOSMatchProfiles(t *testing.T) {
	if !osMatch(ssh.ProfileMacOS, "Darwin Kernel Version 24.0.0") {
		t.Fatal("Darwin was rejected")
	}
	if osMatch(ssh.ProfileMacOS, "Linux") {
		t.Fatal("Linux matched the macOS profile")
	}
	if !osMatch(ssh.ProfileWindows, "Microsoft Windows [Version 10.0]") {
		t.Fatal("Windows was rejected")
	}
	if osMatch(ssh.ProfileWindows, "Linux") {
		t.Fatal("Linux matched the Windows profile")
	}
	if osMatch("plan9", "Linux") {
		t.Fatal("unknown profile matched")
	}
}

func TestLoginFailIncludesAuthorizedKeys(t *testing.T) {
	user := key(t)
	pub, err := ssh.AuthorizedLine(string(gossh.MarshalAuthorizedKey(user.PublicKey())), ssh.ProfileLinux, "", false)
	if err != nil {
		t.Fatal(err)
	}
	runner := &fake.Runner{DialErr: errors.New("ssh: handshake failed")}
	report, err := Run(context.Background(), runner, Request{
		Address: "pc", User: "barnacle", Profile: ssh.ProfileLinux,
		Signer: user, Public: string(gossh.MarshalAuthorizedKey(user.PublicKey())),
		Pinned: "SHA256:already-pinned",
	})
	if err != nil {
		t.Fatal(err)
	}
	check := find(t, report, "login")
	if check.Status != StatusFail || !strings.Contains(check.Hint, "authorized_keys") {
		t.Fatalf("%+v", check)
	}
	if !strings.Contains(check.Hint, strings.TrimSpace(pub)) && !strings.Contains(check.Hint, "ssh-ed25519") {
		t.Fatalf("hint %q", check.Hint)
	}
}

func TestVersionOKDespiteExit(t *testing.T) {
	if !versionOKDespiteExit("smartctl 7.4") {
		t.Fatal("plain version output was treated as a password prompt")
	}
	if versionOKDespiteExit("sudo: a password is required") {
		t.Fatal("password prompt was accepted")
	}
	if firstLine("one\ntwo", nil) != "one" {
		t.Fatal("firstLine")
	}
	if firstLine("", errors.New("boom")) != "boom" {
		t.Fatal("firstLine error fallback")
	}
}

func runLinux(t *testing.T, tweak func(map[string][]byte), smart bool) Report {
	t.Helper()
	host := key(t)
	user := key(t)
	out := linuxOut(t)
	if smart {
		out[ssh.SmartVersionCommand(ssh.ProfileLinux)] = []byte("smartctl 7.4\n")
		out[ssh.SmartScanCommand(ssh.ProfileLinux)] = []byte(`{"devices":[]}`)
	}
	if tweak != nil {
		tweak(out)
	}
	runner := &fake.Runner{Key: host.PublicKey(), Out: out}
	report, err := Run(context.Background(), runner, Request{
		Address: "pc", User: "barnacle", Profile: ssh.ProfileLinux,
		Signer: user, SMART: smart, Pinned: gossh.FingerprintSHA256(host.PublicKey()),
	})
	if err != nil {
		t.Fatal(err)
	}
	return report
}

func linuxOut(t *testing.T) map[string][]byte {
	t.Helper()
	sections, err := ssh.PollSections(ssh.ProfileLinux)
	if err != nil {
		t.Fatal(err)
	}
	osCmd, err := ssh.OSCommand(ssh.ProfileLinux)
	if err != nil {
		t.Fatal(err)
	}
	root, err := ssh.RootCommand(ssh.ProfileLinux)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string][]byte{
		osCmd:  []byte("Linux\n"),
		root:   []byte("1000\n"),
		"load": []byte("0.1 0.2 0.3 1/2 3\n"),
		"stat": []byte("cpu  1 0 1 10 0 0 0 0\n"),
		"mem":  []byte("MemTotal: 1000 kB\nMemAvailable: 400 kB\n"),
		"net":  []byte("eth0: 1 0 0 0 0 0 0 0 1 0 0 0 0 0 0 0\n"),
		"df":   []byte("Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/sda1 100 40 50 45% /\n"),
	}
	bodies := map[string][]byte{
		"loadavg": out["load"],
		"stat":    out["stat"],
		"meminfo": out["mem"],
		"netdev":  out["net"],
		"df":      out["df"],
	}
	delete(out, "load")
	delete(out, "stat")
	delete(out, "mem")
	delete(out, "net")
	delete(out, "df")
	for _, section := range sections {
		out[section.Command] = bodies[section.Name]
	}
	return out
}

func mustCmd(t *testing.T, name string) string {
	t.Helper()
	switch name {
	case "df":
		sections, err := ssh.PollSections(ssh.ProfileLinux)
		if err != nil {
			t.Fatal(err)
		}
		for _, section := range sections {
			if section.Name == "df" {
				return section.Command
			}
		}
	case "root":
		cmd, err := ssh.RootCommand(ssh.ProfileLinux)
		if err != nil {
			t.Fatal(err)
		}
		return cmd
	}
	t.Fatalf("command %s", name)
	return ""
}

func find(t *testing.T, report Report, name string) Check {
	t.Helper()
	for _, check := range report.Checks {
		if check.Name == name {
			return check
		}
	}
	t.Fatalf("missing %s in %+v", name, report.Checks)
	return Check{}
}

// delayRunner spends first on the opening session and disk on each disk
// command, matching a multi-disk host that shares one preflight budget.
type delayRunner struct {
	inner    ssh.Runner
	first    time.Duration
	disk     time.Duration
	diskCmds []string
	diskRuns int
}

func (r *delayRunner) Run(ctx context.Context, dial ssh.Dial, commands []string) (ssh.Result, error) {
	wait := r.first
	disk := false
	for _, cmd := range commands {
		for _, diskCmd := range r.diskCmds {
			if cmd == diskCmd {
				disk = true
				wait = r.disk * time.Duration(len(commands))
				break
			}
		}
	}
	if disk {
		r.diskRuns++
		if len(commands) == 1 {
			wait = r.disk
		}
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ssh.Result{}, ctx.Err()
	case <-timer.C:
	}
	return r.inner.Run(ctx, dial, commands)
}

func TestCancelReturnsContextError(t *testing.T) {
	t.Run("preflight: cancel during the opening session returns ctx.Err", func(t *testing.T) {
		user := key(t)
		started := make(chan struct{})
		runner := &blockUntilCancel{started: started}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		done := make(chan struct{})
		var report Report
		var err error
		go func() {
			report, err = Run(ctx, runner, Request{
				Address: "pc", User: "barnacle", Profile: ssh.ProfileLinux, Signer: user,
			})
			close(done)
		}()
		<-started
		cancel()
		<-done
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("err %v report %+v", err, report)
		}
		if len(report.Checks) != 0 {
			t.Fatalf("cancel reported a login failure %+v", report.Checks)
		}
	})

	t.Run("preflight: cancel during SMART disk reads returns ctx.Err", func(t *testing.T) {
		host := key(t)
		user := key(t)
		out := linuxOut(t)
		out[ssh.SmartVersionCommand(ssh.ProfileLinux)] = []byte("smartctl 7.4\n")
		out[ssh.SmartScanCommand(ssh.ProfileLinux)] = []byte(`{"devices":[{"name":"/dev/sda","type":"ata"}]}`)
		diskCmd, err := ssh.SmartDiskCommand(ssh.ProfileLinux, "/dev/sda", "ata")
		if err != nil {
			t.Fatal(err)
		}
		inner := &fake.Runner{Key: host.PublicKey(), Out: out}
		started := make(chan struct{})
		runner := &blockDiskUntilCancel{inner: inner, disk: diskCmd, started: started}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		done := make(chan struct{})
		var report Report
		var runErr error
		go func() {
			report, runErr = Run(ctx, runner, Request{
				Address: "pc", User: "barnacle", Profile: ssh.ProfileLinux,
				Signer: user, SMART: true, Pinned: gossh.FingerprintSHA256(host.PublicKey()),
			})
			close(done)
		}()
		<-started
		cancel()
		<-done
		if !errors.Is(runErr, context.Canceled) {
			t.Fatalf("err %v report %+v", runErr, report)
		}
	})
}

type blockUntilCancel struct {
	started chan struct{}
}

func (r *blockUntilCancel) Run(ctx context.Context, dial ssh.Dial, commands []string) (ssh.Result, error) {
	close(r.started)
	<-ctx.Done()
	return ssh.Result{}, ctx.Err()
}

type blockDiskUntilCancel struct {
	inner   ssh.Runner
	disk    string
	started chan struct{}
}

func (r *blockDiskUntilCancel) Run(ctx context.Context, dial ssh.Dial, commands []string) (ssh.Result, error) {
	for _, cmd := range commands {
		if cmd == r.disk {
			close(r.started)
			<-ctx.Done()
			return ssh.Result{}, ctx.Err()
		}
	}
	return r.inner.Run(ctx, dial, commands)
}

func key(t *testing.T) gossh.Signer {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := gossh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s
}
