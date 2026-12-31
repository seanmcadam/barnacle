// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package preflight

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/seanmcadam/barnacle/internal/collect/ssh"
	"github.com/seanmcadam/barnacle/internal/collect/ssh/fake"
	gossh "golang.org/x/crypto/ssh"
)

func TestAllowSaveEmptyAndInfo(t *testing.T) {
	if err := AllowSave(Report{}, false); !errors.Is(err, ErrRefused) {
		t.Fatalf("empty report %v", err)
	}
	report := Report{Checks: []Check{{Name: "shell", Status: StatusInfo, Detail: "wide"}}}
	if err := AllowSave(report, false); err != nil {
		t.Fatal(err)
	}
}

func TestRunProfileAndHostKeyPaths(t *testing.T) {
	user := key(t)
	runner := &fake.Runner{}
	if _, err := Run(context.Background(), runner, Request{
		Address: "pc", User: "barnacle", Profile: "plan9", Signer: user,
	}); err == nil {
		t.Fatal("unknown profile accepted")
	}

	host := key(t)
	unconfirmed := &fake.Runner{Key: host.PublicKey(), Out: linuxOut(t)}
	report, err := Run(context.Background(), unconfirmed, Request{
		Address: "pc", User: "barnacle", Profile: ssh.ProfileLinux, Signer: user,
	})
	if err != nil {
		t.Fatal(err)
	}
	check := find(t, report, "hostkey")
	if check.Status != StatusFail || !strings.Contains(check.Detail, "presented") {
		t.Fatalf("%+v", check)
	}

	short := &shortRunner{inner: &fake.Runner{Key: host.PublicKey(), Out: linuxOut(t)}}
	report, err = Run(context.Background(), short, Request{
		Address: "pc", User: "barnacle", Profile: ssh.ProfileLinux, Signer: user,
		Pinned: gossh.FingerprintSHA256(host.PublicKey()),
	})
	if err != nil {
		t.Fatal(err)
	}
	if find(t, report, "login").Status != StatusFail {
		t.Fatalf("%+v", report)
	}
}

func TestCommandAndSMARTFailures(t *testing.T) {
	t.Run("os command error with empty output", func(t *testing.T) {
		host := key(t)
		user := key(t)
		cmd, err := ssh.OSCommand(ssh.ProfileLinux)
		if err != nil {
			t.Fatal(err)
		}
		runner := &emptyFailRunner{
			inner: &fake.Runner{Key: host.PublicKey(), Out: linuxOut(t)},
			fail:  cmd,
		}
		report, err := Run(context.Background(), runner, Request{
			Address: "pc", User: "barnacle", Profile: ssh.ProfileLinux,
			Signer: user, Pinned: gossh.FingerprintSHA256(host.PublicKey()),
		})
		if err != nil {
			t.Fatal(err)
		}
		if find(t, report, "os").Status != StatusFail {
			t.Fatalf("%+v", find(t, report, "os"))
		}
	})

	t.Run("root command error with empty output", func(t *testing.T) {
		host := key(t)
		user := key(t)
		runner := &emptyFailRunner{
			inner: &fake.Runner{Key: host.PublicKey(), Out: linuxOut(t)},
			fail:  mustCmd(t, "root"),
		}
		report, err := Run(context.Background(), runner, Request{
			Address: "pc", User: "barnacle", Profile: ssh.ProfileLinux,
			Signer: user, Pinned: gossh.FingerprintSHA256(host.PublicKey()),
		})
		if err != nil {
			t.Fatal(err)
		}
		if find(t, report, "root").Status != StatusFail {
			t.Fatalf("%+v", find(t, report, "root"))
		}
	})

	t.Run("windows administrator is a warn", func(t *testing.T) {
		host := key(t)
		user := key(t)
		out := windowsOut(t)
		root, err := ssh.RootCommand(ssh.ProfileWindows)
		if err != nil {
			t.Fatal(err)
		}
		out[root] = []byte("True\n")
		runner := &fake.Runner{Key: host.PublicKey(), Out: out}
		report, err := Run(context.Background(), runner, Request{
			Address: "pc", User: "barnacle", Profile: ssh.ProfileWindows,
			Signer: user, Pinned: gossh.FingerprintSHA256(host.PublicKey()),
		})
		if err != nil {
			t.Fatal(err)
		}
		if find(t, report, "root").Status != StatusWarn {
			t.Fatalf("%+v", find(t, report, "root"))
		}
	})

	t.Run("smart version command error after a parseable version", func(t *testing.T) {
		host := key(t)
		user := key(t)
		out := linuxOut(t)
		ver := ssh.SmartVersionCommand(ssh.ProfileLinux)
		out[ver] = []byte("sudo: a password is required\nsmartctl 7.4\n")
		out[ssh.SmartScanCommand(ssh.ProfileLinux)] = []byte(`{"devices":[{"name":"/dev/sda","type":"ata"}]}`)
		diskCmd, err := ssh.SmartDiskCommand(ssh.ProfileLinux, "/dev/sda", "ata")
		if err != nil {
			t.Fatal(err)
		}
		out[diskCmd] = []byte(`{"device":{"name":"/dev/sda","type":"ata"},"smart_status":{"passed":true}}`)
		runner := &fake.Runner{
			Key: host.PublicKey(), Out: out,
			Fail: map[string]error{ver: errors.New("sudo: a password is required")},
		}
		report, err := Run(context.Background(), runner, Request{
			Address: "pc", User: "barnacle", Profile: ssh.ProfileLinux,
			Signer: user, SMART: true, Pinned: gossh.FingerprintSHA256(host.PublicKey()),
		})
		if err != nil {
			t.Fatal(err)
		}
		if find(t, report, "smart-version").Status != StatusFail {
			t.Fatalf("%+v", find(t, report, "smart-version"))
		}
	})

	t.Run("invalid disk path fails that disk", func(t *testing.T) {
		report := runLinux(t, func(out map[string][]byte) {
			out[ssh.SmartVersionCommand(ssh.ProfileLinux)] = []byte("smartctl 7.4\n")
			out[ssh.SmartScanCommand(ssh.ProfileLinux)] = []byte(`{"devices":[{"name":"/dev/../etc","type":"ata"}]}`)
		}, true)
		check := find(t, report, "smart:/dev/../etc")
		if check.Status != StatusFail {
			t.Fatalf("%+v", check)
		}
	})

	t.Run("disk read error, parse error, and standby skip", func(t *testing.T) {
		host := key(t)
		user := key(t)
		out := linuxOut(t)
		out[ssh.SmartVersionCommand(ssh.ProfileLinux)] = []byte("smartctl 7.4\n")
		out[ssh.SmartScanCommand(ssh.ProfileLinux)] = []byte(`{"devices":[{"name":"/dev/sda","type":"ata"},{"name":"/dev/sdb","type":"ata"},{"name":"/dev/sdc","type":"ata"}]}`)
		sda, err := ssh.SmartDiskCommand(ssh.ProfileLinux, "/dev/sda", "ata")
		if err != nil {
			t.Fatal(err)
		}
		sdb, err := ssh.SmartDiskCommand(ssh.ProfileLinux, "/dev/sdb", "ata")
		if err != nil {
			t.Fatal(err)
		}
		sdc, err := ssh.SmartDiskCommand(ssh.ProfileLinux, "/dev/sdc", "ata")
		if err != nil {
			t.Fatal(err)
		}
		out[sda] = []byte("not json\n")
		out[sdb] = []byte(`{"power_mode":"STANDBY","device":{"name":"/dev/sdb"}}`)
		out[sdc] = []byte(`{"device":{"name":"/dev/sdc","type":"ata"},"smart_status":{"passed":true}}`)
		runner := &fake.Runner{Key: host.PublicKey(), Out: out}
		report, err := Run(context.Background(), runner, Request{
			Address: "pc", User: "barnacle", Profile: ssh.ProfileLinux,
			Signer: user, SMART: true, Pinned: gossh.FingerprintSHA256(host.PublicKey()),
		})
		if err != nil {
			t.Fatal(err)
		}
		if find(t, report, "smart:/dev/sda").Status != StatusFail {
			t.Fatalf("parse %+v", find(t, report, "smart:/dev/sda"))
		}
		skip := find(t, report, "smart:/dev/sdb")
		if skip.Status != StatusPass || !strings.Contains(skip.Detail, "standby") {
			t.Fatalf("skip %+v", skip)
		}
		if find(t, report, "smart:/dev/sdc").Status != StatusPass {
			t.Fatalf("ok %+v", find(t, report, "smart:/dev/sdc"))
		}

		inner := &fake.Runner{Key: host.PublicKey(), Out: out}
		failed, err := Run(context.Background(), &diskErrorRunner{inner: inner}, Request{
			Address: "pc", User: "barnacle", Profile: ssh.ProfileLinux,
			Signer: user, SMART: true, Pinned: gossh.FingerprintSHA256(host.PublicKey()),
		})
		if err != nil {
			t.Fatal(err)
		}
		if find(t, failed, "smart:/dev/sda").Status != StatusFail {
			t.Fatalf("read %+v", find(t, failed, "smart:/dev/sda"))
		}
	})

	t.Run("os mismatch is a fail", func(t *testing.T) {
		report := runLinux(t, func(out map[string][]byte) {
			cmd, err := ssh.OSCommand(ssh.ProfileLinux)
			if err != nil {
				t.Fatal(err)
			}
			out[cmd] = []byte("Darwin\n")
		}, false)
		check := find(t, report, "os")
		if check.Status != StatusFail || !strings.Contains(check.Detail, "Darwin") {
			t.Fatalf("%+v", check)
		}
	})

	t.Run("unparseable smart version and scan fail", func(t *testing.T) {
		report := runLinux(t, func(out map[string][]byte) {
			out[ssh.SmartVersionCommand(ssh.ProfileLinux)] = []byte("not smartctl\n")
			out[ssh.SmartScanCommand(ssh.ProfileLinux)] = []byte("not json\n")
		}, true)
		if find(t, report, "smart-version").Status != StatusFail {
			t.Fatalf("%+v", find(t, report, "smart-version"))
		}
		if find(t, report, "smart-scan").Status != StatusFail {
			t.Fatalf("%+v", find(t, report, "smart-scan"))
		}
	})

	t.Run("shell not found is info and includes the authorized_keys line", func(t *testing.T) {
		host := key(t)
		user := key(t)
		runner := &shellFailRunner{
			inner:  &fake.Runner{Key: host.PublicKey(), Out: linuxOut(t)},
			output: []byte("sh: barnacle-probe: not found\n"),
		}
		report, err := Run(context.Background(), runner, Request{
			Address: "pc", User: "barnacle", Profile: ssh.ProfileLinux,
			Signer: user, Public: string(gossh.MarshalAuthorizedKey(user.PublicKey())),
			Pinned: gossh.FingerprintSHA256(host.PublicKey()),
		})
		if err != nil {
			t.Fatal(err)
		}
		check := find(t, report, "shell")
		if check.Status != StatusInfo || !strings.Contains(check.Hint, "authorized_keys") {
			t.Fatalf("%+v", check)
		}
	})
}

func TestSmartHintAndFirstLine(t *testing.T) {
	hint := smartHint("barnacle", "smartctl: not found", errors.New("exit status 127"))
	if !strings.Contains(hint, "smartmontools") {
		t.Fatalf("hint %q", hint)
	}
	if firstLine("", nil) != "smartctl version was not found" {
		t.Fatal("empty firstLine")
	}
	if firstLine("only", nil) != "only" {
		t.Fatal("single line")
	}
}

type emptyFailRunner struct {
	inner ssh.Runner
	fail  string
}

func (r *emptyFailRunner) Run(ctx context.Context, dial ssh.Dial, commands []string) (ssh.Result, error) {
	res, err := r.inner.Run(ctx, dial, commands)
	if err != nil {
		return res, err
	}
	for i, cmd := range commands {
		if cmd == r.fail && i < len(res.Commands) {
			res.Commands[i] = ssh.CommandResult{Err: errors.New("exit status 1")}
		}
	}
	return res, nil
}

type shellFailRunner struct {
	inner  ssh.Runner
	output []byte
}

func (r *shellFailRunner) Run(ctx context.Context, dial ssh.Dial, commands []string) (ssh.Result, error) {
	res, err := r.inner.Run(ctx, dial, commands)
	if err != nil {
		return res, err
	}
	for i, cmd := range commands {
		if cmd == ssh.ShellProbe() && i < len(res.Commands) {
			res.Commands[i] = ssh.CommandResult{Output: r.output, Err: errors.New("exit status 127")}
		}
	}
	return res, nil
}

type shortRunner struct {
	inner ssh.Runner
}

func (r *shortRunner) Run(ctx context.Context, dial ssh.Dial, commands []string) (ssh.Result, error) {
	res, err := r.inner.Run(ctx, dial, commands)
	if len(res.Commands) > 0 {
		res.Commands = res.Commands[:len(res.Commands)-1]
	}
	return res, err
}

type diskErrorRunner struct {
	inner ssh.Runner
}

func (r *diskErrorRunner) Run(ctx context.Context, dial ssh.Dial, commands []string) (ssh.Result, error) {
	for _, cmd := range commands {
		if strings.Contains(cmd, "smartctl") && strings.Contains(cmd, "/dev/sd") {
			return ssh.Result{}, errors.New("ssh: disk read failed")
		}
	}
	return r.inner.Run(ctx, dial, commands)
}

func windowsOut(t *testing.T) map[string][]byte {
	t.Helper()
	osCmd, err := ssh.OSCommand(ssh.ProfileWindows)
	if err != nil {
		t.Fatal(err)
	}
	root, err := ssh.RootCommand(ssh.ProfileWindows)
	if err != nil {
		t.Fatal(err)
	}
	sections, err := ssh.PollSections(ssh.ProfileWindows)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string][]byte{
		osCmd: []byte("Microsoft Windows [Version 10.0]\n"),
		root:  []byte("False\n"),
	}
	for _, section := range sections {
		out[section.Command] = []byte("cpu.load=10\nmem.total_kb=1000\nmem.free_kb=100\n")
	}
	return out
}
