// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package ssh_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"strings"
	"testing"

	"github.com/seanmcadam/barnacle/internal/collect/ssh"
	"github.com/seanmcadam/barnacle/internal/collect/ssh/fake"
	gossh "golang.org/x/crypto/ssh"
)

func TestInstall(t *testing.T) {
	line := mustLine(t)
	const secret = "install-secret-value"

	t.Run("install: a password session writes the key and the smartctl sudoers drop-in", func(t *testing.T) {
		key := hostKey(t)
		runner := &fake.Password{Key: key}
		res, err := ssh.Install(context.Background(), runner, req(secret, line, gossh.FingerprintSHA256(key)))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(res.Pin, "SHA256:") {
			t.Fatalf("pin %s", res.Pin)
		}
		if len(runner.Calls) != 2 {
			t.Fatalf("calls %d", len(runner.Calls))
		}
		for _, call := range runner.Calls {
			if strings.Contains(call, secret) {
				t.Fatal("password was placed in the command text")
			}
		}
	})

	t.Run("install: a second run uses the same idempotent script", func(t *testing.T) {
		key := hostKey(t)
		pin := gossh.FingerprintSHA256(key)
		runner := &fake.Password{Key: key}
		if _, err := ssh.Install(context.Background(), runner, req(secret, line, pin)); err != nil {
			t.Fatal(err)
		}
		if _, err := ssh.Install(context.Background(), runner, req(secret, line, pin)); err != nil {
			t.Fatal(err)
		}
		if len(runner.Calls) != 4 {
			t.Fatalf("calls %d", len(runner.Calls))
		}
		first := append([]string(nil), runner.Calls[:2]...)
		second := runner.Calls[2:]
		if first[0] != second[0] || first[1] != second[1] {
			t.Fatal("second run built a different command")
		}
	})

	t.Run("install: a wrong password is refused and is not in the error", func(t *testing.T) {
		key := hostKey(t)
		runner := &fake.Password{Key: key, AuthErr: ssh.ErrAuth}
		_, err := ssh.Install(context.Background(), runner, req(secret, line, gossh.FingerprintSHA256(key)))
		if !errors.Is(err, ssh.ErrAuth) {
			t.Fatalf("err %v", err)
		}
		if strings.Contains(err.Error(), secret) {
			t.Fatal("error contains the password")
		}
		if len(runner.Calls) != 0 {
			t.Fatal("commands ran after authentication failed")
		}
	})

	t.Run("install: a sudo failure is refused and is not in the error", func(t *testing.T) {
		key := hostKey(t)
		runner := &fake.Password{Key: key, FailSudo: true, SudoOutput: []byte(secret + "\nSorry, try again\n")}
		res, err := ssh.Install(context.Background(), runner, req(secret, line, gossh.FingerprintSHA256(key)))
		if !errors.Is(err, ssh.ErrSudo) {
			t.Fatalf("err %v", err)
		}
		if strings.Contains(err.Error(), secret) {
			t.Fatal("error contains the password")
		}
		if !strings.Contains(err.Error(), "the key was not installed") {
			t.Fatalf("key failure not reported: %v", err)
		}
		if !strings.Contains(err.Error(), "Sorry, try again") {
			t.Fatalf("scrubbed sudo output missing: %v", err)
		}
		if res.Key != "" || res.SMARTSudo != "" {
			t.Fatalf("failed key reported as installed: %+v", res)
		}
	})

	t.Run("install: a SMART sudoers failure after the key is written is a partial success", func(t *testing.T) {
		key := hostKey(t)
		runner := &fake.Password{
			Key: key, FailSudo: true,
			SudoOutput: []byte("\nsudo: a password is required\n" + secret + "\n"),
		}
		in := req(secret, line, gossh.FingerprintSHA256(key))
		in.LoginUser = "barnacle"
		res, err := ssh.Install(context.Background(), runner, in)
		if err != nil {
			t.Fatal(err)
		}
		if res.Key == "" {
			t.Fatal("key install was not recorded")
		}
		if res.SMARTSudo != "sudo: a password is required" {
			t.Fatalf("smart sudo %q", res.SMARTSudo)
		}
		if strings.Contains(res.SMARTSudo, secret) {
			t.Fatal("smart sudo error contains the password")
		}
		if len(runner.Calls) != 2 {
			t.Fatalf("calls %d", len(runner.Calls))
		}
	})

	t.Run("install: a changed host key is refused and the pin is kept", func(t *testing.T) {
		pinned := "SHA256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
		runner := &fake.Password{Key: hostKey(t)}
		res, err := ssh.Install(context.Background(), runner, req(secret, line, pinned))
		if !errors.Is(err, ssh.ErrHostKey) {
			t.Fatalf("err %v", err)
		}
		if res.Pin != pinned {
			t.Fatalf("pin changed to %s", res.Pin)
		}
		if strings.Contains(err.Error(), secret) {
			t.Fatal("error contains the password")
		}
	})

	t.Run("install: Windows is not supported yet", func(t *testing.T) {
		runner := &fake.Password{Key: hostKey(t)}
		in := req(secret, line, "")
		in.Profile = ssh.ProfileWindows
		_, err := ssh.Install(context.Background(), runner, in)
		if !errors.Is(err, ssh.ErrWindows) {
			t.Fatalf("err %v", err)
		}
		if len(runner.Calls) != 0 {
			t.Fatal("windows install dialed")
		}
	})
}

func TestInstallSudoMessages(t *testing.T) {
	line := mustLine(t)
	const secret = "install-secret-value"
	payload := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("barnacle-sudo-wrapper-", 12)))
	denial := "Sorry, user barnacle is not allowed to execute '/usr/bin/sh -c printf '%s' '" + payload + "' | (base64 -d 2>/dev/null || base64 -D) | sh' as root on desktop1."

	assertNoLeak := func(t *testing.T, text string) {
		t.Helper()
		if strings.Contains(text, secret) {
			t.Fatal("password leaked")
		}
		if strings.Contains(text, payload) || strings.Contains(text, "sh -c") || strings.Contains(text, "base64") {
			t.Fatalf("sudo wrapper leaked: %q", text)
		}
	}

	t.Run("install: a sudo denial that quotes the base64 wrapper is summarized", func(t *testing.T) {
		key := hostKey(t)
		runner := &fake.Password{Key: key, FailSudo: true, SudoOutput: []byte(secret + "\n" + denial + "\n")}
		in := req(secret, line, gossh.FingerprintSHA256(key))
		in.LoginUser = "barnacle"
		res, err := ssh.Install(context.Background(), runner, in)
		if err != nil {
			t.Fatal(err)
		}
		if res.Key == "" {
			t.Fatal("key install was not recorded")
		}
		if res.SMARTSudo != "user is not allowed to run sudo for this command" {
			t.Fatalf("smart sudo %q", res.SMARTSudo)
		}
		assertNoLeak(t, res.SMARTSudo)
	})

	t.Run("install: a key-step sudo denial that quotes the base64 wrapper is summarized", func(t *testing.T) {
		key := hostKey(t)
		runner := &fake.Password{Key: key, FailSudo: true, SudoOutput: []byte(denial + "\n" + secret + "\n")}
		_, err := ssh.Install(context.Background(), runner, req(secret, line, gossh.FingerprintSHA256(key)))
		if !errors.Is(err, ssh.ErrSudo) {
			t.Fatalf("err %v", err)
		}
		if !strings.Contains(err.Error(), "the key was not installed") {
			t.Fatalf("key failure not reported: %v", err)
		}
		if !strings.Contains(err.Error(), "user is not allowed to run sudo for this command") {
			t.Fatalf("sudo denial not summarized: %v", err)
		}
		assertNoLeak(t, err.Error())
	})

	t.Run("install: a sudoers-file denial is summarized without the incident lecture", func(t *testing.T) {
		key := hostKey(t)
		runner := &fake.Password{
			Key: key, FailSudo: true,
			SudoOutput: []byte("barnacle is not in the sudoers file. This incident will be reported.\n" + secret + "\n"),
		}
		in := req(secret, line, gossh.FingerprintSHA256(key))
		in.LoginUser = "barnacle"
		res, err := ssh.Install(context.Background(), runner, in)
		if err != nil {
			t.Fatal(err)
		}
		if res.SMARTSudo != "user is not in the sudoers file" {
			t.Fatalf("smart sudo %q", res.SMARTSudo)
		}
		if strings.Contains(res.SMARTSudo, secret) {
			t.Fatal("smart sudo error contains the password")
		}
	})

	t.Run("install: a missing sudo password is reported clearly", func(t *testing.T) {
		key := hostKey(t)
		runner := &fake.Password{
			Key: key, FailSudo: true,
			SudoOutput: []byte("sudo: a password is required\n" + secret + "\n"),
		}
		in := req(secret, line, gossh.FingerprintSHA256(key))
		in.LoginUser = "barnacle"
		res, err := ssh.Install(context.Background(), runner, in)
		if err != nil {
			t.Fatal(err)
		}
		if res.SMARTSudo != "sudo: a password is required" {
			t.Fatalf("smart sudo %q", res.SMARTSudo)
		}
		if strings.Contains(res.SMARTSudo, secret) {
			t.Fatal("smart sudo error contains the password")
		}
	})

	t.Run("install: an incorrect sudo password is reported without the password", func(t *testing.T) {
		key := hostKey(t)
		runner := &fake.Password{
			Key: key, FailSudo: true,
			SudoOutput: []byte("Sorry, try again.\n" + secret + "\nsudo: 3 incorrect password attempts\n"),
		}
		in := req(secret, line, gossh.FingerprintSHA256(key))
		in.LoginUser = "barnacle"
		res, err := ssh.Install(context.Background(), runner, in)
		if err != nil {
			t.Fatal(err)
		}
		if res.SMARTSudo != "sudo: 3 incorrect password attempts" {
			t.Fatalf("smart sudo %q", res.SMARTSudo)
		}
		if strings.Contains(res.SMARTSudo, secret) {
			t.Fatal("smart sudo error contains the password")
		}
	})

	t.Run("install: a retry prompt is kept when that is the only sudo error", func(t *testing.T) {
		key := hostKey(t)
		runner := &fake.Password{Key: key, FailSudo: true, SudoOutput: []byte("Sorry, try again.\n" + secret + "\n")}
		_, err := ssh.Install(context.Background(), runner, req(secret, line, gossh.FingerprintSHA256(key)))
		if !errors.Is(err, ssh.ErrSudo) {
			t.Fatalf("err %v", err)
		}
		if !strings.Contains(err.Error(), "Sorry, try again.") {
			t.Fatalf("retry prompt missing: %v", err)
		}
		if strings.Contains(err.Error(), secret) {
			t.Fatal("error contains the password")
		}
	})

	t.Run("install: sudo command not found is reported clearly", func(t *testing.T) {
		key := hostKey(t)
		runner := &fake.Password{Key: key, FailSudo: true, SudoOutput: []byte("sudo: command not found\n")}
		in := req(secret, line, gossh.FingerprintSHA256(key))
		in.LoginUser = "barnacle"
		res, err := ssh.Install(context.Background(), runner, in)
		if err != nil {
			t.Fatal(err)
		}
		if res.SMARTSudo != "sudo: command not found" {
			t.Fatalf("smart sudo %q", res.SMARTSudo)
		}
	})

	t.Run("install: an inner visudo failure stays readable", func(t *testing.T) {
		key := hostKey(t)
		runner := &fake.Password{Key: key, FailSudo: true, SudoOutput: []byte("visudo: command not found\n" + secret + "\n")}
		in := req(secret, line, gossh.FingerprintSHA256(key))
		in.LoginUser = "barnacle"
		res, err := ssh.Install(context.Background(), runner, in)
		if err != nil {
			t.Fatal(err)
		}
		if res.SMARTSudo != "visudo: command not found" {
			t.Fatalf("smart sudo %q", res.SMARTSudo)
		}
		if strings.Contains(res.SMARTSudo, secret) {
			t.Fatal("smart sudo error contains the password")
		}
	})

	t.Run("install: a read-only sudoers directory stays readable", func(t *testing.T) {
		key := hostKey(t)
		reason := "cp: cannot create regular file '/etc/sudoers.d/barnacle-smartctl-barnacle': Read-only file system"
		runner := &fake.Password{Key: key, FailSudo: true, SudoOutput: []byte(reason + "\n")}
		in := req(secret, line, gossh.FingerprintSHA256(key))
		in.LoginUser = "barnacle"
		res, err := ssh.Install(context.Background(), runner, in)
		if err != nil {
			t.Fatal(err)
		}
		if res.SMARTSudo != reason {
			t.Fatalf("smart sudo %q", res.SMARTSudo)
		}
	})

	t.Run("install: an unfamiliar sudo denial still drops the base64 wrapper", func(t *testing.T) {
		key := hostKey(t)
		odd := "sudo: barnacle is not permitted to run '/bin/sh -c printf '%s' '" + payload + "' | (base64 -d) | sh' on desktop1"
		runner := &fake.Password{Key: key, FailSudo: true, SudoOutput: []byte(odd + "\n" + secret + "\n")}
		in := req(secret, line, gossh.FingerprintSHA256(key))
		in.LoginUser = "barnacle"
		res, err := ssh.Install(context.Background(), runner, in)
		if err != nil {
			t.Fatal(err)
		}
		if res.SMARTSudo == "" {
			t.Fatal("smart sudo reason missing")
		}
		if !strings.Contains(res.SMARTSudo, "not permitted") {
			t.Fatalf("smart sudo %q", res.SMARTSudo)
		}
		assertNoLeak(t, res.SMARTSudo)
	})
}

func req(secret, line, pinned string) ssh.InstallRequest {
	return ssh.InstallRequest{
		Address: "192.0.2.20", Port: 22, LoginUser: "admin", Password: []byte(secret),
		MonitorUser: "barnacle", Profile: ssh.ProfileLinux, Line: line, SMART: true, Pinned: pinned,
	}
}

func mustLine(t *testing.T) string {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := gossh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	pub := string(gossh.MarshalAuthorizedKey(signer.PublicKey()))
	line, err := ssh.AuthorizedLine(pub, ssh.ProfileLinux, "", true)
	if err != nil {
		t.Fatal(err)
	}
	return line
}

func hostKey(t *testing.T) gossh.PublicKey {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := gossh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return signer.PublicKey()
}
