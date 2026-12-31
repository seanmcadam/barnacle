// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/seanmcadam/barnacle/internal/collect/ssh"
	"github.com/seanmcadam/barnacle/internal/collect/ssh/fake"
	gossh "golang.org/x/crypto/ssh"
)

func TestCaptureUsageAndFlags(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := captureCmd(&stdout, &stderr, nil); code != 2 || !strings.Contains(stderr.String(), "barnacle capture") {
		t.Fatalf("missing kind %d %s", code, stderr.String())
	}
	stderr.Reset()
	if code := captureCmd(&stdout, &stderr, []string{"-h"}); code != 0 {
		t.Fatalf("help %d", code)
	}
	stderr.Reset()
	if code := captureCmd(&stdout, &stderr, []string{"--help"}); code != 0 {
		t.Fatalf("long help %d", code)
	}
	stderr.Reset()
	if code := captureCmd(&stdout, &stderr, []string{"nope"}); code != 2 || !strings.Contains(stderr.String(), `capture "nope"`) {
		t.Fatalf("unknown %d %s", code, stderr.String())
	}
	stderr.Reset()
	if code := captureCmd(&stdout, &stderr, []string{"syslog", "-h"}); code != 0 {
		t.Fatalf("flag help %d %s", code, stderr.String())
	}
	stderr.Reset()
	if code := captureCmd(&stdout, &stderr, []string{"syslog", "--nope"}); code != 2 {
		t.Fatalf("bad flag %d", code)
	}
	stderr.Reset()
	if code := captureCmd(&stdout, &stderr, []string{"syslog", "--file", "x", "extra"}); code != 2 || !strings.Contains(stderr.String(), "unexpected") {
		t.Fatalf("extra arg %d %s", code, stderr.String())
	}
	stderr.Reset()
	if code := captureCmd(&stdout, &stderr, []string{"smart", "--name", "pi", "--source", "disk"}); code != 2 || !strings.Contains(stderr.String(), "--device") {
		t.Fatalf("missing device %d %s", code, stderr.String())
	}
	stderr.Reset()
	if code := captureCmd(&stdout, &stderr, []string{"syslog"}); code != 1 || !strings.Contains(stderr.String(), "one of --file") {
		t.Fatalf("syslog source %d %s", code, stderr.String())
	}
	stderr.Reset()
	if code := captureCmd(&stdout, &stderr, []string{"syslog", "--file", "missing", "--listen", "127.0.0.1:9"}); code != 1 {
		t.Fatalf("two sources %d %s", code, stderr.String())
	}
	stderr.Reset()
	if code := captureCmd(&stdout, &stderr, []string{"syslog", "--file", filepath.Join(t.TempDir(), "missing"), "--name", "pi", "--source", "nas"}); code != 1 {
		t.Fatalf("missing file %d %s", code, stderr.String())
	}
}

func TestCaptureSyslogListenAndFrom(t *testing.T) {
	dir := t.TempDir()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := pc.LocalAddr().String()
	if err := pc.Close(); err != nil {
		t.Fatal(err)
	}

	done := make(chan int, 1)
	var stdout, stderr bytes.Buffer
	go func() {
		done <- captureCmd(&stdout, &stderr, []string{
			"syslog", "--listen", addr, "--timeout", "2s",
			"--name", "pi", "--source", "home NAS, Debian 12", "--dir", dir,
			"--hostname", "nas", "--username", "lonvick",
		})
	}()
	conn, err := net.Dial("udp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	msg := []byte("<34>Oct 11 22:14:15 nas su: hello from lonvick\n")
	deadline := time.Now().Add(2 * time.Second)
	var code int
	for {
		_, _ = conn.Write(msg)
		select {
		case code = <-done:
			goto finished
		default:
			if time.Now().After(deadline) {
				t.Fatal("listen capture did not finish")
			}
			runtime.Gosched()
		}
	}
finished:
	if code != 0 {
		t.Fatalf("listen code %d stderr %s", code, stderr.String())
	}

	page := `<table id="syslog"><tbody>
<tr><td>2026 12 12 (Sat) 13:59:01</td><td>mint</td><td>user</td><td>notice</td><td>barnacle-capture</td></tr>
</tbody></table>`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/logs" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(page))
	}))
	defer srv.Close()
	stdout.Reset()
	stderr.Reset()
	code = captureCmd(&stdout, &stderr, []string{
		"syslog", "--from", srv.URL, "--name", "web", "--source", "home NAS, Debian 12", "--dir", dir,
	})
	if code != 0 {
		t.Fatalf("from code %d stderr %s", code, stderr.String())
	}

	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "nope", http.StatusInternalServerError)
	}))
	defer bad.Close()
	stderr.Reset()
	if code := captureCmd(&stdout, &stderr, []string{
		"syslog", "--from", bad.URL + "/logs", "--name", "bad", "--source", "home NAS, Debian 12", "--dir", dir,
	}); code != 1 {
		t.Fatalf("from error %d %s", code, stderr.String())
	}

	stderr.Reset()
	if code := captureCmd(&stdout, &stderr, []string{
		"syslog", "--listen", "256.0.0.1:1", "--timeout", "20ms",
		"--name", "x", "--source", "nas", "--dir", dir,
	}); code != 1 {
		t.Fatalf("bad listen %d %s", code, stderr.String())
	}

	pc, err = net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	timeoutAddr := pc.LocalAddr().String()
	if err := pc.Close(); err != nil {
		t.Fatal(err)
	}
	stderr.Reset()
	if code := captureCmd(&stdout, &stderr, []string{
		"syslog", "--listen", timeoutAddr, "--timeout", "20ms",
		"--name", "late", "--source", "nas", "--dir", dir,
	}); code != 1 {
		t.Fatalf("listen timeout %d %s", code, stderr.String())
	}

	stderr.Reset()
	if code := captureCmd(&stdout, &stderr, []string{
		"syslog", "--from", "http://127.0.0.1:1", "--timeout", "200ms",
		"--name", "down", "--source", "nas", "--dir", dir,
	}); code != 1 {
		t.Fatalf("from refused %d %s", code, stderr.String())
	}
}

func TestCaptureSSHProfileAndSmart(t *testing.T) {
	dir := t.TempDir()
	keyPath, pin, host := writeCaptureKey(t)
	command, sections, _, err := ssh.PollCommand(ssh.ProfileLinux)
	if err != nil {
		t.Fatal(err)
	}
	body := linuxCaptureBatch(sections)
	runner := &fake.Runner{Key: host, Out: map[string][]byte{command: body}}
	restore := captureRunner
	captureRunner = runner
	t.Cleanup(func() { captureRunner = restore })

	var stdout, stderr bytes.Buffer
	code := captureCmd(&stdout, &stderr, []string{
		"profile",
		"--address", "workstation.example",
		"--user", "barnacle",
		"--key", keyPath,
		"--pin", pin,
		"--profile", "linux",
		"--hostname", "workstation",
		"--username", "lonvick",
		"--name", "pi",
		"--source", "home PC, Debian 12",
		"--dir", dir,
	})
	if code != 0 {
		t.Fatalf("profile code %d stderr %s", code, stderr.String())
	}
	if !strings.Contains(stderr.String(), "host key") {
		t.Fatalf("host key not printed: %s", stderr.String())
	}

	smartCmd, err := ssh.SmartDiskCommand(ssh.ProfileLinux, "/dev/sda", "")
	if err != nil {
		t.Fatal(err)
	}
	runner.Out[smartCmd] = []byte(`{"device":{"name":"/dev/sda","protocol":"ATA"},"serial_number":"ABC123","smart_status":{"passed":true}}`)
	stdout.Reset()
	stderr.Reset()
	code = captureCmd(&stdout, &stderr, []string{
		"smart",
		"--address", "127.0.0.1",
		"--user", "barnacle",
		"--key", keyPath,
		"--pin", pin,
		"--device", "/dev/sda",
		"--name", "disk",
		"--source", "home PC disk, Debian 12",
		"--dir", dir,
	})
	if code != 0 {
		t.Fatalf("smart code %d stderr %s", code, stderr.String())
	}

	stderr.Reset()
	if code := captureCmd(&stdout, &stderr, []string{
		"profile", "--address", "127.0.0.1", "--user", "barnacle", "--key", keyPath,
		"--profile", "plan9", "--name", "pi", "--source", "pc", "--dir", dir, "--pin", pin,
	}); code != 1 {
		t.Fatalf("bad profile %d %s", code, stderr.String())
	}

	stderr.Reset()
	if code := captureCmd(&stdout, &stderr, []string{
		"smart", "--address", "127.0.0.1", "--user", "barnacle", "--key", keyPath,
		"--device", "sda", "--name", "disk", "--source", "disk", "--dir", dir, "--pin", pin,
	}); code != 1 {
		t.Fatalf("bad device %d %s", code, stderr.String())
	}
}

func TestCaptureSSHOutputErrors(t *testing.T) {
	dir := t.TempDir()
	keyPath, pin, host := writeCaptureKey(t)
	restore := captureRunner
	t.Cleanup(func() { captureRunner = restore })

	var stdout, stderr bytes.Buffer
	if code := captureCmd(&stdout, &stderr, []string{
		"profile", "--user", "barnacle", "--key", keyPath, "--name", "pi", "--source", "pc", "--dir", dir,
	}); code != 1 || !strings.Contains(stderr.String(), "--address") {
		t.Fatalf("missing address %d %s", code, stderr.String())
	}

	stderr.Reset()
	if code := captureCmd(&stdout, &stderr, []string{
		"profile", "--address", "127.0.0.1", "--user", "barnacle", "--key", filepath.Join(dir, "missing"),
		"--name", "pi", "--source", "pc", "--dir", dir,
	}); code != 1 {
		t.Fatalf("missing key %d %s", code, stderr.String())
	}

	badKey := filepath.Join(dir, "bad.key")
	if err := os.WriteFile(badKey, []byte("not a key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	stderr.Reset()
	if code := captureCmd(&stdout, &stderr, []string{
		"profile", "--address", "127.0.0.1", "--user", "barnacle", "--key", badKey,
		"--name", "pi", "--source", "pc", "--dir", dir,
	}); code != 1 {
		t.Fatalf("bad key %d %s", code, stderr.String())
	}

	captureRunner = &fake.Runner{Key: host}
	stderr.Reset()
	if code := captureCmd(&stdout, &stderr, []string{
		"profile", "--address", "127.0.0.1", "--user", "barnacle", "--key", keyPath,
		"--name", "pi", "--source", "pc", "--dir", dir,
	}); code != 1 || !strings.Contains(stderr.String(), "confirm the host key") {
		t.Fatalf("unconfirmed %d %s", code, stderr.String())
	}
	if code := captureCmd(&stdout, failWriter{}, []string{
		"profile", "--address", "127.0.0.1", "--user", "barnacle", "--key", keyPath,
		"--name", "pi", "--source", "pc", "--dir", dir,
	}); code != 1 {
		t.Fatalf("host key write %d", code)
	}

	captureRunner = &fake.Runner{Key: host, DialErr: errors.New("connection refused")}
	stderr.Reset()
	if code := captureCmd(&stdout, &stderr, []string{
		"profile", "--address", "127.0.0.1", "--user", "barnacle", "--key", keyPath, "--pin", pin,
		"--name", "pi", "--source", "pc", "--dir", dir,
	}); code != 1 || !strings.Contains(stderr.String(), "connection refused") {
		t.Fatalf("dial %d %s", code, stderr.String())
	}

	captureRunner = emptyCapture{}
	stderr.Reset()
	if code := captureCmd(&stdout, &stderr, []string{
		"profile", "--address", "127.0.0.1", "--user", "barnacle", "--key", keyPath, "--pin", pin,
		"--name", "pi", "--source", "pc", "--dir", dir,
	}); code != 1 || !strings.Contains(stderr.String(), "no command output") {
		t.Fatalf("empty %d %s", code, stderr.String())
	}

	command, _, _, err := ssh.PollCommand(ssh.ProfileLinux)
	if err != nil {
		t.Fatal(err)
	}
	captureRunner = &fake.Runner{
		Key:  host,
		Out:  map[string][]byte{command: nil},
		Fail: map[string]error{command: errors.New("denied")},
	}
	stderr.Reset()
	if code := captureCmd(&stdout, &stderr, []string{
		"profile", "--address", "127.0.0.1", "--user", "barnacle", "--key", keyPath, "--pin", pin,
		"--name", "pi", "--source", "pc", "--dir", dir,
	}); code != 1 || !strings.Contains(stderr.String(), "denied") {
		t.Fatalf("denied %d %s", code, stderr.String())
	}

	stderr.Reset()
	if code := captureCmd(failWriter{}, &stderr, []string{
		"syslog", "--file", writeSyslogMsg(t), "--name", "pi", "--source", "home NAS, Debian 12", "--dir", dir,
	}); code != 1 {
		t.Fatalf("stdout write %d", code)
	}
}

func TestSayWriteFailure(t *testing.T) {
	if code := say(failWriter{}, 0, "hello"); code != 1 {
		t.Fatalf("code %d", code)
	}
}

func writeCaptureKey(t *testing.T) (string, string, gossh.PublicKey) {
	t.Helper()
	_, userPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := gossh.MarshalPrivateKey(userPriv, "")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "id")
	if err := os.WriteFile(path, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatal(err)
	}
	_, hostPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	host, err := gossh.NewSignerFromKey(hostPriv)
	if err != nil {
		t.Fatal(err)
	}
	return path, gossh.FingerprintSHA256(host.PublicKey()), host.PublicKey()
}

func linuxCaptureBatch(sections []ssh.Section) []byte {
	body := map[string]string{
		"loadavg": "0.50 0.25 0.10 2/100 1234\n",
		"stat":    "cpu  1 2 3 4\n",
		"meminfo": "MemTotal: 1024 kB\n",
		"netdev":  "lo: 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16\n",
		"df":      "Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/sda1 1000 100 800 12% /\n",
	}
	var b strings.Builder
	for _, s := range sections {
		b.WriteString(ssh.Marker(s.Name))
		b.WriteByte('\n')
		b.WriteString(body[s.Name])
	}
	return []byte(b.String())
}

func writeSyslogMsg(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "msg")
	if err := os.WriteFile(path, []byte("<34>Oct 11 22:14:15 host su: hello\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

type emptyCapture struct{}

func (emptyCapture) Run(ctx context.Context, _ ssh.Dial, _ []string) (ssh.Result, error) {
	return ssh.Result{HostKey: "SHA256:test"}, nil
}

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, errors.New("write failed") }
