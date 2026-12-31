// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/seanmcadam/barnacle/internal/capture"
	"github.com/seanmcadam/barnacle/internal/collect/ssh"
	gossh "golang.org/x/crypto/ssh"
)

// captureRunner is the SSH client used by capture profile and smart.
// Tests replace it with a fake so those paths do not need a live host.
var captureRunner ssh.Runner = ssh.ClientRunner{}

const captureUsage = `barnacle capture profile|smart|syslog [flags]

Write one redacted golden input. Hostnames, addresses, serials, MACs, and
usernames are replaced. The command refuses to write when a secret-looking
string remains. Run it from the repository root. Existing files are kept
unless --force is set.

  barnacle capture profile --address 127.0.0.1 --user USER --key FILE \
    --profile linux --hostname "$(hostname)" --name workstation \
    --source "Linux Mint workstation" --dir internal/parse/testdata
  barnacle capture smart --address 127.0.0.1 --user USER --key FILE \
    --profile linux --device /dev/sda --hostname "$(hostname)" \
    --name workstation --source "Linux Mint workstation disk" \
    --dir internal/parse/testdata
  logger -n 127.0.0.1 -P 514 "barnacle-capture"
  barnacle capture syslog --from http://127.0.0.1:8080 \
    --hostname "$(hostname)" --name workstation \
    --source "Linux Mint workstation, logger" --dir internal/parse/testdata

--hostname and --username may be repeated. The SSH user is redacted too.
Pass every single-label hostname that appears. Dotted names other than
localhost and *.example are rewritten. --source is one public line
(device and OS), not a hostname.
`

func say(w io.Writer, code int, format string, args ...any) int {
	if _, err := fmt.Fprintf(w, format, args...); err != nil {
		return 1
	}
	return code
}

func captureCmd(stdout, stderr io.Writer, args []string) int {
	if len(args) < 1 || args[0] == "-h" || args[0] == "--help" {
		code := 0
		if len(args) < 1 {
			code = 2
		}
		return say(stderr, code, "%s", captureUsage)
	}
	kind := args[0]
	switch kind {
	case "profile", "smart", "syslog":
	default:
		return say(stderr, 2, "barnacle: capture %q\n%s", kind, captureUsage)
	}
	fs := flag.NewFlagSet("capture "+kind, flag.ContinueOnError)
	fs.SetOutput(stderr)
	var hostnames, usernames stringList
	address := fs.String("address", "", "SSH host")
	port := fs.Int("port", 22, "SSH port")
	user := fs.String("user", "", "SSH user")
	keyPath := fs.String("key", "", "SSH private key file")
	pin := fs.String("pin", "", "pinned host key SHA256 fingerprint")
	profile := fs.String("profile", "linux", "linux, macos, or windows")
	device := fs.String("device", "", "smartctl device path")
	name := fs.String("name", "", "filename suffix")
	source := fs.String("source", "", "one-line public source note")
	dir := fs.String("dir", "internal/parse/testdata", "testdata directory")
	file := fs.String("file", "", "raw syslog message file")
	listen := fs.String("listen", "", "UDP address that receives one syslog datagram")
	from := fs.String("from", "", "Barnacle base URL; read the newest /logs syslog row")
	timeout := fs.Duration("timeout", 30*time.Second, "SSH or listen timeout")
	force := fs.Bool("force", false, "replace an existing golden input")
	fs.Var(&hostnames, "hostname", "extra hostname to redact (repeatable)")
	fs.Var(&usernames, "username", "extra username to redact (repeatable)")
	if err := fs.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 0 {
		return say(stderr, 2, "barnacle: unexpected %s\n", strings.Join(fs.Args(), " "))
	}
	names := append([]string{}, hostnames...)
	users := append([]string{}, usernames...)
	if *user != "" {
		users = append(users, *user)
	}
	if *address != "" && net.ParseIP(*address) == nil {
		names = append(names, *address)
	}
	sample := capture.Sample{
		Dir:       *dir,
		Name:      *name,
		Source:    *source,
		Profile:   *profile,
		Hostnames: names,
		Usernames: users,
		Force:     *force,
	}
	var paths []string
	var err error
	switch kind {
	case "profile":
		sample.Body, err = sshOutput(stderr, *address, *port, *user, *keyPath, *pin, *timeout, func() (string, error) {
			cmd, _, _, err := ssh.PollCommand(*profile)
			return cmd, err
		})
		if err != nil {
			return say(stderr, 1, "barnacle: %v\n", err)
		}
		paths, err = sample.WriteProfile()
	case "smart":
		if *device == "" {
			return say(stderr, 2, "barnacle: capture smart needs --device\n")
		}
		dev := *device
		prof := *profile
		sample.Body, err = sshOutput(stderr, *address, *port, *user, *keyPath, *pin, *timeout, func() (string, error) {
			return ssh.SmartDiskCommand(prof, dev, "")
		})
		if err != nil {
			return say(stderr, 1, "barnacle: %v\n", err)
		}
		paths, err = sample.WriteSmart()
	case "syslog":
		sample.Body, err = syslogBody(*file, *listen, *from, *timeout)
		if err != nil {
			return say(stderr, 1, "barnacle: %v\n", err)
		}
		paths, err = sample.WriteSyslog()
	}
	if err != nil {
		return say(stderr, 1, "barnacle: %v\n", err)
	}
	for _, path := range paths {
		if _, err := fmt.Fprintln(stdout, path); err != nil {
			return 1
		}
	}
	return 0
}

type stringList []string

func (s *stringList) String() string { return strings.Join(*s, ",") }

func (s *stringList) Set(v string) error {
	*s = append(*s, v)
	return nil
}

func sshOutput(stderr io.Writer, address string, port int, user, keyPath, pin string, timeout time.Duration, command func() (string, error)) ([]byte, error) {
	if address == "" || user == "" || keyPath == "" {
		return nil, fmt.Errorf("capture needs --address, --user, and --key")
	}
	cmd, err := command()
	if err != nil {
		return nil, err
	}
	pem, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, err
	}
	signer, err := gossh.ParsePrivateKey(pem)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	res, err := captureRunner.Run(ctx, ssh.Dial{
		Address: address,
		Port:    port,
		User:    user,
		Signer:  signer,
		Timeout: timeout,
		Pinned:  pin,
	}, []string{cmd})
	if res.HostKey != "" {
		if _, err := fmt.Fprintf(stderr, "host key %s\n", res.HostKey); err != nil {
			return nil, err
		}
	}
	if errors.Is(err, ssh.ErrUnconfirmed) {
		return nil, fmt.Errorf("confirm the host key and pass --pin %s", res.HostKey)
	}
	if err != nil && (len(res.Commands) == 0 || len(res.Commands[0].Output) == 0) {
		return nil, err
	}
	if len(res.Commands) == 0 {
		return nil, fmt.Errorf("capture: no command output")
	}
	if res.Commands[0].Err != nil && len(res.Commands[0].Output) == 0 {
		return nil, res.Commands[0].Err
	}
	return res.Commands[0].Output, nil
}

func syslogBody(path, listen, from string, timeout time.Duration) ([]byte, error) {
	n := 0
	if path != "" {
		n++
	}
	if listen != "" {
		n++
	}
	if from != "" {
		n++
	}
	if n != 1 {
		return nil, fmt.Errorf("capture syslog needs one of --file, --listen, or --from")
	}
	if path != "" {
		body, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		return bytesTrimRight(body), nil
	}
	if from != "" {
		return syslogFromBarnacle(from, timeout)
	}
	pc, err := net.ListenPacket("udp", listen)
	if err != nil {
		return nil, err
	}
	defer func() { _ = pc.Close() }()
	if err := pc.SetDeadline(time.Now().Add(timeout)); err != nil {
		return nil, err
	}
	buf := make([]byte, 64*1024)
	got, _, err := pc.ReadFrom(buf)
	if err != nil {
		return nil, err
	}
	return bytesTrimRight(buf[:got]), nil
}

func syslogFromBarnacle(base string, timeout time.Duration) ([]byte, error) {
	base = strings.TrimRight(base, "/")
	if !strings.HasSuffix(base, "/logs") {
		base += "/logs"
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base, nil)
	if err != nil {
		return nil, err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("capture: %s returned %s", base, resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	return capture.SyslogFromLogsHTML(body)
}

func bytesTrimRight(b []byte) []byte {
	for len(b) > 0 && (b[len(b)-1] == '\n' || b[len(b)-1] == '\r' || b[len(b)-1] == 0) {
		b = b[:len(b)-1]
	}
	return b
}
