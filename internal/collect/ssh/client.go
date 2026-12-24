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
	"fmt"
	"net"
	"time"

	gossh "golang.org/x/crypto/ssh"
)

func hostKeyCallback(pinned string, presented *gossh.PublicKey) gossh.HostKeyCallback {
	return func(_ string, _ net.Addr, key gossh.PublicKey) error {
		*presented = key
		_, err := Pin(pinned, key)
		return err
	}
}

func sshAddr(address string, port int) string {
	return net.JoinHostPort(address, fmt.Sprintf("%d", port))
}

// dialSSH opens TCP and applies the context deadline.
func dialSSH(ctx context.Context, address string, port int, timeout time.Duration) (net.Conn, string, error) {
	addr := sshAddr(address, port)
	d := net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, addr, err
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	return conn, addr, nil
}

// handshakeSSH completes the SSH handshake. The presented fingerprint is
// returned even when the host-key callback refuses the login.
func handshakeSSH(conn net.Conn, addr string, cfg *gossh.ClientConfig, presented *gossh.PublicKey) (*gossh.Client, string, error) {
	cconn, chans, reqs, err := gossh.NewClientConn(conn, addr, cfg)
	fp := ""
	if presented != nil && *presented != nil {
		fp = gossh.FingerprintSHA256(*presented)
	}
	if err != nil {
		_ = conn.Close()
		return nil, fp, err
	}
	return gossh.NewClient(cconn, chans, reqs), fp, nil
}

func hostKeyFailure(fp string, err error) (Result, error, bool) {
	if errors.Is(err, ErrHostKey) {
		return Result{HostKey: fp}, ErrHostKey, true
	}
	if errors.Is(err, ErrUnconfirmed) {
		return Result{HostKey: fp}, ErrUnconfirmed, true
	}
	return Result{}, nil, false
}

// runSession runs one command. When merge is true, stdout and stderr
// share one buffer, matching password install output. When merge is
// false, stdout is returned and stderr is attached to the error.
func runSession(ctx context.Context, client *gossh.Client, cmd string, stdin []byte, merge bool) ([]byte, error) {
	session, err := client.NewSession()
	if err != nil {
		return nil, err
	}
	defer func() { _ = session.Close() }()
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			_ = session.Close()
		case <-done:
		}
	}()
	if len(stdin) > 0 {
		session.Stdin = bytes.NewReader(stdin)
	}
	if merge {
		var buf limited
		buf.max = maxOutput
		session.Stdout = &buf
		session.Stderr = &buf
		runErr := session.Run(cmd)
		if errors.Is(buf.err, errOutput) {
			return buf.buf.Bytes(), errOutput
		}
		if ctx.Err() != nil {
			return buf.buf.Bytes(), ctx.Err()
		}
		return buf.buf.Bytes(), runErr
	}
	var stdout, stderr limited
	stdout.max = maxOutput
	stderr.max = maxOutput
	session.Stdout = &stdout
	session.Stderr = &stderr
	runErr := session.Run(cmd)
	out := stdout.buf.Bytes()
	if errors.Is(stdout.err, errOutput) || errors.Is(stderr.err, errOutput) {
		return out, errOutput
	}
	if ctx.Err() != nil {
		return out, ctx.Err()
	}
	return out, attachStderr(runErr, stderr.buf.Bytes())
}
