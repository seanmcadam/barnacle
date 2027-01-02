// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package ssh_test

import (
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/seanmcadam/barnacle/internal/clock"
	"github.com/seanmcadam/barnacle/internal/collect/ssh"
	"github.com/seanmcadam/barnacle/internal/model"
)

func TestProbeBanner(t *testing.T) {
	t.Run("ssh banner: a timeout is a liveness failure", func(t *testing.T) {
		ln := listenBanner(t, func(conn net.Conn) {
			time.Sleep(400 * time.Millisecond)
		})
		err := ssh.ProbeBanner(context.Background(), "127.0.0.1", ln.port, 80*time.Millisecond)
		if err == nil {
			t.Fatal("timeout succeeded")
		}
		if got := ssh.BannerReason(err); got != ssh.BannerTimeout {
			t.Fatalf("reason %q from %v", got, err)
		}
	})

	t.Run("ssh banner: a connection reset is a liveness failure", func(t *testing.T) {
		ln := listenBanner(t, func(conn net.Conn) {
			_ = conn.Close()
		})
		err := ssh.ProbeBanner(context.Background(), "127.0.0.1", ln.port, time.Second)
		if err == nil {
			t.Fatal("reset succeeded")
		}
		if got := ssh.BannerReason(err); got != ssh.BannerReset {
			t.Fatalf("reason %q from %v", got, err)
		}
	})

	t.Run("ssh banner: a refused connection is a liveness failure", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		port := ln.Addr().(*net.TCPAddr).Port
		_ = ln.Close()
		err = ssh.ProbeBanner(context.Background(), "127.0.0.1", port, time.Second)
		if err == nil {
			t.Fatal("refused succeeded")
		}
		if got := ssh.BannerReason(err); got != ssh.BannerRefused {
			t.Fatalf("reason %q from %v", got, err)
		}
	})

	t.Run("ssh banner: a slow banner just under the timeout succeeds", func(t *testing.T) {
		ln := listenBanner(t, func(conn net.Conn) {
			time.Sleep(40 * time.Millisecond)
			_, _ = io.WriteString(conn, "SSH-2.0-test\r\n")
		})
		if err := ssh.ProbeBanner(context.Background(), "127.0.0.1", ln.port, 200*time.Millisecond); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("ssh banner: a slow banner just over the timeout fails", func(t *testing.T) {
		ln := listenBanner(t, func(conn net.Conn) {
			time.Sleep(180 * time.Millisecond)
			_, _ = io.WriteString(conn, "SSH-2.0-test\r\n")
		})
		err := ssh.ProbeBanner(context.Background(), "127.0.0.1", ln.port, 60*time.Millisecond)
		if err == nil {
			t.Fatal("late banner succeeded")
		}
		if got := ssh.BannerReason(err); got != ssh.BannerTimeout {
			t.Fatalf("reason %q from %v", got, err)
		}
	})

	t.Run("ssh banner: cancellation stops the probe", func(t *testing.T) {
		ln := listenBanner(t, func(conn net.Conn) {
			time.Sleep(time.Second)
		})
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() {
			done <- ssh.ProbeBanner(ctx, "127.0.0.1", ln.port, 2*time.Second)
		}()
		time.Sleep(30 * time.Millisecond)
		cancel()
		select {
		case err := <-done:
			if err == nil {
				t.Fatal("cancelled probe succeeded")
			}
		case <-time.After(time.Second):
			t.Fatal("cancelled probe did not return")
		}
	})

	t.Run("ssh banner: concurrent probes stay independent", func(t *testing.T) {
		ok := listenBanner(t, func(conn net.Conn) {
			_, _ = io.WriteString(conn, "SSH-2.0-ok\r\n")
		})
		hang := listenBanner(t, func(conn net.Conn) {
			time.Sleep(300 * time.Millisecond)
		})
		var wg sync.WaitGroup
		errc := make(chan error, 8)
		for i := 0; i < 4; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				errc <- ssh.ProbeBanner(context.Background(), "127.0.0.1", ok.port, time.Second)
			}()
			wg.Add(1)
			go func() {
				defer wg.Done()
				err := ssh.ProbeBanner(context.Background(), "127.0.0.1", hang.port, 50*time.Millisecond)
				if err == nil {
					errc <- errors.New("hang succeeded")
					return
				}
				if ssh.BannerReason(err) != ssh.BannerTimeout {
					errc <- err
					return
				}
				errc <- nil
			}()
		}
		wg.Wait()
		close(errc)
		for err := range errc {
			if err != nil {
				t.Fatal(err)
			}
		}
	})
}

func TestBannerEdges(t *testing.T) {
	t.Run("ssh banner: missing name or address is rejected", func(t *testing.T) {
		if _, err := ssh.NewBanner(ssh.BannerOptions{Address: "127.0.0.1"}); err == nil {
			t.Fatal("missing name accepted")
		}
		if _, err := ssh.NewBanner(ssh.BannerOptions{Name: "core1"}); err == nil {
			t.Fatal("missing address accepted")
		}
	})

	t.Run("ssh banner: defaults probe a live banner", func(t *testing.T) {
		ln := listenBanner(t, func(conn net.Conn) {
			_, _ = io.WriteString(conn, "SSH-2.0-ok\r\n")
		})
		col, err := ssh.NewBanner(ssh.BannerOptions{Name: "core1", Address: "127.0.0.1", Port: ln.port})
		if err != nil {
			t.Fatal(err)
		}
		if col.Name() != "core1" || col.Identity() != "127.0.0.1" {
			t.Fatalf("name %q identity %q", col.Name(), col.Identity())
		}
		res, err := col.Collect(context.Background())
		if err != nil || !res.Success {
			t.Fatalf("default collect %v %+v", err, res)
		}
		if err := ssh.ProbeBanner(context.Background(), "127.0.0.1", ln.port, 0); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("ssh banner: a cancelled collect stores nothing", func(t *testing.T) {
		col, err := ssh.NewBanner(ssh.BannerOptions{Name: "core1", Address: "127.0.0.1", Port: 22, Timeout: time.Second})
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if _, err := col.Collect(ctx); !errors.Is(err, context.Canceled) {
			t.Fatalf("collect %v", err)
		}
		if err := ssh.ProbeBanner(ctx, "127.0.0.1", 22, time.Second); !errors.Is(err, context.Canceled) {
			t.Fatalf("probe %v", err)
		}
	})

	t.Run("ssh banner: an unresolved host is a liveness failure", func(t *testing.T) {
		col, err := ssh.NewBanner(ssh.BannerOptions{Name: "core1", Address: "[]", Port: 22, Timeout: 200 * time.Millisecond})
		if err != nil {
			t.Fatal(err)
		}
		res, err := col.Collect(context.Background())
		if err != nil || res.Success || res.Problem == nil {
			t.Fatalf("unresolved %v %+v", err, res)
		}
		if len(res.Samples) != 1 || len(res.Samples[0].Series.Labels) != 1 || res.Samples[0].Series.Labels[0].Value != "core1" {
			t.Fatalf("unresolved labels %+v", res.Samples)
		}
		if len(res.Blobs) != 1 || res.Blobs[0].Target != "core1" {
			t.Fatalf("unresolved blob %+v", res.Blobs)
		}
	})

	t.Run("ssh banner: NXDOMAIN and timeout keep the target name label", func(t *testing.T) {
		nx, err := ssh.NewBanner(ssh.BannerOptions{
			Name: "core1", Address: "core1.example", Port: 22, Timeout: 200 * time.Millisecond,
			Lookup: func(context.Context, string, string) ([]net.IP, error) {
				return nil, &net.DNSError{Err: "no such host", Name: "core1.example", IsNotFound: true}
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		res, err := nx.Collect(context.Background())
		if err != nil || res.Success || len(res.Samples) != 1 || res.Samples[0].Series.Labels[0].Value != "core1" {
			t.Fatalf("nxdomain %v %+v", err, res)
		}
		timed, err := ssh.NewBanner(ssh.BannerOptions{
			Name: "core1", Address: "core1.example", Port: 22, Timeout: 200 * time.Millisecond,
			Lookup: func(context.Context, string, string) ([]net.IP, error) {
				return nil, context.DeadlineExceeded
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		res, err = timed.Collect(context.Background())
		if err != nil || res.Success || len(res.Samples) != 1 || res.Samples[0].Series.Labels[0].Value != "core1" {
			t.Fatalf("timeout %v %+v", err, res)
		}
		v6, err := ssh.NewBanner(ssh.BannerOptions{
			Name: "core1", Address: "core1.example", Port: 22, Timeout: 200 * time.Millisecond,
			Lookup: func(context.Context, string, string) ([]net.IP, error) {
				return []net.IP{net.ParseIP("2001:db8::17")}, nil
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		res, err = v6.Collect(context.Background())
		if err != nil || res.Success {
			t.Fatalf("ipv6 collect %v %+v", err, res)
		}
		if v6.Identity() != "2001:db8::17" {
			t.Fatalf("ipv6 identity %q", v6.Identity())
		}
		if len(res.Samples) != 1 || res.Samples[0].Series.Labels[0].Value != "2001:db8::17" {
			t.Fatalf("ipv6 labels %+v", res.Samples)
		}
	})

	t.Run("ssh banner: cancellation during the probe stores nothing", func(t *testing.T) {
		ln := listenBanner(t, func(conn net.Conn) {
			time.Sleep(time.Second)
		})
		col, err := ssh.NewBanner(ssh.BannerOptions{Name: "core1", Address: "127.0.0.1", Port: ln.port, Timeout: 2 * time.Second})
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() {
			_, err := col.Collect(ctx)
			done <- err
		}()
		time.Sleep(30 * time.Millisecond)
		cancel()
		select {
		case err := <-done:
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("collect %v", err)
			}
		case <-time.After(time.Second):
			t.Fatal("cancelled collect did not return")
		}
	})

	t.Run("ssh banner: a banner without a newline still counts", func(t *testing.T) {
		ln := listenBanner(t, func(conn net.Conn) {
			_, _ = io.WriteString(conn, "SSH-2.0-noline")
		})
		if err := ssh.ProbeBanner(context.Background(), "127.0.0.1", ln.port, time.Second); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("ssh banner: comment lines before the banner are ignored", func(t *testing.T) {
		ln := listenBanner(t, func(conn net.Conn) {
			_, _ = io.WriteString(conn, "hello\r\nSSH-2.0-ok\r\n")
		})
		if err := ssh.ProbeBanner(context.Background(), "127.0.0.1", ln.port, time.Second); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("ssh banner: an oversized line is invalid", func(t *testing.T) {
		ln := listenBanner(t, func(conn net.Conn) {
			_, _ = io.WriteString(conn, strings.Repeat("x", 300)+"\r\n")
		})
		err := ssh.ProbeBanner(context.Background(), "127.0.0.1", ln.port, time.Second)
		if err == nil || ssh.BannerReason(err) != ssh.BannerInvalid {
			t.Fatalf("oversize %v reason %q", err, ssh.BannerReason(err))
		}
	})

	t.Run("ssh banner: too many preamble lines are invalid", func(t *testing.T) {
		ln := listenBanner(t, func(conn net.Conn) {
			for i := 0; i < 20; i++ {
				_, _ = io.WriteString(conn, "noise\r\n")
			}
		})
		err := ssh.ProbeBanner(context.Background(), "127.0.0.1", ln.port, time.Second)
		if err == nil || ssh.BannerReason(err) != ssh.BannerInvalid {
			t.Fatalf("preamble %v reason %q", err, ssh.BannerReason(err))
		}
	})

	t.Run("ssh banner: reasons cover timeout, reset, refused, invalid, and other errors", func(t *testing.T) {
		if ssh.BannerReason(nil) != "" {
			t.Fatal("nil reason")
		}
		if ssh.BannerReason(timeoutError{}) != ssh.BannerTimeout {
			t.Fatal("net timeout")
		}
		cases := map[string]string{
			"i/o timeout":        ssh.BannerTimeout,
			"connection reset":   ssh.BannerReset,
			"connection refused": ssh.BannerRefused,
			"ssh banner invalid": ssh.BannerInvalid,
			"something else":     "ssh banner: something else",
		}
		for msg, want := range cases {
			if got := ssh.BannerReason(errors.New(msg)); got != want {
				t.Fatalf("%q: %q want %q", msg, got, want)
			}
		}
	})
}

type timeoutError struct{}

func (timeoutError) Error() string   { return "deadline" }
func (timeoutError) Timeout() bool   { return true }
func (timeoutError) Temporary() bool { return false }

func TestBannerCollect(t *testing.T) {
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	ln := listenBanner(t, func(conn net.Conn) {
		_, _ = io.WriteString(conn, "SSH-2.0-ok\r\n")
	})
	col, err := ssh.NewBanner(ssh.BannerOptions{
		Name: "core1", Address: "127.0.0.1", Port: ln.port, Timeout: time.Second, Clock: clock.NewFake(now),
	})
	if err != nil {
		t.Fatal(err)
	}
	res, err := col.Collect(context.Background())
	if err != nil || !res.Success || res.Problem != nil {
		t.Fatalf("ok collect %v %+v", err, res)
	}
	if findSample(res.Samples, model.MetricSSHBannerOK, "") != 1 {
		t.Fatalf("samples %+v", res.Samples)
	}

	hang := listenBanner(t, func(conn net.Conn) {
		time.Sleep(200 * time.Millisecond)
	})
	down, err := ssh.NewBanner(ssh.BannerOptions{
		Name: "core1", Address: "127.0.0.1", Port: hang.port, Timeout: 40 * time.Millisecond, Clock: clock.NewFake(now),
	})
	if err != nil {
		t.Fatal(err)
	}
	res, err = down.Collect(context.Background())
	if err != nil || res.Success || res.Problem == nil || res.Problem.Error() != ssh.BannerTimeout {
		t.Fatalf("timeout collect %v %+v", err, res)
	}
}

type bannerLn struct {
	port int
}

func listenBanner(t *testing.T, handle func(net.Conn)) bannerLn {
	t.Helper()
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
			go func() {
				defer func() { _ = conn.Close() }()
				handle(conn)
			}()
		}
	}()
	return bannerLn{port: ln.Addr().(*net.TCPAddr).Port}
}
