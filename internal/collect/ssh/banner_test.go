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
