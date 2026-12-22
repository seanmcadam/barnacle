// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

// Command barnacle is the Barnacle process.
//
// With no arguments it loads the JSON config, opens the metric store,
// starts the scheduler, the retention sweep, and the HTTP server, logs
// the version, storage mode, and clock, and stays running until SIGTERM
// or SIGINT. The server shuts down and the scheduler and retention sweep
// stop before the store is closed. An empty
// storagePath opens an ephemeral store. A set path opens Pebble there,
// creating the directory when it is missing. The first boot writes a
// blank config; the next boot reuses the file. "barnacle version" prints
// the version and exits. "barnacle dump" prints devices, outages, alerts,
// and the latest samples, then exits. It does not create a missing config,
// key directory, or metric store. "barnacle check" validates a config
// file and exits. It does not create a missing file, open the store, or
// start the scheduler. "barnacle capture" writes a redacted golden input
// from an SSH profile, a smartctl document, or one syslog message.
package main

import (
	"context"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"syscall"

	"github.com/seanmcadam/barnacle/internal/clock"
	"github.com/seanmcadam/barnacle/internal/collect/ping"
	"github.com/seanmcadam/barnacle/internal/collect/snmp"
	"github.com/seanmcadam/barnacle/internal/collect/ssh"
	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/keystore/fs"
	"github.com/seanmcadam/barnacle/internal/storage"
	"github.com/seanmcadam/barnacle/internal/storage/mem"
	"github.com/seanmcadam/barnacle/internal/storage/pebble"
	"github.com/seanmcadam/barnacle/internal/timefmt"
	"github.com/seanmcadam/barnacle/internal/version"
)

func main() {
	os.Exit(run(os.Stdout, os.Stderr, os.Args[1:]))
}

func run(stdout, stderr io.Writer, args []string) int {
	if len(args) == 0 {
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
		defer stop()
		return serve(ctx, stderr)
	}
	if len(args) == 1 && args[0] == "version" {
		if _, err := fmt.Fprintf(stdout, "barnacle %s\n", version.Summary()); err != nil {
			return 1
		}
		return 0
	}
	if len(args) == 1 && args[0] == "dump" {
		return dump(stdout, stderr, options{})
	}
	if len(args) >= 1 && args[0] == "check" {
		return checkConfig(stdout, stderr, args[1:])
	}
	if len(args) >= 1 && args[0] == "capture" {
		return captureCmd(stdout, stderr, args[1:])
	}
	if _, err := fmt.Fprintf(stderr, "barnacle: usage: barnacle [version|dump|check|capture]\n"); err != nil {
		return 1
	}
	return 2
}

func serve(ctx context.Context, stderr io.Writer) int {
	return start(ctx, stderr, options{})
}

type options struct {
	ConfigPath string
	Mounts     config.MountInfo
	Clock      clock.Clock
	Listen     string
}

func start(ctx context.Context, stderr io.Writer, opt options) int {
	logger := log.New(stderr, "barnacle: ", log.LstdFlags|log.LUTC|log.Lmsgprefix)
	logger.Print(version.Summary())
	store, cfg, clk, persistent, path, err := boot(logger, opt)
	if err != nil {
		logger.Print(err)
		return 1
	}
	defer func() {
		if err := store.Close(); err != nil {
			logger.Printf("storage close: %v", err)
		}
	}()
	keys, slots, err := openRuntimeKeys(cfg, path, logger)
	if err != nil {
		logger.Print(err)
		return 1
	}
	retain, err := newRetentionPolicy(cfg)
	if err != nil {
		logger.Print(err)
		return 1
	}
	sched, err := buildScheduler(cfg, store, clk, logger, slots)
	if err != nil {
		logger.Print(err)
		return 1
	}
	webSrv, err := buildWeb(cfg, path, store, clk, persistent, logger, keys, slots)
	if err != nil {
		logger.Print(err)
		return 1
	}
	recs, err := buildReceivers(cfg, store, clk, sched, logger)
	if err != nil {
		logger.Print(err)
		return 1
	}
	webSrv.SetApply((&engine{
		sched:  sched,
		recs:   recs,
		store:  store,
		clk:    clk,
		logger: logger,
		slots:  slots,
		keys:   keys,
		pinger: ping.Exec{},
		dialer: snmp.GoSNMP{},
		runner: ssh.ClientRunner{},
		bound:  cfg,
		listen: listenAddress(cfg, opt),
		retain: retain,
	}).Apply)
	if ctx.Err() == nil {
		for _, rec := range recs {
			if err := rec.Bind(); err != nil {
				logger.Print(err)
				for _, open := range recs {
					_ = open.Close()
				}
				return 1
			}
		}
	}
	logger.Printf("auth %s", cfg.Auth.Mode)
	logger.Printf("syslog %t traps %t rules %d", cfg.Syslog.On(), cfg.Traps.On(), len(cfg.Rules))

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	var recsDone sync.WaitGroup
	for _, rec := range recs {
		recsDone.Add(1)
		go func(rec listener) {
			defer recsDone.Done()
			if err := rec.Serve(runCtx); err != nil && runCtx.Err() == nil {
				logger.Print(err)
			}
		}(rec)
	}
	schedDone := make(chan struct{})
	go func() {
		defer close(schedDone)
		_ = sched.Run(runCtx)
	}()
	retainDone := make(chan struct{})
	go func() {
		defer close(retainDone)
		runRetention(runCtx, store, clk, retain, retentionEvery, logger)
	}()

	serveDone := make(chan struct{})
	var serveErr error
	if ctx.Err() == nil {
		go func() {
			defer close(serveDone)
			serveErr = webSrv.Serve(runCtx, listenAddress(cfg, opt))
		}()
	} else {
		close(serveDone)
	}

	select {
	case <-ctx.Done():
	case <-serveDone:
		cancel()
	}
	cancel()
	<-serveDone
	<-schedDone
	<-retainDone
	recsDone.Wait()
	if serveErr != nil && ctx.Err() == nil {
		logger.Print(serveErr)
		logger.Print("stopping")
		return 1
	}
	logger.Print("stopping")
	return 0
}

// listenAddress is the HTTP socket for this process.
// options.Listen is the in-process override used by tests.
// A non-empty BARNACLE_LISTEN is an explicit operator override and wins
// over the saved config. An empty value does not, so a dev stack that
// leaves the variable unset binds cfg.Listen.
func listenAddress(cfg config.Config, opt options) string {
	if opt.Listen != "" {
		return opt.Listen
	}
	if v := os.Getenv("BARNACLE_LISTEN"); v != "" {
		return v
	}
	if cfg.Listen != "" {
		return cfg.Listen
	}
	return config.DefaultListen
}

func boot(logger *log.Logger, opt options) (storage.Store, config.Config, clock.Clock, bool, string, error) {
	path := configPath(opt)
	file, created, err := config.Open(path)
	if err != nil {
		return nil, config.Config{}, nil, false, "", err
	}
	if created {
		logger.Printf("config created %s", path)
	} else {
		logger.Printf("config loaded %s", path)
	}
	cfg := file.Config
	if cfg.Ephemeral() {
		logger.Print("storage ephemeral")
	} else {
		logger.Printf("storage path %s", cfg.StoragePath)
	}
	store, err := openStore(cfg)
	if err != nil {
		return nil, config.Config{}, nil, false, "", err
	}
	released := false
	defer func() {
		if !released {
			_ = store.Close()
		}
	}()

	root := filepath.Dir(path)
	keys := filepath.Join(root, config.KeysDirName)
	if _, err := fs.Open(keys); err != nil {
		return nil, config.Config{}, nil, false, "", err
	}
	logger.Printf("keys %s", keys)

	mounts := opt.Mounts
	if mounts == nil {
		mounts = config.ProcMountInfo{}
	}
	persistent, err := config.Persistent(mounts, root)
	if err != nil {
		logger.Printf("config mount %s: %v", root, err)
	} else if persistent {
		logger.Printf("config mount %s persistent", root)
	} else {
		logger.Printf("config mount %s not persistent", root)
	}

	clk := opt.Clock
	if clk == nil {
		clk = clock.Real{}
	}
	loc, err := timefmt.LoadZone(cfg.Timezone)
	if err != nil {
		return nil, config.Config{}, nil, false, "", err
	}
	text, err := timefmt.Format(clk.Now(), loc, cfg.Clock)
	if err != nil {
		return nil, config.Config{}, nil, false, "", err
	}
	logger.Printf("clock %s", text)
	logger.Printf("notifier %s", cfg.Notifier)
	logger.Printf("renderer %s", cfg.GraphRenderer)
	logger.Printf("interval %s", cfg.Interval)
	logger.Printf("retention metrics %s events %s", cfg.Retention.Metrics, cfg.Retention.Events)
	logger.Printf("targets %d checks %d host %t", len(cfg.Targets), len(cfg.Checks()), cfg.Host.Enabled)
	released = true
	return store, cfg, clk, persistent, path, nil
}

// openStore opens ephemeral storage when the path is empty, and creates
// the on-disk store otherwise. A pre-v0.3.0 data directory is refused.
func openStore(cfg config.Config) (storage.Store, error) {
	if cfg.Ephemeral() {
		return mem.Open()
	}
	db, err := pebble.Open(cfg.StoragePath)
	if err != nil {
		return nil, err
	}
	return db, nil
}
