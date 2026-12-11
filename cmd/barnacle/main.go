// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

// Command barnacle is the Barnacle process.
//
// With no arguments it loads the JSON config, opens the metric store, logs
// the version, storage mode, and clock, and stays running until SIGTERM or
// SIGINT. An empty storagePath opens an ephemeral store. A set path opens
// Pebble there, creating the directory when it is missing. The first boot
// writes a blank config; the next boot reuses the file. "barnacle version"
// prints the version and exits. Later milestones start the scheduler and
// the HTTP server in this same process.
package main

import (
	"context"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/seanmcadam/barnacle/internal/clock"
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
	if _, err := fmt.Fprintf(stderr, "barnacle: usage: barnacle [version]\n"); err != nil {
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
}

func start(ctx context.Context, stderr io.Writer, opt options) int {
	logger := log.New(stderr, "barnacle: ", log.LstdFlags|log.LUTC|log.Lmsgprefix)
	logger.Print(version.Summary())
	store, err := boot(logger, opt)
	if err != nil {
		logger.Print(err)
		return 1
	}
	<-ctx.Done()
	if err := store.Close(); err != nil {
		logger.Printf("storage close: %v", err)
	}
	logger.Print("stopping")
	return 0
}

func boot(logger *log.Logger, opt options) (storage.Store, error) {
	path := opt.ConfigPath
	if path == "" {
		path = os.Getenv("BARNACLE_CONFIG")
	}
	if path == "" {
		path = config.DefaultPath
	}
	file, created, err := config.Open(path)
	if err != nil {
		return nil, err
	}
	if created {
		logger.Printf("config created %s", path)
	} else {
		logger.Printf("config loaded %s", path)
	}
	if file.Config.Ephemeral() {
		logger.Print("storage ephemeral")
	} else {
		logger.Printf("storage path %s", file.Config.StoragePath)
	}
	store, err := openStore(file.Config)
	if err != nil {
		return nil, err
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
		return nil, err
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
	loc, err := timefmt.LoadZone(file.Config.Timezone)
	if err != nil {
		return nil, err
	}
	text, err := timefmt.Format(clk.Now(), loc, file.Config.Clock)
	if err != nil {
		return nil, err
	}
	logger.Printf("clock %s", text)
	released = true
	return store, nil
}

// openStore opens ephemeral storage when the path is empty, and creates
// the on-disk store otherwise.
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
