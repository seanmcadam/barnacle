// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

// Command barnacle is the Barnacle process.
//
// With no arguments it logs its version and stays running until SIGTERM or
// SIGINT, so Compose leaves the container up. "barnacle version" prints the
// version and exits. Later milestones start the scheduler and the HTTP
// server in this same process.
package main

import (
	"context"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"syscall"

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
	logger := log.New(stderr, "barnacle: ", log.LstdFlags|log.LUTC|log.Lmsgprefix)
	logger.Print(version.Summary())
	<-ctx.Done()
	logger.Print("stopping")
	return 0
}
