// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package main

import (
	"log"
	"strings"
	"testing"

	"github.com/seanmcadam/barnacle/internal/clock"
	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/keystore"
	"github.com/seanmcadam/barnacle/internal/keystore/mem"
)

func TestBuildAuthAndNotifier(t *testing.T) {
	cfg := config.Default()
	authn, login, err := buildAuth(cfg, clock.Real{})
	if err != nil || authn == nil || login != nil {
		t.Fatalf("none auth: login %v err %v", login, err)
	}
	cfg.Auth.Mode = "oidc"
	if _, _, err := buildAuth(cfg, clock.Real{}); err == nil || !strings.Contains(err.Error(), "oidc") {
		t.Fatalf("unknown auth %v", err)
	}
	cfg = config.Default()
	note, err := notifierFrom(cfg, log.Default())
	if err != nil || note == nil {
		t.Fatalf("null notifier %v", err)
	}
	cfg.Notifier = "pager"
	if _, err := notifierFrom(cfg, log.Default()); err == nil || !strings.Contains(err.Error(), "pager") {
		t.Fatalf("unknown notifier %v", err)
	}
}

func TestRestartNotesAndSameAuth(t *testing.T) {
	bound := config.Default()
	bound.Listen = ":8080"
	bound.StoragePath = "/data"
	next := bound
	next.Listen = ":9090"
	next.StoragePath = "/var/lib/barnacle"
	next.Auth.Mode = config.AuthLocal
	notes := restartNotes(bound, ":8080", next)
	if len(notes.Restart) != 3 {
		t.Fatalf("notes %+v", notes.Restart)
	}
	same := restartNotes(bound, ":8080", bound)
	if len(same.Restart) != 0 {
		t.Fatalf("unchanged notes %+v", same.Restart)
	}
	if !sameAuth(bound.Auth, bound.Auth) {
		t.Fatal("identical auth differed")
	}
	changed := bound.Auth
	changed.Mode = config.AuthLocal
	if sameAuth(bound.Auth, changed) {
		t.Fatal("mode change was treated as the same auth")
	}
}

func TestPrivatePEM(t *testing.T) {
	cfg := config.Default()
	cfg.KeyStore.Mode = config.ModeInline
	cfg.KeyStore.Keys = []config.KeyRef{{ID: "pi", PrivateKey: "inline-pem"}}
	got, err := privatePEM(cfg, nil, "pi")
	if err != nil || string(got) != "inline-pem" {
		t.Fatalf("inline %q %v", got, err)
	}
	if _, err := privatePEM(cfg, nil, "missing"); err != keystore.ErrNotFound {
		t.Fatalf("missing inline %v", err)
	}
	cfg.KeyStore.Mode = config.ModeKeystore
	if _, err := privatePEM(cfg, nil, "pi"); err != keystore.ErrNotFound {
		t.Fatalf("nil store %v", err)
	}
	ks := mem.New()
	mat, err := keystore.Generate("pi")
	if err != nil {
		t.Fatal(err)
	}
	if err := ks.Put("pi", mat.PrivatePEM); err != nil {
		t.Fatal(err)
	}
	got, err = privatePEM(cfg, ks, "pi")
	if err != nil || string(got) != string(mat.PrivatePEM) {
		t.Fatalf("keystore pem mismatch %v", err)
	}
}

func TestMonitorIdentityLiteral(t *testing.T) {
	if got := monitorIdentity("192.0.2.10"); got != "192.0.2.10" {
		t.Fatalf("literal identity %q", got)
	}
	if got := monitorIdentity("::ffff:192.0.2.10"); got != "192.0.2.10" {
		t.Fatalf("mapped identity %q", got)
	}
}
