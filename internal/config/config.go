// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

// Package config loads, saves, and validates Barnacle's JSON config.
//
// The file is pretty-printed (requirement 4.5): two-space indentation from
// json.MarshalIndent, field order from these struct definitions, and one
// trailing newline. Open writes the blank default when the file is missing
// and leaves an existing file untouched (requirement 4.3). An empty
// storagePath means metric storage is ephemeral (requirement 3.2). This
// package does not open a store.
package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/seanmcadam/barnacle/internal/timefmt"
)

const (
	// Dir is the config directory (requirement 4.4).
	// Key files live under Dir. Moving the root is this constant plus the
	// mount check.
	Dir = "/config"
	// FileName is the JSON file inside Dir.
	FileName = "config.json"
	// KeysDirName is the private-key directory inside Dir (requirement 5.5.3).
	KeysDirName = "keys"
	// DefaultPath is the config file when BARNACLE_CONFIG is unset.
	DefaultPath = Dir + "/" + FileName
	// DefaultKeysPath is the key directory under the default root.
	DefaultKeysPath = Dir + "/" + KeysDirName

	// ModeKeystore stores private keys as files and keeps only key ids here.
	ModeKeystore = "keystore"
	// ModeInline stores private keys in this JSON file. It requires InlineAck.
	ModeInline = "inline"
)

// Config is the on-disk configuration.
// Field order is the pretty-JSON order.
type Config struct {
	// StoragePath is the on-disk metric store. Empty means ephemeral.
	// The store is not opened here.
	StoragePath string `json:"storagePath"`
	// Timezone is an IANA name. Empty uses the host zone (requirement 8.5).
	Timezone string `json:"timezone"`
	// Clock is timefmt.Hour24 or timefmt.Hour12.
	Clock string `json:"clock"`
	// KeyStore is how SSH private keys are stored (requirement 5.5.3).
	KeyStore KeyStoreConfig `json:"keyStore"`
}

// KeyStoreConfig is the key-storage section of the config.
type KeyStoreConfig struct {
	// Mode is ModeKeystore or ModeInline.
	Mode string `json:"mode"`
	// InlineAck must be true before inline mode is accepted.
	InlineAck bool `json:"inlineAck"`
	// Keys are addressed by id. PrivateKey is set only in inline mode.
	Keys []KeyRef `json:"keys"`
}

// KeyRef is one SSH key address. The private key bytes live in the keystore
// unless Mode is inline.
type KeyRef struct {
	ID         string `json:"id"`
	PrivateKey string `json:"privateKey,omitempty"`
}

// Envelope is the include-keys object: a versioned argon2id and
// AES-256-GCM wrapper. It appears only on an include-keys export, not in
// the on-disk config.
type Envelope struct {
	Version    int    `json:"version"`
	KDF        string `json:"kdf"`
	Time       uint32 `json:"time"`
	Memory     uint32 `json:"memory"`
	Threads    uint8  `json:"threads"`
	Salt       string `json:"salt"`
	Nonce      string `json:"nonce"`
	Ciphertext string `json:"ciphertext"`
}

// Bundle is a config plus an optional include-keys envelope.
// A normal download is a Config. An include-keys download is a Bundle.
type Bundle struct {
	Config
	Keys *Envelope `json:"keys,omitempty"`
}

// File is a config loaded from Path.
type File struct {
	Path   string
	Config Config
}

// Default is the blank config written on first boot.
// The clock is 24-hour, matching the worked example in requirement 8.5.
// Key storage is the file keystore. Storage is ephemeral.
func Default() Config {
	return Config{
		Clock: timefmt.Hour24,
		KeyStore: KeyStoreConfig{
			Mode: ModeKeystore,
			Keys: []KeyRef{},
		},
	}
}

// Ephemeral reports whether metric storage has no location.
// Only an empty storagePath means ephemeral.
func (c Config) Ephemeral() bool {
	return c.StoragePath == ""
}

// HasInlinePrivateKey reports whether the config holds a working inline
// private key. The download path uses this to show the warning.
func (c Config) HasInlinePrivateKey() bool {
	for _, key := range c.KeyStore.Keys {
		if key.PrivateKey != "" {
			return true
		}
	}
	return false
}

// Open reads the config at path.
// A missing file is created as the blank default and created is true.
// An existing file is returned as-is; Open does not rewrite it.
func Open(path string) (_ *File, created bool, err error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return nil, false, fmt.Errorf("config: %w", err)
		}
		cfg := Default()
		if err := Save(path, cfg); err != nil {
			return nil, false, err
		}
		return &File{Path: path, Config: cfg}, true, nil
	}
	cfg, err := Unmarshal(data)
	if err != nil {
		return nil, false, err
	}
	return &File{Path: path, Config: cfg}, false, nil
}

// Save writes cfg to path as pretty JSON, creating the parent directory.
func Save(path string, cfg Config) error {
	data, err := Marshal(cfg)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return fmt.Errorf("config: %w", err)
	}
	if err := writeAtomic(path, data, 0o644); err != nil {
		return fmt.Errorf("config: %w", err)
	}
	return nil
}

// SaveFile writes the file's config back to its path.
func (f *File) Save() error {
	return Save(f.Path, f.Config)
}

// Marshal encodes cfg as pretty JSON with one trailing newline.
func Marshal(cfg Config) ([]byte, error) {
	cfg.prepare()
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	return marshalPretty(cfg)
}

// MarshalBundle encodes a download that may carry an include-keys envelope.
func MarshalBundle(b Bundle) ([]byte, error) {
	b.prepare()
	if err := b.validate(); err != nil {
		return nil, err
	}
	if b.Keys != nil {
		if err := b.Keys.Validate(); err != nil {
			return nil, err
		}
	}
	return marshalPretty(b)
}

// Unmarshal decodes pretty or compact JSON.
// Unknown fields are rejected. The result is normalized the same way Default is.
func Unmarshal(data []byte) (Config, error) {
	var cfg Config
	if err := decodeObject(data, &cfg); err != nil {
		return Config{}, err
	}
	cfg.prepare()
	if err := cfg.validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// UnmarshalBundle decodes a config document that may include an encrypted
// keys envelope.
func UnmarshalBundle(data []byte) (Bundle, error) {
	var b Bundle
	if err := decodeObject(data, &b); err != nil {
		return Bundle{}, err
	}
	b.prepare()
	if err := b.validate(); err != nil {
		return Bundle{}, err
	}
	if b.Keys != nil {
		if err := b.Keys.Validate(); err != nil {
			return Bundle{}, err
		}
	}
	return b, nil
}

// Validate checks cfg. Empty clock and mode take the defaults in memory
// when the value was loaded through Unmarshal or Marshal; Validate itself
// does not rewrite the caller's struct, but it accepts those empties.
func (c Config) Validate() error {
	cp := c
	cp.prepare()
	return cp.validate()
}

// ValidKeyID reports whether id is safe as a single path component under
// the keys directory.
func ValidKeyID(id string) error {
	if id == "" || id == "." || id == ".." || len(id) > 128 || strings.HasPrefix(id, ".") {
		return fmt.Errorf("config: invalid key id %q", id)
	}
	for _, r := range id {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case r == '-' || r == '_' || r == '.':
		default:
			return fmt.Errorf("config: invalid key id %q", id)
		}
	}
	return nil
}

// Validate checks the include-keys envelope shape.
// Memory is kibibytes, capped so a downloaded file cannot ask for an
// unbounded argon2 allocation.
func (e Envelope) Validate() error {
	if e.Version != 1 {
		return fmt.Errorf("config: keys version %d", e.Version)
	}
	if e.KDF != "argon2id" {
		return fmt.Errorf("config: keys kdf %q", e.KDF)
	}
	if e.Time == 0 || e.Time > 5 {
		return fmt.Errorf("config: keys time %d", e.Time)
	}
	if e.Memory == 0 || e.Memory > 64*1024 {
		return fmt.Errorf("config: keys memory %d", e.Memory)
	}
	if e.Threads == 0 || e.Threads > 4 {
		return fmt.Errorf("config: keys threads %d", e.Threads)
	}
	if e.Salt == "" || e.Nonce == "" || e.Ciphertext == "" {
		return errors.New("config: keys envelope is incomplete")
	}
	return nil
}

func (c *Config) prepare() {
	if c.Clock == "" {
		c.Clock = timefmt.Hour24
	}
	if c.KeyStore.Mode == "" {
		c.KeyStore.Mode = ModeKeystore
	}
	if c.KeyStore.Keys == nil {
		c.KeyStore.Keys = []KeyRef{}
	}
}

func (c Config) validate() error {
	switch c.Clock {
	case timefmt.Hour24, timefmt.Hour12:
	default:
		return fmt.Errorf("config: clock %q must be %s or %s", c.Clock, timefmt.Hour24, timefmt.Hour12)
	}
	if c.Timezone != "" {
		if len(c.Timezone) > 128 || strings.ContainsRune(c.Timezone, 0) {
			return fmt.Errorf("config: timezone %q", c.Timezone)
		}
		if _, err := timefmt.LoadZone(c.Timezone); err != nil {
			return fmt.Errorf("config: %w", err)
		}
	}
	switch c.KeyStore.Mode {
	case ModeKeystore, ModeInline:
	default:
		return fmt.Errorf("config: keyStore.mode %q", c.KeyStore.Mode)
	}
	if c.KeyStore.Mode == ModeInline && !c.KeyStore.InlineAck {
		return errors.New("config: inline key store requires inlineAck")
	}
	seen := make(map[string]struct{}, len(c.KeyStore.Keys))
	for _, key := range c.KeyStore.Keys {
		if err := ValidKeyID(key.ID); err != nil {
			return err
		}
		if _, ok := seen[key.ID]; ok {
			return fmt.Errorf("config: duplicate key id %q", key.ID)
		}
		seen[key.ID] = struct{}{}
		if key.PrivateKey != "" && c.KeyStore.Mode != ModeInline {
			return fmt.Errorf("config: private key %q is not stored in the config in keystore mode", key.ID)
		}
	}
	return nil
}

func marshalPretty(v any) ([]byte, error) {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	if len(data) == 0 || data[len(data)-1] != '\n' {
		data = append(data, '\n')
	}
	return data, nil
}

func decodeObject(data []byte, dest any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var raw json.RawMessage
	if err := dec.Decode(&raw); err != nil {
		return fmt.Errorf("config: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		if err == nil {
			return errors.New("config: trailing JSON value")
		}
		return fmt.Errorf("config: %w", err)
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return errors.New("config: JSON value must be an object")
	}
	dec = json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dest); err != nil {
		return fmt.Errorf("config: %w", err)
	}
	return nil
}

func writeAtomic(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".config-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	done := false
	defer func() {
		if !done {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	done = true
	return os.Chmod(path, mode)
}
