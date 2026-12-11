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
// storagePath means metric storage is ephemeral (requirement 3.2). Targets
// and their warn and critical thresholds are the ping slice. An empty
// notifier is null. An empty auth mode is none. An empty listen address
// is :8080. This package does not open a store and does not ping.
package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"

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

	// NotifierNull drops alerts. It is the only backend, and the default.
	NotifierNull = "null"
	// AuthNone accepts every request. It is the default.
	AuthNone = "none"
	// AuthLocal is bcrypt passwords and a session cookie.
	AuthLocal = "local"
	// DefaultListen is the HTTP address when listen is empty.
	DefaultListen = ":8080"
	// DefaultInterval is the scheduler period when interval is empty.
	DefaultInterval = "30s"
	// DefaultPingCount is the fping -C probe count.
	DefaultPingCount = 5
	// DefaultPingPeriod is the gap between probes in one burst.
	DefaultPingPeriod = "200ms"
	// DefaultPingTimeout is the per-probe fping timeout.
	DefaultPingTimeout = "500ms"
	// DefaultDownAfter is N, consecutive failures before a target is down.
	DefaultDownAfter = 3
	// DefaultUpAfter is M, consecutive successes before a target is up.
	DefaultUpAfter = 2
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
	// Notifier selects the notification backend. Empty means null.
	Notifier string `json:"notifier"`
	// Auth selects the authentication backend. Empty means none.
	Auth AuthConfig `json:"auth"`
	// Listen is the HTTP address. Empty means DefaultListen.
	Listen string `json:"listen"`
	// Interval is how often the scheduler polls. Empty means DefaultInterval.
	Interval string `json:"interval"`
	// Ping is the fping burst used for every target.
	Ping Ping `json:"ping"`
	// Targets are the devices to ping. Thresholds are per target.
	Targets []Target `json:"targets"`
}

// AuthConfig selects none or local users (requirement 2.5).
// PasswordHash is a bcrypt hash. Plain passwords are rejected.
type AuthConfig struct {
	Mode  string `json:"mode"`
	Users []User `json:"users"`
}

// User is one local account.
type User struct {
	Name         string `json:"name"`
	PasswordHash string `json:"passwordHash"`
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

// Ping is the fping burst used for every target.
type Ping struct {
	// Count is the number of probes in one burst.
	Count int `json:"count"`
	// Period is the gap between probes, as a Go duration.
	Period string `json:"period"`
	// Timeout is the per-probe timeout, as a Go duration.
	Timeout string `json:"timeout"`
}

// Target is one device to ping. N and M are DownAfter and UpAfter.
// A nil threshold means that metric is not alerted.
type Target struct {
	Name        string     `json:"name"`
	Address     string     `json:"address"`
	DownAfter   int        `json:"downAfter"`
	UpAfter     int        `json:"upAfter"`
	Latency     *Threshold `json:"latency,omitempty"`
	Loss        *Threshold `json:"loss,omitempty"`
	Unreachable *Threshold `json:"unreachable,omitempty"`
}

// Threshold is a higher-is-worse warn and critical pair.
// Warn is less than or equal to Critical. A value at or above Critical is
// critical. A value at or above Warn and below Critical is a warning.
type Threshold struct {
	Warn     float64 `json:"warn"`
	Critical float64 `json:"critical"`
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
		Notifier: NotifierNull,
		Auth: AuthConfig{
			Mode:  AuthNone,
			Users: []User{},
		},
		Listen:   DefaultListen,
		Interval: DefaultInterval,
		Ping: Ping{
			Count:   DefaultPingCount,
			Period:  DefaultPingPeriod,
			Timeout: DefaultPingTimeout,
		},
		Targets: []Target{},
	}
}

// PollInterval parses Interval. Call it on a config that has been validated.
func (c Config) PollInterval() (time.Duration, error) {
	d, err := time.ParseDuration(c.Interval)
	if err != nil {
		return 0, fmt.Errorf("config: interval %q", c.Interval)
	}
	return d, nil
}

// Burst parses the fping period and timeout.
func (p Ping) Burst() (count int, period, timeout time.Duration, err error) {
	period, err = time.ParseDuration(p.Period)
	if err != nil {
		return 0, 0, 0, fmt.Errorf("config: ping.period %q", p.Period)
	}
	timeout, err = time.ParseDuration(p.Timeout)
	if err != nil {
		return 0, 0, 0, fmt.Errorf("config: ping.timeout %q", p.Timeout)
	}
	return p.Count, period, timeout, nil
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
	if c.Notifier == "" {
		c.Notifier = NotifierNull
	}
	if c.Auth.Mode == "" {
		c.Auth.Mode = AuthNone
	}
	if c.Auth.Users == nil {
		c.Auth.Users = []User{}
	}
	if c.Listen == "" {
		c.Listen = DefaultListen
	}
	if c.Interval == "" {
		c.Interval = DefaultInterval
	}
	if c.Ping.Count == 0 {
		c.Ping.Count = DefaultPingCount
	}
	if c.Ping.Period == "" {
		c.Ping.Period = DefaultPingPeriod
	}
	if c.Ping.Timeout == "" {
		c.Ping.Timeout = DefaultPingTimeout
	}
	if c.Targets == nil {
		c.Targets = []Target{}
	}
	for i := range c.Targets {
		if c.Targets[i].DownAfter == 0 {
			c.Targets[i].DownAfter = DefaultDownAfter
		}
		if c.Targets[i].UpAfter == 0 {
			c.Targets[i].UpAfter = DefaultUpAfter
		}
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
	if c.Notifier != NotifierNull {
		return fmt.Errorf("config: notifier %q", c.Notifier)
	}
	switch c.Auth.Mode {
	case AuthNone, AuthLocal:
	default:
		return fmt.Errorf("config: auth.mode %q", c.Auth.Mode)
	}
	if err := validListen(c.Listen); err != nil {
		return err
	}
	seenUser := make(map[string]struct{}, len(c.Auth.Users))
	for _, user := range c.Auth.Users {
		if err := validUserName(user.Name); err != nil {
			return err
		}
		if _, ok := seenUser[user.Name]; ok {
			return fmt.Errorf("config: duplicate user %q", user.Name)
		}
		seenUser[user.Name] = struct{}{}
		if err := validPasswordHash(user.Name, user.PasswordHash); err != nil {
			return err
		}
	}
	if c.Auth.Mode == AuthLocal && len(c.Auth.Users) == 0 {
		return errors.New("config: auth local requires a user")
	}
	if err := positiveDuration("interval", c.Interval, time.Millisecond, 24*time.Hour); err != nil {
		return err
	}
	if c.Ping.Count < 1 || c.Ping.Count > 100 {
		return fmt.Errorf("config: ping count %d", c.Ping.Count)
	}
	if err := positiveDuration("ping.period", c.Ping.Period, time.Millisecond, time.Minute); err != nil {
		return err
	}
	if err := positiveDuration("ping.timeout", c.Ping.Timeout, time.Millisecond, time.Minute); err != nil {
		return err
	}
	seenTarget := make(map[string]struct{}, len(c.Targets))
	for _, target := range c.Targets {
		if err := validTargetName(target.Name); err != nil {
			return err
		}
		if _, ok := seenTarget[target.Name]; ok {
			return fmt.Errorf("config: duplicate target %q", target.Name)
		}
		seenTarget[target.Name] = struct{}{}
		if err := validAddress(target.Address); err != nil {
			return err
		}
		if target.DownAfter < 1 || target.UpAfter < 1 {
			return fmt.Errorf("config: target %s downAfter %d upAfter %d", target.Name, target.DownAfter, target.UpAfter)
		}
		if err := validThreshold("latency", target.Latency); err != nil {
			return err
		}
		if err := validThreshold("loss", target.Loss); err != nil {
			return err
		}
		if err := validThreshold("unreachable", target.Unreachable); err != nil {
			return err
		}
	}
	return nil
}

func positiveDuration(name, value string, min, max time.Duration) error {
	d, err := time.ParseDuration(value)
	if err != nil {
		return fmt.Errorf("config: %s %q", name, value)
	}
	if d < min || d > max {
		return fmt.Errorf("config: %s %s", name, value)
	}
	return nil
}

func validListen(addr string) error {
	if addr == "" || len(addr) > 256 {
		return fmt.Errorf("config: listen %q", addr)
	}
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("config: listen %q", addr)
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 0 || n > 65535 {
		return fmt.Errorf("config: listen %q", addr)
	}
	return nil
}

func validUserName(name string) error {
	if name == "" || len(name) > 128 {
		return fmt.Errorf("config: user %q", name)
	}
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case r == '-' || r == '_' || r == '.':
		default:
			return fmt.Errorf("config: user %q", name)
		}
	}
	return nil
}

func validPasswordHash(name, hash string) error {
	cost, err := bcrypt.Cost([]byte(hash))
	if err != nil || cost < bcrypt.MinCost || cost > 14 {
		return fmt.Errorf("config: user %s passwordHash", name)
	}
	return nil
}

func validTargetName(name string) error {
	if name == "" || len(name) > 128 {
		return fmt.Errorf("config: target name %q", name)
	}
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case r == '-' || r == '_' || r == '.':
		default:
			return fmt.Errorf("config: target name %q", name)
		}
	}
	return nil
}

func validAddress(address string) error {
	if address == "" || len(address) > 253 || strings.HasPrefix(address, "-") {
		return fmt.Errorf("config: address %q", address)
	}
	for _, r := range address {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case r == '.' || r == '-' || r == '_' || r == ':' || r == '%':
		default:
			return fmt.Errorf("config: address %q", address)
		}
	}
	return nil
}

func validThreshold(name string, th *Threshold) error {
	if th == nil {
		return nil
	}
	if math.IsNaN(th.Warn) || math.IsNaN(th.Critical) || math.IsInf(th.Warn, 0) || math.IsInf(th.Critical, 0) {
		return fmt.Errorf("config: %s threshold is not finite", name)
	}
	if th.Warn < 0 || th.Critical < 0 || th.Warn > th.Critical {
		return fmt.Errorf("config: %s warn %v critical %v", name, th.Warn, th.Critical)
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
