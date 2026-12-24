// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package pebble

import (
	"context"
	"fmt"

	"github.com/seanmcadam/barnacle/internal/model"
	"github.com/seanmcadam/barnacle/internal/netutil"
)

// PutTargetMeta stores the display name for one canonical IP.
// A later write replaces the name. Series ids are not rewritten.
func (d *DB) PutTargetMeta(ctx context.Context, meta model.TargetMeta) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := d.usable(); err != nil {
		return err
	}
	ip, err := model.CanonicalIP(meta.IP)
	if err != nil {
		return fmt.Errorf("storage: target metadata: %w", err)
	}
	key, err := targetMetaKey(ip)
	if err != nil {
		return err
	}
	val, err := encodeTargetMeta(model.TargetMeta{IP: ip, Name: meta.Name})
	if err != nil {
		return err
	}
	b := d.pdb.NewBatch()
	if err := b.Set(key, val, nil); err != nil {
		_ = b.Close()
		return err
	}
	return d.apply(b, true)
}

// GetTargetMeta returns metadata for ip. ok is false when none is stored.
func (d *DB) GetTargetMeta(ctx context.Context, ip string) (model.TargetMeta, bool, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return model.TargetMeta{}, false, err
	}
	if err := d.usable(); err != nil {
		return model.TargetMeta{}, false, err
	}
	canon, err := model.CanonicalIP(ip)
	if err != nil {
		return model.TargetMeta{}, false, fmt.Errorf("storage: target metadata: %w", err)
	}
	key, err := targetMetaKey(canon)
	if err != nil {
		return model.TargetMeta{}, false, err
	}
	val, err := d.get(key)
	if err != nil || val == nil {
		return model.TargetMeta{}, false, err
	}
	meta, err := decodeTargetMeta(canon, val)
	if err != nil {
		return model.TargetMeta{}, false, err
	}
	return meta, true, nil
}

// canonicalStoreTarget rewrites an IP literal, or a LinkTarget whose
// device is an IP literal, to the canonical key. Any other string is
// returned unchanged so a name key written by a test still round-trips.
func canonicalStoreTarget(target string) string {
	if ip, err := model.CanonicalIP(target); err == nil {
		return ip
	}
	if device, check, ok := model.SplitCheckTarget(target); ok {
		ip, err := model.CanonicalIP(device)
		if err != nil {
			return target
		}
		return model.CheckTarget(ip, check)
	}
	device, iface, ok := model.SplitLinkTarget(target)
	if !ok {
		return target
	}
	ip, err := model.CanonicalIP(device)
	if err != nil {
		return target
	}
	return model.LinkTarget(ip, iface)
}

func canonicalIPOrKeep(value string) string {
	return netutil.CanonicalOrKeep(value)
}
