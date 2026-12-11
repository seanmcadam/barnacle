// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

// Package recording is the test fake for notify.Notifier.
// It retains every alert in order. It is not a config value.
package recording

import (
	"context"
	"sync"

	"github.com/seanmcadam/barnacle/internal/model"
	"github.com/seanmcadam/barnacle/internal/notify"
)

// Recording keeps the alerts passed to Notify.
type Recording struct {
	mu     sync.Mutex
	alerts []model.Alert
}

var _ notify.Notifier = (*Recording)(nil)

// Notify appends alert. A cancelled context appends nothing and returns
// the context error.
func (r *Recording) Notify(ctx context.Context, alert model.Alert) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.alerts = append(r.alerts, alert)
	return nil
}

// Alerts returns a copy of the retained alerts, in the order they arrived.
func (r *Recording) Alerts() []model.Alert {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]model.Alert, len(r.alerts))
	copy(out, r.alerts)
	return out
}
