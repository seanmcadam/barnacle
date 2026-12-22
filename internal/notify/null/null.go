// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

// Package null is the default Notifier. It accepts an alert and drops it.
// When Debug is set and Log is non-nil, it logs the alert. The stored
// alert is unaffected, because the scheduler writes before it notifies.
package null

import (
	"context"
	"log"

	"github.com/seanmcadam/barnacle/internal/model"
	"github.com/seanmcadam/barnacle/internal/notify"
)

// Notifier drops alerts. The zero value is a silent drop.
type Notifier struct {
	Debug bool
	Log   *log.Logger
}

var _ notify.Notifier = Notifier{}

// Notify returns nil. A cancelled context is still a drop.
func (n Notifier) Notify(ctx context.Context, alert model.Alert) error {
	if ctx.Err() != nil {
		return nil
	}
	if n.Debug && n.Log != nil {
		n.Log.Printf("alert target=%s name=%s state=%s message=%s", model.DisplayTarget(alert.Target), alert.Name, alert.State, alert.Message)
	}
	return nil
}
