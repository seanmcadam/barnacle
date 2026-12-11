// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

// Package notify is the notification seam (requirement 11).
//
// The scheduler writes an alert to the store and then calls Notify.
// A notifier error is logged and does not remove the stored alert.
// null is the default backend. recording retains alerts for tests and is
// not a config value. Later backends are further packages under this tree.
package notify

import (
	"context"

	"github.com/seanmcadam/barnacle/internal/model"
)

// Notifier delivers one alert or recovery.
// A recovery is an Alert with StateRecovered, so it uses the same method.
type Notifier interface {
	Notify(ctx context.Context, alert model.Alert) error
}
