// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package smart

import (
	"fmt"
	"path"
	"time"

	"github.com/seanmcadam/barnacle/internal/alert"
	"github.com/seanmcadam/barnacle/internal/model"
	"github.com/seanmcadam/barnacle/internal/parse"
)

// Alerts returns transition alerts for one disk.
// prev nil is the first reading: a failed health check, a nonzero
// critical_warning, spare below its threshold, a failed self-test, and a
// temperature outside its bound all fire. Counter increases fire only when
// prev is present and the raw value rose. A skipped (standby) disk fires
// nothing. An in-progress self-test is not a failure: the parser reports
// the newest completed self-test, and only that result raises or clears
// the smart-self-test alert.
func Alerts(prev *parse.Disk, cur parse.Disk, now time.Time, target string, temp *alert.Threshold) []model.Alert {
	if cur.Skipped != "" {
		return nil
	}
	base := path.Base(cur.Name)
	if base == "." || base == "/" || base == "" {
		base = "disk"
	}
	var out []model.Alert
	add := func(name string, state model.State, message string) {
		out = append(out, model.Alert{
			Time: now, Target: target, Name: name + "/" + base, State: state, Message: message,
		})
	}
	if cur.HealthKnown {
		failed := !cur.HealthPass
		was := prev != nil && prev.HealthKnown && !prev.HealthPass
		if failed && !was {
			add("smart-health", model.StateCritical, "SMART health check failed on "+cur.Name)
		}
		if !failed && was {
			add("smart-health", model.StateRecovered, "SMART health check passed on "+cur.Name)
		}
	}
	for _, c := range changed(prev, cur) {
		add("smart-"+c.name, model.StateCritical, fmt.Sprintf("%s on %s increased from %d to %d", c.title, cur.Name, c.prev, c.cur))
	}
	if cur.CriticalWarningKnown {
		bad := cur.CriticalWarning != 0
		was := prev != nil && prev.CriticalWarningKnown && prev.CriticalWarning != 0
		if bad && !was {
			add("smart-critical-warning", model.StateCritical, fmt.Sprintf("NVMe critical_warning on %s is %d", cur.Name, cur.CriticalWarning))
		}
		if !bad && was {
			add("smart-critical-warning", model.StateRecovered, "NVMe critical_warning cleared on "+cur.Name)
		}
	}
	if cur.AvailableSpareKnown && cur.SpareThresholdKnown {
		bad := cur.AvailableSpare < cur.SpareThreshold
		was := prev != nil && prev.AvailableSpareKnown && prev.SpareThresholdKnown && prev.AvailableSpare < prev.SpareThreshold
		if bad && !was {
			add("smart-available-spare", model.StateCritical, fmt.Sprintf("available spare %.0f on %s is below threshold %.0f", cur.AvailableSpare, cur.Name, cur.SpareThreshold))
		}
		if !bad && was {
			add("smart-available-spare", model.StateRecovered, "available spare recovered on "+cur.Name)
		}
	}
	if cur.SelfTestKnown {
		bad := !cur.SelfTestPass
		was := prev != nil && prev.SelfTestKnown && !prev.SelfTestPass
		if bad && !was {
			add("smart-self-test", model.StateCritical, "self-test failed on "+cur.Name)
		}
		if !bad && was {
			add("smart-self-test", model.StateRecovered, "self-test passed on "+cur.Name)
		}
	}
	if temp != nil && cur.TemperatureKnown {
		prevLevel := alert.LevelOK
		if prev != nil && prev.TemperatureKnown {
			prevLevel = tempLevel(prev.Temperature, *temp)
		}
		_, al := alert.Evaluate(prevLevel, cur.Temperature, *temp, now, target, "smart-temperature/"+base)
		if al != nil {
			al.Message = fmt.Sprintf("temperature %.0f C on %s", cur.Temperature, cur.Name)
			if al.State == model.StateRecovered {
				al.Message = "temperature recovered on " + cur.Name
			}
			out = append(out, *al)
		}
	}
	return out
}

type delta struct {
	name  string
	title string
	prev  int64
	cur   int64
}

func changed(prev *parse.Disk, cur parse.Disk) []delta {
	if prev == nil {
		return nil
	}
	type pair struct {
		name, title string
		prevKnown   bool
		prev, cur   int64
		curKnown    bool
	}
	rows := []pair{
		{"reallocated", "Reallocated_Sector_Ct", prev.ReallocatedKnown, prev.Reallocated, cur.Reallocated, cur.ReallocatedKnown},
		{"reported-uncorrect", "Reported_Uncorrect", prev.ReportedUncorrectKnown, prev.ReportedUncorrect, cur.ReportedUncorrect, cur.ReportedUncorrectKnown},
		{"command-timeout", "Command_Timeout", prev.CommandTimeoutKnown, prev.CommandTimeout, cur.CommandTimeout, cur.CommandTimeoutKnown},
		{"pending", "Current_Pending_Sector", prev.PendingKnown, prev.Pending, cur.Pending, cur.PendingKnown},
		{"offline-uncorrectable", "Offline_Uncorrectable", prev.OfflineUncorrectableKnown, prev.OfflineUncorrectable, cur.OfflineUncorrectable, cur.OfflineUncorrectableKnown},
		{"udma-crc", "UDMA_CRC_Error_Count", prev.UDMACRCKnown, prev.UDMACRC, cur.UDMACRC, cur.UDMACRCKnown},
		{"media-errors", "media_errors", prev.MediaErrorsKnown, prev.MediaErrors, cur.MediaErrors, cur.MediaErrorsKnown},
		{"err-log", "num_err_log_entries", prev.ErrLogEntriesKnown, prev.ErrLogEntries, cur.ErrLogEntries, cur.ErrLogEntriesKnown},
		{"error-log", "error log count", prev.ErrorLogKnown, prev.ErrorLogCount, cur.ErrorLogCount, cur.ErrorLogKnown},
	}
	var out []delta
	for _, row := range rows {
		if row.prevKnown && row.curKnown && row.cur > row.prev {
			out = append(out, delta{name: row.name, title: row.title, prev: row.prev, cur: row.cur})
		}
	}
	return out
}

func tempLevel(v float64, th alert.Threshold) alert.Level {
	if v >= th.Critical {
		return alert.LevelCritical
	}
	if v >= th.Warn {
		return alert.LevelWarn
	}
	return alert.LevelOK
}
