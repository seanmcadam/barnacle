// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package parse

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// Disk is one smartctl -j -a document.
// Skipped is "standby" or "sleep" when -n standby left the disk spun down.
// That is not a failure. A zero value with its Known flag false was absent
// from the document. Protocol is the smartctl device type, such as ata,
// sat (a USB bridge), or nvme.
type Disk struct {
	Name     string
	Protocol string
	Skipped  string

	HealthKnown bool
	HealthPass  bool

	TemperatureKnown bool
	Temperature      float64
	PowerOnKnown     bool
	PowerOnHours     float64

	Reallocated               int64
	ReallocatedKnown          bool
	ReportedUncorrect         int64
	ReportedUncorrectKnown    bool
	CommandTimeout            int64
	CommandTimeoutKnown       bool
	Pending                   int64
	PendingKnown              bool
	OfflineUncorrectable      int64
	OfflineUncorrectableKnown bool
	UDMACRC                   int64
	UDMACRCKnown              bool

	ErrorLogCount int64
	ErrorLogKnown bool

	SelfTestKnown bool
	SelfTestPass  bool

	CriticalWarning      int64
	CriticalWarningKnown bool
	MediaErrors          int64
	MediaErrorsKnown     bool
	ErrLogEntries        int64
	ErrLogEntriesKnown   bool
	PercentageUsed       float64
	PercentageUsedKnown  bool
	AvailableSpare       float64
	AvailableSpareKnown  bool
	SpareThreshold       float64
	SpareThresholdKnown  bool
}

// SmartDevice is one row of smartctl --scan-open -j.
type SmartDevice struct {
	Name     string
	Type     string
	Protocol string
}

var smartVersionRE = regexp.MustCompile(`(?i)smartctl[^0-9]*([0-9]+)\.([0-9]+)`)

// ParseSmartVersion reads `smartctl --version` text or the JSON form.
// major is the first version component. smartctl 7 or newer is required
// for JSON output.
func ParseSmartVersion(b []byte) (major, minor int, err error) {
	if err := limit(b); err != nil {
		return 0, 0, err
	}
	if i := bytes.IndexByte(b, '{'); i >= 0 {
		if maj, min, jerr := versionJSON(extractJSON(b[i:])); jerr == nil && maj > 0 {
			return maj, min, nil
		}
	}
	m := smartVersionRE.FindSubmatch(b)
	if m == nil {
		return 0, 0, errors.New("parse: smartctl version")
	}
	major, err = strconv.Atoi(string(m[1]))
	if err != nil {
		return 0, 0, errors.New("parse: smartctl version")
	}
	minor, err = strconv.Atoi(string(m[2]))
	if err != nil {
		return 0, 0, errors.New("parse: smartctl version")
	}
	if major < 0 || minor < 0 {
		return 0, 0, errors.New("parse: smartctl version")
	}
	return major, minor, nil
}

// ParseSmartScan parses smartctl --scan-open -j.
func ParseSmartScan(b []byte) ([]SmartDevice, error) {
	if err := limit(b); err != nil {
		return nil, err
	}
	var doc struct {
		Devices []struct {
			Name     string `json:"name"`
			Type     string `json:"type"`
			Protocol string `json:"protocol"`
		} `json:"devices"`
	}
	if err := json.Unmarshal(extractJSON(b), &doc); err != nil {
		return nil, fmt.Errorf("parse: smartctl scan: %w", err)
	}
	if doc.Devices == nil {
		return nil, errors.New("parse: smartctl scan has no devices array")
	}
	out := make([]SmartDevice, 0, len(doc.Devices))
	for _, d := range doc.Devices {
		if d.Name == "" {
			return nil, errors.New("parse: smartctl scan device has no name")
		}
		out = append(out, SmartDevice{Name: d.Name, Type: d.Type, Protocol: d.Protocol})
	}
	return out, nil
}

// ParseSmartctl parses one smartctl -j -a document.
// A disk left in standby or sleep is Skipped and has no health sample.
func ParseSmartctl(b []byte) (Disk, error) {
	if err := limit(b); err != nil {
		return Disk{}, err
	}
	raw := extractJSON(b)
	var doc smartDoc
	if err := json.Unmarshal(raw, &doc); err != nil {
		return Disk{}, fmt.Errorf("parse: smartctl: %w", err)
	}
	disk := Disk{
		Name:     doc.Device.Name,
		Protocol: strings.ToLower(doc.Device.Type),
	}
	if disk.Protocol == "" {
		disk.Protocol = strings.ToLower(doc.Device.Protocol)
	}
	if mode := skippedMode(doc); mode != "" {
		disk.Skipped = mode
		return disk, nil
	}
	if doc.SmartStatus != nil {
		disk.HealthKnown = true
		disk.HealthPass = doc.SmartStatus.Passed
	}
	if doc.Temperature != nil {
		disk.Temperature = float64(doc.Temperature.Current)
		disk.TemperatureKnown = true
	}
	if doc.PowerOn != nil {
		disk.PowerOnHours = float64(doc.PowerOn.Hours)
		disk.PowerOnKnown = true
	}
	if doc.ATA != nil {
		for _, attr := range doc.ATA.Table {
			setATA(&disk, attr.ID, attr.Raw.N)
		}
	}
	if doc.ATAError != nil && doc.ATAError.Summary != nil {
		disk.ErrorLogCount = doc.ATAError.Summary.Count
		disk.ErrorLogKnown = true
	}
	if doc.SelfTest != nil && doc.SelfTest.Standard != nil && len(doc.SelfTest.Standard.Table) > 0 {
		row := doc.SelfTest.Standard.Table[0]
		if pass, ok := selfTestPass(row.Status); ok {
			disk.SelfTestKnown = true
			disk.SelfTestPass = pass
		}
	}
	if doc.NVMe != nil {
		nv := doc.NVMe
		disk.CriticalWarning = nv.CriticalWarning
		disk.CriticalWarningKnown = true
		disk.MediaErrors = nv.MediaErrors
		disk.MediaErrorsKnown = true
		disk.ErrLogEntries = nv.ErrLogEntries
		disk.ErrLogEntriesKnown = true
		disk.PercentageUsed = float64(nv.PercentageUsed)
		disk.PercentageUsedKnown = true
		disk.AvailableSpare = float64(nv.AvailableSpare)
		disk.AvailableSpareKnown = true
		disk.SpareThreshold = float64(nv.SpareThreshold)
		disk.SpareThresholdKnown = true
		if !disk.TemperatureKnown {
			disk.Temperature = float64(nv.Temperature)
			disk.TemperatureKnown = true
		}
		if !disk.PowerOnKnown {
			disk.PowerOnHours = float64(nv.PowerOnHours)
			disk.PowerOnKnown = true
		}
	}
	if doc.NVMeSelf != nil && len(doc.NVMeSelf.Table) > 0 && !disk.SelfTestKnown {
		row := doc.NVMeSelf.Table[0].Result
		if pass, ok := selfTestPass(row); ok {
			disk.SelfTestKnown = true
			disk.SelfTestPass = pass
		}
	}
	if disk.Name == "" && disk.Skipped == "" && !disk.HealthKnown && doc.ATA == nil && doc.NVMe == nil {
		return Disk{}, errors.New("parse: smartctl document has no disk")
	}
	return disk, nil
}

func setATA(disk *Disk, id int, raw int64) {
	switch id {
	case 5:
		disk.Reallocated, disk.ReallocatedKnown = raw, true
	case 187:
		disk.ReportedUncorrect, disk.ReportedUncorrectKnown = raw, true
	case 188:
		disk.CommandTimeout, disk.CommandTimeoutKnown = raw, true
	case 197:
		disk.Pending, disk.PendingKnown = raw, true
	case 198:
		disk.OfflineUncorrectable, disk.OfflineUncorrectableKnown = raw, true
	case 199:
		disk.UDMACRC, disk.UDMACRCKnown = raw, true
	case 9:
		if !disk.PowerOnKnown {
			disk.PowerOnHours = float64(raw)
			disk.PowerOnKnown = true
		}
	case 194:
		if !disk.TemperatureKnown {
			disk.Temperature = float64(raw)
			disk.TemperatureKnown = true
		}
	}
}

func selfTestPass(st *selfStatus) (bool, bool) {
	if st == nil {
		return false, false
	}
	if st.Passed != nil {
		return *st.Passed, true
	}
	text := strings.ToLower(st.String)
	if strings.Contains(text, "without error") {
		return true, true
	}
	if text != "" || st.Value != 0 {
		return false, true
	}
	return false, false
}

func skippedMode(doc smartDoc) string {
	switch strings.ToUpper(strings.TrimSpace(doc.PowerMode)) {
	case "STANDBY":
		return "standby"
	case "SLEEP":
		return "sleep"
	}
	for _, msg := range doc.Smartctl.Messages {
		text := strings.ToLower(msg.String)
		if strings.Contains(text, "standby") {
			return "standby"
		}
		if strings.Contains(text, "sleep") && strings.Contains(text, "mode") {
			return "sleep"
		}
	}
	return ""
}

func versionJSON(b []byte) (int, int, error) {
	var doc struct {
		Smartctl struct {
			Version []int `json:"version"`
		} `json:"smartctl"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return 0, 0, err
	}
	if len(doc.Smartctl.Version) < 2 {
		return 0, 0, errors.New("parse: smartctl version")
	}
	return doc.Smartctl.Version[0], doc.Smartctl.Version[1], nil
}

func extractJSON(b []byte) []byte {
	start := bytes.IndexByte(b, '{')
	end := bytes.LastIndexByte(b, '}')
	if start < 0 || end < start {
		return b
	}
	return b[start : end+1]
}

type smartDoc struct {
	Smartctl struct {
		ExitStatus int `json:"exit_status"`
		Messages   []struct {
			String string `json:"string"`
		} `json:"messages"`
	} `json:"smartctl"`
	Device struct {
		Name     string `json:"name"`
		Type     string `json:"type"`
		Protocol string `json:"protocol"`
	} `json:"device"`
	PowerMode   string `json:"power_mode"`
	SmartStatus *struct {
		Passed bool `json:"passed"`
	} `json:"smart_status"`
	Temperature *struct {
		Current int `json:"current"`
	} `json:"temperature"`
	PowerOn *struct {
		Hours int `json:"hours"`
	} `json:"power_on_time"`
	ATA *struct {
		Table []struct {
			ID  int      `json:"id"`
			Raw rawCount `json:"raw"`
		} `json:"table"`
	} `json:"ata_smart_attributes"`
	ATAError *struct {
		Summary *struct {
			Count int64 `json:"count"`
		} `json:"summary"`
	} `json:"ata_smart_error_log"`
	SelfTest *struct {
		Standard *struct {
			Table []struct {
				Status *selfStatus `json:"status"`
			} `json:"table"`
		} `json:"standard"`
	} `json:"ata_smart_self_test_log"`
	NVMe *struct {
		CriticalWarning int64 `json:"critical_warning"`
		Temperature     int   `json:"temperature"`
		AvailableSpare  int   `json:"available_spare"`
		SpareThreshold  int   `json:"available_spare_threshold"`
		PercentageUsed  int   `json:"percentage_used"`
		PowerOnHours    int   `json:"power_on_hours"`
		MediaErrors     int64 `json:"media_errors"`
		ErrLogEntries   int64 `json:"num_err_log_entries"`
	} `json:"nvme_smart_health_information_log"`
	NVMeSelf *struct {
		Table []struct {
			Result *selfStatus `json:"self_test_result"`
		} `json:"table"`
	} `json:"nvme_self_test_log"`
}

type selfStatus struct {
	Value  int    `json:"value"`
	String string `json:"string"`
	Passed *bool  `json:"passed"`
}

type rawCount struct {
	N int64
}

func (r *rawCount) UnmarshalJSON(b []byte) error {
	b = bytes.TrimSpace(b)
	if len(b) == 0 || bytes.Equal(b, []byte("null")) {
		return nil
	}
	if b[0] == '{' {
		var obj struct {
			Value int64 `json:"value"`
		}
		if err := json.Unmarshal(b, &obj); err != nil {
			return err
		}
		r.N = obj.Value
		return nil
	}
	if b[0] == '"' {
		var s string
		if err := json.Unmarshal(b, &s); err != nil {
			return err
		}
		fields := strings.Fields(s)
		if len(fields) == 0 {
			return nil
		}
		n, err := strconv.ParseInt(fields[0], 10, 64)
		if err != nil {
			return err
		}
		r.N = n
		return nil
	}
	return json.Unmarshal(b, &r.N)
}
