// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

// Package model holds the values collectors write and pages read.
//
// It imports no other Barnacle package. Storage, alert evaluation, and the
// web UI consume these types instead of defining their own.
package model

import (
	"sort"
	"strings"
	"time"
)

// Metric names and label names shared by collectors and the web UI.
// The web package reads these series. It does not import a collector.
const (
	// LabelTarget is the canonical target IP. The optional display name
	// lives in store metadata, not on the series label set.
	LabelTarget = "target"
	// LabelCheck is the stable identity of one DNS or HTTP check on a
	// target. The value is the configured check name, or a derived
	// identity when the check has no name. Ping, SNMP, SSH, and host
	// series do not carry this label.
	LabelCheck = "check"
	// LabelInterface is an interface name, from SNMP or the host.
	LabelInterface = "interface"
	// LabelMount is a host filesystem path measured with statfs.
	LabelMount = "mount"
	// LabelZone is a thermal zone name.
	LabelZone = "zone"
	// LabelIP is the address a check actually used.
	LabelIP = "ip"

	// MetricPingRTTMin is the minimum RTT of one fping burst, in milliseconds.
	MetricPingRTTMin = "ping_rtt_min_ms"
	// MetricPingRTTAvg is the average RTT of one fping burst, in milliseconds.
	MetricPingRTTAvg = "ping_rtt_avg_ms"
	// MetricPingRTTMax is the maximum RTT of one fping burst, in milliseconds.
	MetricPingRTTMax = "ping_rtt_max_ms"
	// MetricPingLoss is the percent of the burst that did not answer.
	MetricPingLoss = "ping_loss_percent"
	// MetricPingUnreachable is 0 when a reply arrived and 1 otherwise.
	MetricPingUnreachable = "ping_unreachable"

	// MetricIfInOctets is inbound interface bandwidth, in octets per second.
	MetricIfInOctets = "if_in_octets_per_second"
	// MetricIfOutOctets is outbound interface bandwidth, in octets per second.
	MetricIfOutOctets = "if_out_octets_per_second"
	// MetricIfInErrors is inbound interface errors per second.
	MetricIfInErrors = "if_in_errors_per_second"
	// MetricIfOutErrors is outbound interface errors per second.
	MetricIfOutErrors = "if_out_errors_per_second"
	// MetricSNMPOK is 1 when that interface was read on the last SNMP
	// poll and 0 when it was not. Labels are target and interface.
	MetricSNMPOK = "snmp_ok"

	// LabelDisk is the SMART or CIM disk name.
	LabelDisk = "disk"

	// MetricLoad1 is the 1-minute load average.
	MetricLoad1 = "load1"
	// MetricLoad5 is the 5-minute load average.
	MetricLoad5 = "load5"
	// MetricLoad15 is the 15-minute load average.
	MetricLoad15 = "load15"
	// MetricCPUPercent is CPU busy time as a percent of the interval.
	MetricCPUPercent = "cpu_percent"
	// MetricMemTotalBytes is installed memory, in bytes.
	MetricMemTotalBytes = "mem_total_bytes"
	// MetricMemUsedBytes is memory that is not available, in bytes.
	MetricMemUsedBytes = "mem_used_bytes"
	// MetricDiskUsedBytes is filesystem space used, in bytes.
	MetricDiskUsedBytes = "disk_used_bytes"
	// MetricDiskFreeBytes is filesystem space available, in bytes.
	MetricDiskFreeBytes = "disk_free_bytes"
	// MetricNetRxBytes is received octets, as a counter gauge.
	MetricNetRxBytes = "net_rx_bytes"
	// MetricNetTxBytes is transmitted octets, as a counter gauge.
	MetricNetTxBytes = "net_tx_bytes"
	// MetricNetRxBps is received octets per second.
	MetricNetRxBps = "net_rx_bytes_per_second"
	// MetricNetTxBps is transmitted octets per second.
	MetricNetTxBps = "net_tx_bytes_per_second"

	// MetricSmartHealthOK is 1 when the SMART health check passed and 0 when it failed.
	MetricSmartHealthOK = "smart_health_ok"
	// MetricSmartTemperatureC is the disk temperature in Celsius.
	MetricSmartTemperatureC = "smart_temperature_celsius"
	// MetricSmartPowerOnHours is the accumulated power-on time, in hours.
	MetricSmartPowerOnHours = "smart_power_on_hours"
	// MetricSmartReallocated is ATA attribute 5, Reallocated_Sector_Ct.
	MetricSmartReallocated = "smart_reallocated_sectors"
	// MetricSmartReportedUncorrect is ATA attribute 187, Reported_Uncorrect.
	MetricSmartReportedUncorrect = "smart_reported_uncorrect"
	// MetricSmartCommandTimeout is ATA attribute 188, Command_Timeout.
	MetricSmartCommandTimeout = "smart_command_timeout"
	// MetricSmartPending is ATA attribute 197, Current_Pending_Sector.
	MetricSmartPending = "smart_pending_sectors"
	// MetricSmartOfflineUncorrectable is ATA attribute 198, Offline_Uncorrectable.
	MetricSmartOfflineUncorrectable = "smart_offline_uncorrectable"
	// MetricSmartUDMACRC is ATA attribute 199, UDMA_CRC_Error_Count.
	MetricSmartUDMACRC = "smart_udma_crc"
	// MetricSmartCriticalWarning is the NVMe critical warning bitfield.
	MetricSmartCriticalWarning = "smart_critical_warning"
	// MetricSmartMediaErrors is the NVMe media error count.
	MetricSmartMediaErrors = "smart_media_errors"
	// MetricSmartErrLogEntries is the NVMe error log entry count.
	MetricSmartErrLogEntries = "smart_num_err_log_entries"
	// MetricSmartPercentageUsed is the NVMe percentage used.
	MetricSmartPercentageUsed = "smart_percentage_used"
	// MetricSmartAvailableSpare is the NVMe available spare percent.
	MetricSmartAvailableSpare = "smart_available_spare"
	// MetricSmartSpareThreshold is the NVMe available spare threshold percent.
	MetricSmartSpareThreshold = "smart_available_spare_threshold"
	// MetricSmartSelfTestOK is 1 when the newest self-test passed and 0 when it failed.
	MetricSmartSelfTestOK = "smart_self_test_ok"
	// MetricSmartErrorLogCount is the ATA summary error log count.
	MetricSmartErrorLogCount = "smart_error_log_count"

	// MetricProbeFail is 0 when a service or host poll succeeded and 1 when
	// it failed. Ping keeps using MetricPingUnreachable for the same role.
	MetricProbeFail = "probe_fail"
	// MetricSSHOK is 1 when the last SSH collector poll succeeded and 0
	// when it failed. Labels are target.
	MetricSSHOK = "ssh_ok"
	// MetricSSHBannerOK is 1 when the SSH banner liveness check saw a
	// banner starting with SSH- and 0 otherwise. Labels are target.
	MetricSSHBannerOK = "ssh_banner_ok"
	// MetricSMARTCollectOK is 1 when the last SMART collector poll
	// succeeded and 0 when it failed. Labels are target. A skipped poll
	// inside the SMART interval writes no sample.
	MetricSMARTCollectOK = "smart_ok"
	// MetricTargetIP records the address the last check used. The value is
	// unused. The ip label is the address.
	MetricTargetIP = "target_ip"

	// MetricDNSLookup is a DNS check's resolution time, in milliseconds.
	MetricDNSLookup = "dns_lookup_ms"
	// MetricDNSOK is 1 when the lookup returned the expected answer and 0
	// otherwise.
	MetricDNSOK = "dns_ok"

	// MetricHTTPTotal is the HTTP check's total time, in milliseconds.
	MetricHTTPTotal = "http_total_ms"
	// MetricHTTPDNS is the DNS portion from net/http/httptrace, in milliseconds.
	MetricHTTPDNS = "http_dns_ms"
	// MetricHTTPConnect is the connect portion, in milliseconds.
	MetricHTTPConnect = "http_connect_ms"
	// MetricHTTPTLS is the TLS handshake portion, in milliseconds.
	MetricHTTPTLS = "http_tls_ms"
	// MetricHTTPTTFB is the time to the first response byte, in milliseconds.
	MetricHTTPTTFB = "http_ttfb_ms"
	// MetricHTTPStatus is the HTTP status code, or 0 when there was no response.
	MetricHTTPStatus = "http_status_code"
	// MetricHTTPOK is 1 when the check passed and 0 when it failed.
	MetricHTTPOK = "http_ok"
	// MetricHTTPCertDays is days of leaf-certificate life remaining.
	// A negative value means the certificate has expired.
	MetricHTTPCertDays = "http_cert_days"
	// MetricHTTPCertValid is 1 when the leaf certificate's not-before and
	// not-after window contains the sample time.
	MetricHTTPCertValid = "http_cert_valid"

	// MetricHostCPU is host CPU busy time since the previous read, in percent.
	MetricHostCPU = "host_cpu_percent"
	// MetricHostLoad1 is the 1-minute load average.
	MetricHostLoad1 = "host_load1"
	// MetricHostLoad5 is the 5-minute load average.
	MetricHostLoad5 = "host_load5"
	// MetricHostLoad15 is the 15-minute load average.
	MetricHostLoad15 = "host_load15"
	// MetricHostMemTotal is MemTotal, in bytes.
	MetricHostMemTotal = "host_mem_total_bytes"
	// MetricHostMemAvailable is MemAvailable, in bytes.
	MetricHostMemAvailable = "host_mem_available_bytes"
	// MetricHostMemUsed is total minus available, in bytes.
	MetricHostMemUsed = "host_mem_used_bytes"
	// MetricHostMemPercent is used memory, in percent of total.
	MetricHostMemPercent = "host_mem_used_percent"
	// MetricHostDiskTotal is the filesystem size, in bytes.
	MetricHostDiskTotal = "host_disk_total_bytes"
	// MetricHostDiskUsed is total minus free, in bytes.
	MetricHostDiskUsed = "host_disk_used_bytes"
	// MetricHostDiskAvail is space available to non-root, in bytes.
	MetricHostDiskAvail = "host_disk_avail_bytes"
	// MetricHostDiskPercent is used space, in percent of total.
	MetricHostDiskPercent = "host_disk_used_percent"
	// MetricHostNetIn is received bytes per second since the previous read.
	MetricHostNetIn = "host_net_in_bytes_per_second"
	// MetricHostNetOut is transmitted bytes per second since the previous read.
	MetricHostNetOut = "host_net_out_bytes_per_second"
	// MetricHostTemp is a thermal zone temperature, in celsius.
	MetricHostTemp = "host_temp_celsius"

	// Starlink dish metrics. Firmware is recorded on the info blob, not as a
	// series label, so a software update does not create a new series.
	MetricStarlinkPopPingLatencyMs      = "starlink_pop_ping_latency_ms"
	MetricStarlinkPopPingDropRate       = "starlink_pop_ping_drop_rate"
	MetricStarlinkDownlinkBps           = "starlink_downlink_bps"
	MetricStarlinkUplinkBps             = "starlink_uplink_bps"
	MetricStarlinkUptimeS               = "starlink_uptime_s"
	MetricStarlinkFractionObstructed    = "starlink_fraction_obstructed"
	MetricStarlinkCurrentlyObstructed   = "starlink_currently_obstructed"
	MetricStarlinkObstructionValidS     = "starlink_obstruction_valid_s"
	MetricStarlinkObstructionDurationS  = "starlink_obstruction_duration_s"
	MetricStarlinkObstructionIntervalS  = "starlink_obstruction_interval_s"
	MetricStarlinkBoresightAzimuthDeg   = "starlink_boresight_azimuth_deg"
	MetricStarlinkBoresightElevationDeg = "starlink_boresight_elevation_deg"
	MetricStarlinkTiltAngleDeg          = "starlink_tilt_angle_deg"
	MetricStarlinkGPSValid              = "starlink_gps_valid"
	MetricStarlinkGPSSats               = "starlink_gps_sats"
	MetricStarlinkInhibitGPS            = "starlink_inhibit_gps"
	MetricStarlinkEthSpeedMbps          = "starlink_eth_speed_mbps"
	MetricStarlinkSNRAboveNoiseFloor    = "starlink_snr_above_noise_floor"
	MetricStarlinkSNRPersistentlyLow    = "starlink_snr_persistently_low"
	MetricStarlinkSoftwareUpdateState   = "starlink_software_update_state"
	MetricStarlinkRebootReady           = "starlink_reboot_ready"
	MetricStarlinkPowerIn               = "starlink_power_in"
	MetricStarlinkAlert                 = "starlink_alert"
	MetricStarlinkState                 = "starlink_state"
)

// Label is one name/value pair on a series.
type Label struct {
	Name  string
	Value string
}

// Series identifies a time series by its metric name and labels.
// The store assigns an id from the canonical labels. Name is the metric
// name and is not itself a label.
type Series struct {
	Name   string
	Labels []Label
}

// CanonicalLabels returns a copy of the labels sorted by name, then value.
// Order in Series.Labels is not significant.
func (s Series) CanonicalLabels() []Label {
	out := append([]Label(nil), s.Labels...)
	sort.Slice(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].Value < out[j].Value
	})
	return out
}

// SameSeries reports whether a and b are the same metric with the same
// labels. Label order does not matter.
func SameSeries(a, b Series) bool {
	if a.Name != b.Name || len(a.Labels) != len(b.Labels) {
		return false
	}
	aa := a.CanonicalLabels()
	bb := b.CanonicalLabels()
	for i := range aa {
		if aa[i] != bb[i] {
			return false
		}
	}
	return true
}

// Sample is one observation of a series.
type Sample struct {
	Series Series
	Time   time.Time
	Value  float64
}

// LogEvent is one stored syslog message (requirement 12.1).
// Facility and Severity are the numeric syslog codes.
type LogEvent struct {
	Time     time.Time
	Host     string
	Facility int
	Severity int
	Message  string
}

// VarBind is one SNMP variable binding.
// OID is the numeric OID as received. Value is the textual form.
type VarBind struct {
	OID   string
	Value string
}

// TrapEvent is one stored SNMP trap (requirement 12.2).
// OID is numeric. Name is set when the OID is one of the five standard
// traps; otherwise it is empty.
type TrapEvent struct {
	Time     time.Time
	Source   string
	OID      string
	Name     string
	VarBinds []VarBind
}

// State is the state of an alert. A recovery uses the same Alert type
// with StateRecovered (requirement 11.1).
type State string

const (
	// StateWarn is the warn threshold (requirement 8.11).
	StateWarn State = "warn"
	// StateCritical is the critical threshold or a down target.
	StateCritical State = "critical"
	// StateRecovered clears an alert when the sample is back inside the
	// warn bound.
	StateRecovered State = "recovered"
)

// Alert is an alert or a recovery passed to a notifier and stored for the
// home page.
type Alert struct {
	Time    time.Time
	Target  string
	Name    string
	State   State
	Message string
}

// Outage is one down interval for a target (requirement 10.4).
// End is zero while the outage is open.
type Outage struct {
	Target string
	Start  time.Time
	End    time.Time
}

// TargetMeta is mutable metadata for one IP-keyed target.
//
// The display name lives off the series label set, so a rename updates
// this row and leaves historical series ids unchanged. IP is the
// canonical target key.
type TargetMeta struct {
	IP   string
	Name string
}

// LinkTarget is the outage target for one interface on a device.
// linkDown and linkUp use it so an interface outage does not replace the
// device's own up/down row. A canonical IP never contains '/', so an
// interface key cannot collide with a device key. The Pebble outage key
// stores the device and the interface as two length-prefixed fields.
func LinkTarget(device, iface string) string {
	return device + "/" + iface
}

const (
	// IfaceUp is a fresh snmp_ok of 1 and no open link outage.
	IfaceUp = "up"
	// IfaceDown is an open link outage while SNMP is not currently failing.
	IfaceDown = "down"
	// IfaceNoData is a missing or stale snmp_ok and no open link outage.
	IfaceNoData = "no data"
	// IfaceNotAnswering is a fresh snmp_ok of 0. An open link outage is
	// not shown as confirmed current while SNMP is failing.
	IfaceNotAnswering = "not answering"
)

// InterfaceState is the shared interface display rule.
// A fresh snmp_ok of 0 is "not answering", even when a link outage is
// still open: traps open and close those outages, and a failed poll
// cannot confirm the link is still down. Otherwise an open outage is
// down, a fresh snmp_ok of 1 is up, and a stale or missing result is
// no data. Old octet or error samples are not evidence of up.
func InterfaceState(openOutage, fresh bool, snmpOK float64) string {
	if fresh && snmpOK < 1 {
		return IfaceNotAnswering
	}
	if openOutage {
		return IfaceDown
	}
	if fresh {
		return IfaceUp
	}
	return IfaceNoData
}

// SplitLinkTarget splits a LinkTarget into the device and the interface.
// ok is false when target is a device key rather than an interface key.
func SplitLinkTarget(target string) (device, iface string, ok bool) {
	device, iface, found := strings.Cut(target, "/")
	if !found || device == "" || iface == "" {
		return target, "", false
	}
	return device, iface, true
}

// checkTargetSep separates a canonical IP from a check identity in an
// outage or alert target. It cannot appear in a canonical IP, a check
// name, or a URL host, so a check key cannot collide with a device or
// interface key.
const checkTargetSep = "\x1e"

// CheckTarget is the outage and alert identity of one DNS or HTTP check
// on a device. Device outages stay on the canonical IP. Interface
// outages use LinkTarget. A check outage uses this key so two checks on
// one IP do not share up/down state.
func CheckTarget(device, check string) string {
	return device + checkTargetSep + check
}

// SplitCheckTarget splits a CheckTarget into the device and the check
// identity. ok is false when target is not a check key.
func SplitCheckTarget(target string) (device, check string, ok bool) {
	device, check, found := strings.Cut(target, checkTargetSep)
	if !found || device == "" || check == "" {
		return target, "", false
	}
	return device, check, true
}

// DisplayTarget is the user-visible form of an outage or alert target.
// A check key is shown as the IP and the check name. Other keys are
// returned unchanged.
func DisplayTarget(target string) string {
	device, check, ok := SplitCheckTarget(target)
	if !ok {
		return target
	}
	return device + " " + check
}

// CheckOutageField is the second outage-key field for one check.
// Device outages use an empty field. Interface outages use the
// interface name. Check outages use this prefix so a check identity
// that contains '/' cannot be read as an interface.
func CheckOutageField(check string) string {
	return checkTargetSep + check
}

// Duration is the time from Start to End. An open outage, or an outage
// whose end is before its start, has duration 0. Callers that need the
// length of an open outage subtract Start from their own clock.
func (o Outage) Duration() time.Duration {
	if o.Start.IsZero() || o.End.IsZero() || o.End.Before(o.Start) {
		return 0
	}
	return o.End.Sub(o.Start)
}
