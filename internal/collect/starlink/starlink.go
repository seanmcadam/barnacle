// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

// Package starlink collects read-only statistics from a Starlink dish
// over SpaceX.API.Device.Device/Handle.
//
// The client never sends reboot, stow, unstow, power-save, or set-config
// requests. Missing or deprecated fields are treated as zero. Location
// permission errors are recorded as disabled, not as a collector failure.
// Firmware is stored on the device-info blob with each poll.
//
// Field numbers live in proto/spacex/api/device/device.proto. Refresh them
// against a live dish with grpcurl server reflection; see docs/starlink.md.
package starlink

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/seanmcadam/barnacle/internal/clock"
	"github.com/seanmcadam/barnacle/internal/collect"
	"github.com/seanmcadam/barnacle/internal/collect/starlink/devicepb"
	"github.com/seanmcadam/barnacle/internal/config"
	"github.com/seanmcadam/barnacle/internal/model"
)

const defaultTimeout = 5 * time.Second

// Options configures a Collector. Empty Address uses 192.168.100.1:9200.
// Empty SourceIP leaves the local address unbound.
type Options struct {
	Name            string
	Address         string
	SourceIP        string
	Timeout         time.Duration
	StatusInterval  time.Duration
	HistoryInterval time.Duration
	MapInterval     time.Duration
	Clock           clock.Clock
}

// Collector polls one dish.
type Collector struct {
	name            string
	identity        string
	address         string
	sourceIP        string
	timeout         time.Duration
	statusInterval  time.Duration
	historyInterval time.Duration
	mapInterval     time.Duration
	clock           clock.Clock

	lastStatus  time.Time
	lastHistory time.Time
	lastMap     time.Time
	historyCur  uint64
	firmware    string
	alerts      map[string]bool
}

var _ collect.Collector = (*Collector)(nil)

// Info is the JSON stored under model.BlobStarlinkInfo.
type Info struct {
	ID              string  `json:"id"`
	HardwareVersion string  `json:"hardwareVersion"`
	SoftwareVersion string  `json:"softwareVersion"`
	CountryCode     string  `json:"countryCode"`
	BoardRev        uint32  `json:"boardRev"`
	State           string  `json:"state"`
	Location        string  `json:"location"`
	Latitude        float64 `json:"latitude,omitempty"`
	Longitude       float64 `json:"longitude,omitempty"`
	Altitude        float64 `json:"altitude,omitempty"`
	LocationSource  string  `json:"locationSource,omitempty"`
}

// Map is the JSON stored under model.BlobStarlinkMap.
type Map struct {
	Rows int       `json:"rows"`
	Cols int       `json:"cols"`
	SNR  []float32 `json:"snr"`
}

// Outage is one dish-reported outage stored under model.BlobStarlinkOutages.
type Outage struct {
	Cause    string    `json:"cause"`
	Start    time.Time `json:"start"`
	Duration string    `json:"duration"`
}

// New returns a collector. Name is required.
func New(opt Options) (*Collector, error) {
	if opt.Name == "" {
		return nil, errors.New("starlink: name is required")
	}
	addr := opt.Address
	if addr == "" {
		addr = config.DefaultStarlinkAddress
	}
	timeout := opt.Timeout
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	statusEvery := opt.StatusInterval
	if statusEvery <= 0 {
		statusEvery = 15 * time.Second
	}
	historyEvery := opt.HistoryInterval
	if historyEvery <= 0 {
		historyEvery = 5 * time.Minute
	}
	mapEvery := opt.MapInterval
	if mapEvery <= 0 {
		mapEvery = time.Hour
	}
	clk := opt.Clock
	if clk == nil {
		clk = clock.Real{}
	}
	return &Collector{
		name: opt.Name, identity: collect.LiteralIdentity(addr), address: addr, sourceIP: opt.SourceIP,
		timeout: timeout, statusInterval: statusEvery,
		historyInterval: historyEvery, mapInterval: mapEvery,
		clock: clk, alerts: map[string]bool{},
	}, nil
}

// Name is the scheduler target name.
func (c *Collector) Name() string { return c.name }

// Identity is the canonical IP of the dish address.
func (c *Collector) Identity() string { return c.identity }

// Address is the dial target after the default is applied.
func (c *Collector) Address() string { return c.address }

// Collect polls get_status every StatusInterval, get_history every
// HistoryInterval, and dish_get_obstruction_map every MapInterval.
// Device info and location ride with status. A cancelled context is
// returned as an error so the scheduler does not store a partial poll.
func (c *Collector) Collect(ctx context.Context) (collect.Result, error) {
	if err := ctx.Err(); err != nil {
		return collect.Result{}, err
	}
	if id, err := collect.ResolveIdentity(ctx, c.address, nil); err != nil {
		if ctx.Err() != nil {
			return collect.Result{}, ctx.Err()
		}
		return failResult(c.identity, c.clock.Now(), err), nil
	} else {
		c.identity = id
	}
	now := c.clock.Now()
	needStatus := c.lastStatus.IsZero() || now.Sub(c.lastStatus) >= c.statusInterval
	needHistory := c.lastHistory.IsZero() || now.Sub(c.lastHistory) >= c.historyInterval
	needMap := c.lastMap.IsZero() || now.Sub(c.lastMap) >= c.mapInterval
	if !needStatus && !needHistory && !needMap {
		return collect.Result{Success: true}, nil
	}

	dialCtx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	conn, err := dialDish(dialCtx, c.address, c.sourceIP)
	if err != nil {
		if ctx.Err() != nil {
			return collect.Result{}, ctx.Err()
		}
		return failResult(c.identity, now, err), nil
	}
	defer func() { _ = conn.Close() }()
	client := devicepb.NewDeviceClient(conn)

	var out collect.Result
	out.Success = true
	if needStatus {
		samples, alerts, blobs, firmware, err := c.collectStatus(ctx, client, now)
		if err != nil {
			if ctx.Err() != nil {
				return collect.Result{}, ctx.Err()
			}
			return failResult(c.identity, now, err), nil
		}
		c.lastStatus = now
		if firmware != "" {
			c.firmware = firmware
		}
		out.Samples = append(out.Samples, samples...)
		out.Alerts = append(out.Alerts, alerts...)
		out.Blobs = append(out.Blobs, blobs...)
	}
	if needHistory {
		samples, blobs, err := c.collectHistory(ctx, client, now)
		if err != nil {
			if ctx.Err() != nil {
				return collect.Result{}, ctx.Err()
			}
			out.Problem = err
		} else {
			c.lastHistory = now
			out.Samples = append(out.Samples, samples...)
			out.Blobs = append(out.Blobs, blobs...)
		}
	}
	if needMap {
		blob, err := c.collectMap(ctx, client, now)
		if err != nil {
			if ctx.Err() != nil {
				return collect.Result{}, ctx.Err()
			}
			out.Problem = errors.Join(out.Problem, err)
		} else {
			c.lastMap = now
			out.Blobs = append(out.Blobs, blob)
		}
	}
	return out, nil
}

func failResult(name string, now time.Time, err error) collect.Result {
	return collect.Result{
		Success: false,
		Problem: err,
		Samples: []model.Sample{sample(name, model.MetricProbeFail, now, 1)},
	}
}

func (c *Collector) handle(ctx context.Context, client devicepb.DeviceClient, req *devicepb.Request) (*devicepb.Response, error) {
	rpcCtx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	return client.Handle(rpcCtx, req)
}

func (c *Collector) collectStatus(ctx context.Context, client devicepb.DeviceClient, now time.Time) ([]model.Sample, []model.Alert, []model.Blob, string, error) {
	resp, err := c.handle(ctx, client, &devicepb.Request{Request: &devicepb.Request_GetStatus{GetStatus: &devicepb.GetStatusRequest{}}})
	if err != nil {
		return nil, nil, nil, "", err
	}
	st := resp.GetDishGetStatus()
	if st == nil {
		return nil, nil, nil, "", errors.New("starlink: get_status returned no dish status")
	}
	info := Info{}
	if di := st.GetDeviceInfo(); di != nil {
		info.ID = di.GetId()
		info.HardwareVersion = di.GetHardwareVersion()
		info.SoftwareVersion = di.GetSoftwareVersion()
		info.CountryCode = di.GetCountryCode()
		info.BoardRev = di.GetBoardRev()
	}
	info.State = dishState(st)
	info.Location = "disabled"

	samples := []model.Sample{
		sample(c.identity, model.MetricProbeFail, now, 0),
		sample(c.identity, model.MetricStarlinkPopPingLatencyMs, now, float64(st.GetPopPingLatencyMs())),
		sample(c.identity, model.MetricStarlinkPopPingDropRate, now, float64(st.GetPopPingDropRate())),
		sample(c.identity, model.MetricStarlinkDownlinkBps, now, float64(st.GetDownlinkThroughputBps())),
		sample(c.identity, model.MetricStarlinkUplinkBps, now, float64(st.GetUplinkThroughputBps())),
		sample(c.identity, model.MetricStarlinkState, now, float64(st.GetState())),
		sample(c.identity, model.MetricStarlinkSoftwareUpdateState, now, float64(st.GetSoftwareUpdateState())),
		sample(c.identity, model.MetricStarlinkRebootReady, now, bool01(st.GetSwupdateRebootReady())),
		sample(c.identity, model.MetricStarlinkEthSpeedMbps, now, float64(st.GetEthSpeedMbps())),
		sample(c.identity, model.MetricStarlinkSNRAboveNoiseFloor, now, bool01(st.GetIsSnrAboveNoiseFloor())),
		sample(c.identity, model.MetricStarlinkSNRPersistentlyLow, now, bool01(st.GetIsSnrPersistentlyLow())),
	}
	if ds := st.GetDeviceState(); ds != nil {
		samples = append(samples, sample(c.identity, model.MetricStarlinkUptimeS, now, float64(ds.GetUptimeS())))
	}
	if obs := st.GetObstructionStats(); obs != nil {
		samples = append(samples,
			sample(c.identity, model.MetricStarlinkFractionObstructed, now, float64(obs.GetFractionObstructed())),
			sample(c.identity, model.MetricStarlinkCurrentlyObstructed, now, bool01(obs.GetCurrentlyObstructed())),
			sample(c.identity, model.MetricStarlinkObstructionValidS, now, float64(obs.GetValidS())),
			sample(c.identity, model.MetricStarlinkObstructionDurationS, now, float64(obs.GetAvgProlongedObstructionDurationS())),
			sample(c.identity, model.MetricStarlinkObstructionIntervalS, now, float64(obs.GetAvgProlongedObstructionIntervalS())),
		)
	}
	az, el := st.GetBoresightAzimuthDeg(), st.GetBoresightElevationDeg()
	var tilt float32
	if al := st.GetAlignmentStats(); al != nil {
		if al.GetBoresightAzimuthDeg() != 0 {
			az = al.GetBoresightAzimuthDeg()
		}
		if al.GetBoresightElevationDeg() != 0 {
			el = al.GetBoresightElevationDeg()
		}
		tilt = al.GetTiltAngleDeg()
	}
	samples = append(samples,
		sample(c.identity, model.MetricStarlinkBoresightAzimuthDeg, now, float64(az)),
		sample(c.identity, model.MetricStarlinkBoresightElevationDeg, now, float64(el)),
		sample(c.identity, model.MetricStarlinkTiltAngleDeg, now, float64(tilt)),
	)
	if gps := st.GetGpsStats(); gps != nil {
		samples = append(samples,
			sample(c.identity, model.MetricStarlinkGPSValid, now, bool01(gps.GetGpsValid())),
			sample(c.identity, model.MetricStarlinkGPSSats, now, float64(gps.GetGpsSats())),
			sample(c.identity, model.MetricStarlinkInhibitGPS, now, bool01(gps.GetInhibitGps())),
		)
	}
	if stats := st.GetSoftwareUpdateStats(); stats != nil {
		if st.GetSoftwareUpdateState() == devicepb.SoftwareUpdateState_SOFTWARE_UPDATE_STATE_UNKNOWN {
			samples = append(samples, sample(c.identity, model.MetricStarlinkSoftwareUpdateState, now, float64(stats.GetSoftwareUpdateState())))
		}
		if stats.GetUpdateRequiresReboot() {
			samples = append(samples, sample(c.identity, model.MetricStarlinkRebootReady, now, 1))
		}
	}

	alerts := c.alertTransitions(now, st.GetAlerts())
	for name, on := range alertFlags(st.GetAlerts()) {
		samples = append(samples, labeledSample(c.identity, model.MetricStarlinkAlert, name, now, bool01(on)))
	}

	if extra, err := c.collectDeviceInfo(ctx, client); err == nil && extra != nil {
		if extra.GetId() != "" {
			info.ID = extra.GetId()
		}
		if extra.GetHardwareVersion() != "" {
			info.HardwareVersion = extra.GetHardwareVersion()
		}
		if extra.GetSoftwareVersion() != "" {
			info.SoftwareVersion = extra.GetSoftwareVersion()
		}
		if extra.GetCountryCode() != "" {
			info.CountryCode = extra.GetCountryCode()
		}
		if extra.GetBoardRev() != 0 {
			info.BoardRev = extra.GetBoardRev()
		}
	}

	loc, locState := c.collectLocation(ctx, client)
	info.Location = locState
	if loc != nil && loc.GetLla() != nil {
		info.Latitude = loc.GetLla().GetLat()
		info.Longitude = loc.GetLla().GetLon()
		info.Altitude = loc.GetLla().GetAlt()
		info.LocationSource = loc.GetSource().String()
	}

	data, err := json.Marshal(info)
	if err != nil {
		return nil, nil, nil, "", err
	}
	blobs := []model.Blob{{Target: c.identity, Kind: model.BlobStarlinkInfo, Time: now, Data: data}}
	return samples, alerts, blobs, info.SoftwareVersion, nil
}

func (c *Collector) collectDeviceInfo(ctx context.Context, client devicepb.DeviceClient) (*devicepb.DeviceInfo, error) {
	resp, err := c.handle(ctx, client, &devicepb.Request{Request: &devicepb.Request_GetDeviceInfo{GetDeviceInfo: &devicepb.GetDeviceInfoRequest{}}})
	if err != nil {
		return nil, err
	}
	if resp.GetGetDeviceInfo() == nil {
		return nil, nil
	}
	return resp.GetGetDeviceInfo().GetDeviceInfo(), nil
}

func (c *Collector) collectLocation(ctx context.Context, client devicepb.DeviceClient) (*devicepb.GetLocationResponse, string) {
	resp, err := c.handle(ctx, client, &devicepb.Request{Request: &devicepb.Request_GetLocation{GetLocation: &devicepb.GetLocationRequest{}}})
	if err != nil {
		if isPermissionDenied(err) {
			return nil, "disabled"
		}
		return nil, "disabled"
	}
	if resp.GetStatus() != nil && resp.GetStatus().GetCode() == int32(codes.PermissionDenied) {
		return nil, "disabled"
	}
	loc := resp.GetGetLocation()
	if loc == nil || loc.GetLla() == nil {
		return nil, "disabled"
	}
	return loc, "enabled"
}

func (c *Collector) collectHistory(ctx context.Context, client devicepb.DeviceClient, now time.Time) ([]model.Sample, []model.Blob, error) {
	resp, err := c.handle(ctx, client, &devicepb.Request{Request: &devicepb.Request_GetHistory{GetHistory: &devicepb.GetHistoryRequest{}}})
	if err != nil {
		return nil, nil, err
	}
	h := resp.GetDishGetHistory()
	if h == nil {
		return nil, nil, errors.New("starlink: get_history returned no dish history")
	}
	n := len(h.GetPopPingDropRate())
	start, end, reset := stitchRange(c.historyCur, h.GetCurrent(), n)
	if reset {
		c.historyCur = 0
	}
	var samples []model.Sample
	for i := start; i < end; i++ {
		ts := now.Add(-time.Duration(end-1-i) * time.Second)
		samples = append(samples,
			sample(c.identity, model.MetricStarlinkPopPingDropRate, ts, floatAt(h.GetPopPingDropRate(), i)),
			sample(c.identity, model.MetricStarlinkPopPingLatencyMs, ts, floatAt(h.GetPopPingLatencyMs(), i)),
			sample(c.identity, model.MetricStarlinkDownlinkBps, ts, floatAt(h.GetDownlinkThroughputBps(), i)),
			sample(c.identity, model.MetricStarlinkUplinkBps, ts, floatAt(h.GetUplinkThroughputBps(), i)),
		)
		if i < len(h.GetPowerIn()) {
			samples = append(samples, sample(c.identity, model.MetricStarlinkPowerIn, ts, float64(h.GetPowerIn()[i])))
		}
	}
	c.historyCur = h.GetCurrent()

	outages := make([]Outage, 0, len(h.GetOutages()))
	for _, o := range h.GetOutages() {
		if o == nil {
			continue
		}
		start := time.Unix(0, o.GetStartTimestampNs()).UTC()
		outages = append(outages, Outage{
			Cause:    o.GetCause().String(),
			Start:    start,
			Duration: time.Duration(o.GetDurationNs()).String(),
		})
	}
	data, err := json.Marshal(outages)
	if err != nil {
		return nil, nil, err
	}
	blobs := []model.Blob{{Target: c.identity, Kind: model.BlobStarlinkOutages, Time: now, Data: data}}
	return samples, blobs, nil
}

func (c *Collector) collectMap(ctx context.Context, client devicepb.DeviceClient, now time.Time) (model.Blob, error) {
	resp, err := c.handle(ctx, client, &devicepb.Request{Request: &devicepb.Request_DishGetObstructionMap{DishGetObstructionMap: &devicepb.DishGetObstructionMapRequest{}}})
	if err != nil {
		return model.Blob{}, err
	}
	m := resp.GetDishGetObstructionMap()
	if m == nil {
		return model.Blob{}, errors.New("starlink: obstruction map missing")
	}
	payload := Map{Rows: int(m.GetNumRows()), Cols: int(m.GetNumCols()), SNR: append([]float32(nil), m.GetSnr()...)}
	data, err := json.Marshal(payload)
	if err != nil {
		return model.Blob{}, err
	}
	return model.Blob{Target: c.identity, Kind: model.BlobStarlinkMap, Time: now, Data: data}, nil
}

func (c *Collector) alertTransitions(now time.Time, alerts *devicepb.DishAlerts) []model.Alert {
	flags := alertFlags(alerts)
	var out []model.Alert
	for name, on := range flags {
		prev := c.alerts[name]
		switch {
		case on && !prev:
			out = append(out, model.Alert{Time: now, Target: c.identity, Name: name, State: model.StateWarn, Message: name})
		case !on && prev:
			out = append(out, model.Alert{Time: now, Target: c.identity, Name: name, State: model.StateRecovered, Message: name + " recovered"})
		}
		c.alerts[name] = on
	}
	return out
}

func alertFlags(a *devicepb.DishAlerts) map[string]bool {
	out := map[string]bool{
		"motors_stuck":                  false,
		"thermal_throttle":              false,
		"thermal_shutdown":              false,
		"mast_not_near_vertical":        false,
		"unexpected_location":           false,
		"slow_ethernet_speeds":          false,
		"roaming":                       false,
		"install_pending":               false,
		"power_supply_thermal_throttle": false,
		"is_heating":                    false,
	}
	if a == nil {
		return out
	}
	out["motors_stuck"] = a.GetMotorsStuck()
	out["thermal_throttle"] = a.GetThermalThrottle()
	out["thermal_shutdown"] = a.GetThermalShutdown()
	out["mast_not_near_vertical"] = a.GetMastNotNearVertical()
	out["unexpected_location"] = a.GetUnexpectedLocation()
	out["slow_ethernet_speeds"] = a.GetSlowEthernetSpeeds()
	out["roaming"] = a.GetRoaming()
	out["install_pending"] = a.GetInstallPending()
	out["power_supply_thermal_throttle"] = a.GetPowerSupplyThermalThrottle()
	out["is_heating"] = a.GetIsHeating()
	return out
}

func dishState(st *devicepb.DishGetStatusResponse) string {
	if st.GetState() != devicepb.DishState_UNKNOWN {
		return st.GetState().String()
	}
	if o := st.GetOutage(); o != nil && o.GetCause() != devicepb.DishOutage_UNKNOWN {
		return o.GetCause().String()
	}
	if st.GetOutage() == nil {
		return "CONNECTED"
	}
	return st.GetState().String()
}

func isPermissionDenied(err error) bool {
	if err == nil {
		return false
	}
	if status.Code(err) == codes.PermissionDenied {
		return true
	}
	return false
}

func sample(target, name string, ts time.Time, value float64) model.Sample {
	return labeledSample(target, name, "", ts, value)
}

func labeledSample(target, name, alert string, ts time.Time, value float64) model.Sample {
	labels := []model.Label{{Name: model.LabelTarget, Value: target}}
	if alert != "" {
		labels = append(labels, model.Label{Name: "alert", Value: alert})
	}
	return model.Sample{
		Series: model.Series{Name: name, Labels: labels},
		Time:   ts,
		Value:  value,
	}
}

func bool01(v bool) float64 {
	if v {
		return 1
	}
	return 0
}

func floatAt(vals []float32, i int) float64 {
	if i < 0 || i >= len(vals) {
		return 0
	}
	return float64(vals[i])
}
