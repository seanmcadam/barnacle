// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

// Package collect is the scheduler and the Collector interface.
package collect

import (
	"context"
	"errors"
	"fmt"
	"log"
	"sort"
	"sync"
	"time"

	"github.com/seanmcadam/barnacle/internal/alert"
	"github.com/seanmcadam/barnacle/internal/clock"
	"github.com/seanmcadam/barnacle/internal/model"
	"github.com/seanmcadam/barnacle/internal/notify"
	"github.com/seanmcadam/barnacle/internal/notify/null"
	"github.com/seanmcadam/barnacle/internal/storage"
	"github.com/seanmcadam/barnacle/internal/updown"
)

// Result is one poll of a collector.
// Success is the liveness result passed to up/down. Problem is a probe
// error that is already reflected in the samples, such as a lost burst.
// The scheduler stores Samples either way. A non-nil error from Collect,
// distinct from Problem, means the result must not be stored. That is
// reserved for a cancelled context.
// Alerts are transitions the collector already evaluated, such as a SMART
// counter that increased. The scheduler stores them. It does not write
// them itself from inside the collector.
type Result struct {
	Samples []model.Sample
	Success bool
	Problem error
	Alerts  []model.Alert
	Blobs   []model.Blob
}

// Collector polls one target.
// Name is the config name: scheduler uniqueness, policy lookup, and logs.
// Identity is the canonical IP written to series, outages, and
// target-scoped alerts. An empty Identity falls back to Name.
type Collector interface {
	Name() string
	Identity() string
	Collect(ctx context.Context) (Result, error)
}

// Metric is one threshold evaluated against a stored sample series.
// Labels, when set, must all be present on the sample. An empty Labels
// matches the series name alone, which is how a single-series collector
// such as ping is selected.
type Metric struct {
	Series    string
	Labels    []model.Label
	Name      string
	Threshold alert.Threshold
}

// Policy is the up/down and threshold configuration for one target.
// DownAfter is N and UpAfter is M. A zero value is treated as 1 by the
// state machine.
// Parent is the collector name of the upstream device that must be up
// before this collector is checked. Empty means no upstream. While any
// ancestor's status is Down, Poll does not call Collect: no sample,
// alert, or outage is written, and this target's streak stays as it
// was. When the ancestor is up again, the same poll checks this target
// from that streak.
type Policy struct {
	DownAfter int
	UpAfter   int
	Metrics   []Metric
	Parent    string
}

// Options configures a Scheduler. A nil Notifier is the null notifier.
// A nil Clock is the host clock. Interval is how long Run waits between
// polls. Poll itself does not wait.
type Options struct {
	Store      storage.Store
	Notifier   notify.Notifier
	Clock      clock.Clock
	Interval   time.Duration
	Collectors []Collector
	Policies   map[string]Policy
	Log        *log.Logger
}

// Scheduler writes collector results, alerts, and outages.
// Run and Poll must not be called concurrently.
type Scheduler struct {
	store      storage.Store
	notifier   notify.Notifier
	clock      clock.Clock
	interval   time.Duration
	collectors []Collector
	policies   map[string]Policy
	log        *log.Logger

	mu          sync.Mutex
	loaded      bool
	stateLoaded map[string]struct{}
	loadedKeys  map[string]string
	retiredKeys []string
	running     map[string]struct{}
	states      map[string]updown.State
	levels      map[levelKey]alert.Level
}

type levelKey struct {
	target string
	name   string
}

// New returns a scheduler. Store is required. Interval must be positive.
// Duplicate or empty collector names are rejected.
func New(opt Options) (*Scheduler, error) {
	if opt.Store == nil {
		return nil, errStore
	}
	if opt.Interval <= 0 {
		return nil, errInterval
	}
	clk := opt.Clock
	if clk == nil {
		clk = clock.Real{}
	}
	n := opt.Notifier
	if n == nil {
		n = null.Notifier{}
	}
	cols, policies, err := prepareCollectors(opt.Collectors, opt.Policies)
	if err != nil {
		return nil, err
	}
	return &Scheduler{
		store:       opt.Store,
		notifier:    n,
		clock:       clk,
		interval:    opt.Interval,
		collectors:  cols,
		policies:    policies,
		log:         opt.Log,
		running:     make(map[string]struct{}),
		stateLoaded: make(map[string]struct{}, len(cols)),
		loadedKeys:  make(map[string]string, len(cols)),
		states:      make(map[string]updown.State, len(cols)),
		levels:      make(map[levelKey]alert.Level),
	}, nil
}

func prepareCollectors(in []Collector, policies map[string]Policy) ([]Collector, map[string]Policy, error) {
	seen := make(map[string]struct{}, len(in))
	cols := make([]Collector, 0, len(in))
	for _, c := range in {
		if c == nil || c.Name() == "" {
			return nil, nil, errName
		}
		if _, ok := seen[c.Name()]; ok {
			return nil, nil, errName
		}
		seen[c.Name()] = struct{}{}
		cols = append(cols, c)
	}
	out := make(map[string]Policy, len(policies))
	for name, policy := range policies {
		metrics := make([]Metric, len(policy.Metrics))
		for i, metric := range policy.Metrics {
			metric.Labels = append([]model.Label(nil), metric.Labels...)
			metrics[i] = metric
		}
		policy.Metrics = metrics
		out[name] = policy
	}
	return cols, out, nil
}

// Replace swaps the collectors, policies, notifier, and interval.
// The next Poll uses the new set, so a device added from the config editor
// is collected without restarting the process. Up/down state is reloaded
// from the store on that poll. Store and clock stay as they were.
func (s *Scheduler) Replace(cols []Collector, policies map[string]Policy, interval time.Duration, n notify.Notifier) error {
	if interval <= 0 {
		return errInterval
	}
	prepared, pol, err := prepareCollectors(cols, policies)
	if err != nil {
		return err
	}
	if n == nil {
		n = null.Notifier{}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.collectors = prepared
	s.policies = pol
	s.interval = interval
	s.notifier = n
	s.loaded = false
	s.stateLoaded = make(map[string]struct{}, len(prepared))
	// Keep the last store key for names that remain so the next poll can
	// adopt a new identity or address and close the previous key.
	kept := make(map[string]string, len(prepared))
	live := make(map[string]struct{}, len(prepared))
	for _, c := range prepared {
		live[StoreKey(c)] = struct{}{}
		if key, ok := s.loadedKeys[c.Name()]; ok {
			kept[c.Name()] = key
		}
	}
	for name, key := range s.loadedKeys {
		if _, still := kept[name]; still {
			continue
		}
		if _, used := live[key]; used {
			continue
		}
		s.retiredKeys = append(s.retiredKeys, key)
	}
	s.loadedKeys = kept
	return nil
}

// Run polls immediately and then once per interval until ctx is cancelled.
// A poll error is logged. The alert from that poll, if it was stored
// before the error, stays stored. The wait is read after each poll so
// Replace can change the interval.
func (s *Scheduler) Run(ctx context.Context) error {
	for {
		if err := s.Poll(ctx); err != nil && ctx.Err() == nil {
			s.logf("poll: %v", err)
		}
		s.mu.Lock()
		wait := s.interval
		s.mu.Unlock()
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			StopTimer(timer)
			return nil
		case <-timer.C:
		}
	}
}

// StopTimer stops timer and drains a tick that already fired.
func StopTimer(timer *time.Timer) {
	if !timer.Stop() {
		select {
		case <-timer.C:
		default:
		}
	}
}

// Poll runs every collector once.
// The wait budget does not cancel Collect; shutdown does, through the
// parent context.
func (s *Scheduler) Poll(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	err := s.load(ctx)
	if err == nil {
		err = s.ensureStates(ctx)
	}
	var retired []model.Alert
	n := s.notifier
	if err == nil {
		retired, err = s.closeRetired(ctx, s.clock.Now())
	}
	cols := append([]Collector(nil), s.collectors...)
	parents := s.parentSnapshot()
	names := collectorNames(cols)
	budget := s.interval
	var gated map[string]struct{}
	if err == nil {
		gated = s.gated(cols, parents, names)
	}
	s.mu.Unlock()
	s.notify(ctx, n, retired)
	if err != nil {
		return err
	}
	wave := make([]Collector, 0, len(cols))
	pending := make(map[string]Collector)
	for _, c := range cols {
		if _, held := gated[c.Name()]; held {
			pending[c.Name()] = c
			continue
		}
		wave = append(wave, c)
	}
	errs := s.runWave(ctx, wave, budget)
	if ctx.Err() != nil {
		return errors.Join(errs...)
	}
	// Parents that were down at the start may have recovered in this
	// poll. Release their downstream devices one generation at a time
	// so a middle device that is still down keeps its own children held.
	for len(pending) > 0 {
		s.mu.Lock()
		ready := make([]Collector, 0)
		for name, c := range pending {
			if s.canRelease(name, parents, names, pending) {
				ready = append(ready, c)
			}
		}
		s.mu.Unlock()
		if len(ready) == 0 {
			break
		}
		for _, c := range ready {
			delete(pending, c.Name())
		}
		errs = append(errs, s.runWave(ctx, ready, budget)...)
		if ctx.Err() != nil {
			return errors.Join(errs...)
		}
	}
	for name := range pending {
		s.logf("collect %s: skipped, upstream down", name)
	}
	return errors.Join(errs...)
}

func collectorNames(cols []Collector) map[string]struct{} {
	names := make(map[string]struct{}, len(cols))
	for _, c := range cols {
		names[c.Name()] = struct{}{}
	}
	return names
}

// parentSnapshot copies the upstream name of each collector. The caller
// holds s.mu. An empty parent is omitted.
func (s *Scheduler) parentSnapshot() map[string]string {
	out := make(map[string]string)
	for name, policy := range s.policies {
		if policy.Parent != "" {
			out[name] = policy.Parent
		}
	}
	return out
}

// ensureStates loads up/down for every collector that this process has
// not loaded yet. The caller holds s.mu. An open outage is Down, so a
// restart still skips devices behind a gateway that is already down.
func (s *Scheduler) ensureStates(ctx context.Context) error {
	for _, c := range s.collectors {
		if _, ok := s.stateLoaded[c.Name()]; ok {
			continue
		}
		key := StoreKey(c)
		state, err := s.readState(ctx, key)
		if err != nil {
			return err
		}
		s.states[c.Name()] = state
		s.stateLoaded[c.Name()] = struct{}{}
		if _, ok := s.loadedKeys[c.Name()]; !ok {
			s.loadedKeys[c.Name()] = key
		}
	}
	return nil
}

// gated is the set of collectors that must not start until an ancestor
// recovers. The caller holds s.mu.
func (s *Scheduler) gated(cols []Collector, parents map[string]string, names map[string]struct{}) map[string]struct{} {
	out := map[string]struct{}{}
	for _, c := range cols {
		if s.ancestorDown(c.Name(), parents, names) {
			out[c.Name()] = struct{}{}
		}
	}
	return out
}

// ancestorDown reports whether name is behind a down device, a missing
// upstream, or a cycle. The device itself being down does not gate it;
// that device is still polled so it can recover.
func (s *Scheduler) ancestorDown(name string, parents map[string]string, names map[string]struct{}) bool {
	seen := map[string]struct{}{}
	for {
		parent, ok := parents[name]
		if !ok || parent == "" {
			return false
		}
		if _, loop := seen[parent]; loop {
			return true
		}
		seen[parent] = struct{}{}
		if _, known := names[parent]; !known {
			return true
		}
		if s.states[parent].Status == updown.StatusDown {
			return true
		}
		name = parent
	}
}

// canRelease reports whether a device held at the start of the poll may
// run now. A parent that is still held, a down ancestor, a missing
// upstream, or a cycle keeps it held. The caller holds s.mu.
func (s *Scheduler) canRelease(name string, parents map[string]string, names map[string]struct{}, pending map[string]Collector) bool {
	seen := map[string]struct{}{name: {}}
	cur := name
	for {
		parent := parents[cur]
		if parent == "" {
			return true
		}
		if _, loop := seen[parent]; loop {
			return false
		}
		seen[parent] = struct{}{}
		if _, waiting := pending[parent]; waiting {
			return false
		}
		if _, known := names[parent]; !known {
			return false
		}
		if s.states[parent].Status == updown.StatusDown {
			return false
		}
		cur = parent
	}
}

func (s *Scheduler) runWave(ctx context.Context, cols []Collector, budget time.Duration) []error {
	var (
		wg   sync.WaitGroup
		mu   sync.Mutex
		errs []error
	)
	for _, c := range cols {
		if err := ctx.Err(); err != nil {
			mu.Lock()
			errs = append(errs, err)
			mu.Unlock()
			break
		}
		wg.Add(1)
		go func(c Collector) {
			defer wg.Done()
			if err := s.runCollector(ctx, c, budget); err != nil {
				mu.Lock()
				errs = append(errs, err)
				mu.Unlock()
			}
		}(c)
	}
	wg.Wait()
	return errs
}

// runCollector runs one collector. The parent context is the shutdown
// signal. budget is how long this poll waits. Collect is not cancelled
// when the budget ends: a slow probe can still store its result, and a
// wedged one stays in flight so the next poll does not start a second copy.
func (s *Scheduler) runCollector(ctx context.Context, c Collector, budget time.Duration) error {
	if !s.claim(c.Name()) {
		s.logf("collect %s: previous poll still running", c.Name())
		return nil
	}
	done := make(chan error, 1)
	go func() {
		err := s.pollOne(ctx, c)
		// finish before the send so a poll that observes completion can
		// start this collector again without overlapping Collect.
		s.finish(c.Name())
		done <- err
	}()
	timer := time.NewTimer(budget)
	defer StopTimer(timer)
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		select {
		case err := <-done:
			return err
		default:
			return ctx.Err()
		}
	case <-timer.C:
		select {
		case err := <-done:
			return err
		default:
			return fmt.Errorf("collect %s: timed out after %s: %w", c.Name(), budget, context.DeadlineExceeded)
		}
	}
}

// claim reports whether this poll may start name. The caller must finish
// the name, including when Collect never returns.
func (s *Scheduler) claim(name string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.running[name]; ok {
		return false
	}
	s.running[name] = struct{}{}
	return true
}

func (s *Scheduler) finish(name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.running, name)
}

func (s *Scheduler) pollOne(ctx context.Context, c Collector) error {
	res, err := c.Collect(ctx)
	if err != nil {
		return err
	}
	if res.Problem != nil {
		s.logf("collect %s: %v", c.Name(), res.Problem)
	}
	if len(res.Samples) > 0 {
		if err := s.store.AppendSamples(ctx, res.Samples); err != nil {
			return err
		}
	}
	for _, blob := range res.Blobs {
		if err := s.store.PutBlob(ctx, blob); err != nil {
			return err
		}
	}
	now := s.clock.Now()
	identity := StoreKey(c)
	adopted, n, adoptErr := s.adoptIdentity(ctx, c.Name(), identity, now)
	if adoptErr != nil {
		s.notify(ctx, n, adopted)
		return adoptErr
	}
	if ip, err := model.CanonicalIP(identity); err == nil {
		if err := s.store.PutTargetMeta(ctx, model.TargetMeta{IP: ip, Name: c.Name()}); err != nil {
			s.notify(ctx, n, adopted)
			return err
		}
	}
	alerts, n, err := s.record(ctx, c.Name(), identity, res, now)
	s.notify(ctx, n, append(adopted, alerts...))
	return err
}

// record updates levels and stores alerts and outages for one poll.
// Notify runs after record returns.
func (s *Scheduler) record(ctx context.Context, name, identity string, res Result, now time.Time) ([]model.Alert, notify.Notifier, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := s.notifier
	var alerts []model.Alert
	for _, al := range res.Alerts {
		if err := s.emit(ctx, al); err != nil {
			return alerts, n, err
		}
		alerts = append(alerts, al)
	}
	if err := s.load(ctx); err != nil {
		return alerts, n, err
	}
	if _, ok := s.stateLoaded[name]; !ok {
		state, err := s.readState(ctx, identity)
		if err != nil {
			return alerts, n, err
		}
		s.states[name] = state
		s.stateLoaded[name] = struct{}{}
	}
	more, err := s.evaluate(ctx, name, identity, res.Samples)
	alerts = append(alerts, more...)
	if err != nil {
		return alerts, n, err
	}
	policy := s.policies[name]
	step := updown.Step(s.states[name], res.Success, now, policy.DownAfter, policy.UpAfter, identity)
	if step.Outage != nil {
		if err := s.store.PutOutage(ctx, *step.Outage); err != nil {
			return alerts, n, err
		}
		if step.Outage.End.IsZero() {
			s.logf("outage open target=%s start=%s", model.DisplayTarget(step.Outage.Target), step.Outage.Start.UTC().Format(time.RFC3339Nano))
		} else {
			s.logf("outage close target=%s start=%s end=%s duration=%s",
				model.DisplayTarget(step.Outage.Target), step.Outage.Start.UTC().Format(time.RFC3339Nano),
				step.Outage.End.UTC().Format(time.RFC3339Nano), step.Outage.Duration())
		}
	}
	s.states[name] = step.State
	if step.Alert != nil {
		if err := s.emit(ctx, *step.Alert); err != nil {
			return alerts, n, err
		}
		alerts = append(alerts, *step.Alert)
	}
	return alerts, n, nil
}

func (s *Scheduler) evaluate(ctx context.Context, name, identity string, samples []model.Sample) ([]model.Alert, error) {
	var alerts []model.Alert
	for _, metric := range s.policies[name].Metrics {
		sample, ok := latest(samples, metric)
		if !ok {
			continue
		}
		key := levelKey{target: identity, name: metric.Name}
		next, al := alert.Evaluate(s.levels[key], sample.Value, metric.Threshold, sample.Time, identity, metric.Name)
		if al == nil {
			s.levels[key] = next
			continue
		}
		if err := s.emit(ctx, *al); err != nil {
			return alerts, err
		}
		s.levels[key] = next
		alerts = append(alerts, *al)
	}
	return alerts, nil
}

func latest(samples []model.Sample, metric Metric) (model.Sample, bool) {
	var found model.Sample
	ok := false
	for _, sample := range samples {
		if sample.Series.Name != metric.Series || !hasLabels(sample.Series.Labels, metric.Labels) {
			continue
		}
		found = sample
		ok = true
	}
	return found, ok
}

func hasLabels(have, want []model.Label) bool {
	for _, w := range want {
		matched := false
		for _, h := range have {
			if h.Name == w.Name && h.Value == w.Value {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	return true
}

// Alert stores alert and then notifies. Notify runs after the scheduler
// lock is released. A notifier error is logged and the stored alert stays.
// Receivers call this for rule matches.
func (s *Scheduler) Alert(ctx context.Context, al model.Alert) error {
	s.mu.Lock()
	err := s.emit(ctx, al)
	n := s.notifier
	s.mu.Unlock()
	if err != nil {
		return err
	}
	s.notify(ctx, n, []model.Alert{al})
	return nil
}

// ApplyLink feeds one linkDown or linkUp into the up/down machine.
// A trap is an edge, so one linkDown marks the interface down and one
// linkUp marks it up. The outage target is the device/interface name the
// caller passes. ApplyLink reads the open outage so a restart keeps Down.
func (s *Scheduler) ApplyLink(ctx context.Context, target string, up bool, at time.Time) error {
	if target == "" {
		return errors.New("collect: empty link target")
	}
	alerts, n, err := s.recordLink(ctx, target, up, at)
	s.notify(ctx, n, alerts)
	return err
}

func (s *Scheduler) recordLink(ctx context.Context, target string, up bool, at time.Time) ([]model.Alert, notify.Notifier, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := s.notifier
	if err := s.load(ctx); err != nil {
		return nil, n, err
	}
	state, ok := s.states[target]
	if !ok {
		loaded, err := s.readState(ctx, target)
		if err != nil {
			return nil, n, err
		}
		state = loaded
	}
	step := updown.Step(state, up, at, 1, 1, target)
	if step.Alert != nil {
		if up {
			step.Alert.Message = "link up"
		} else {
			step.Alert.Message = "link down"
		}
	}
	if step.Outage != nil {
		if err := s.store.PutOutage(ctx, *step.Outage); err != nil {
			return nil, n, err
		}
		if step.Outage.End.IsZero() {
			s.logf("outage open target=%s start=%s", model.DisplayTarget(step.Outage.Target), step.Outage.Start.UTC().Format(time.RFC3339Nano))
		} else {
			s.logf("outage close target=%s start=%s end=%s duration=%s",
				model.DisplayTarget(step.Outage.Target), step.Outage.Start.UTC().Format(time.RFC3339Nano),
				step.Outage.End.UTC().Format(time.RFC3339Nano), step.Outage.Duration())
		}
	}
	s.states[target] = step.State
	if step.Alert == nil {
		return nil, n, nil
	}
	if err := s.emit(ctx, *step.Alert); err != nil {
		return nil, n, err
	}
	return []model.Alert{*step.Alert}, n, nil
}

// emit stores al. The caller holds s.mu.
func (s *Scheduler) emit(ctx context.Context, al model.Alert) error {
	return s.store.AppendAlerts(ctx, []model.Alert{al})
}

func (s *Scheduler) notify(ctx context.Context, n notify.Notifier, alerts []model.Alert) {
	for _, al := range alerts {
		if err := n.Notify(ctx, al); err != nil {
			s.logf("notify %s %s: %v", model.DisplayTarget(al.Target), al.Name, err)
		}
	}
}

func (s *Scheduler) load(ctx context.Context) error {
	if s.loaded {
		return nil
	}
	alerts, err := s.store.QueryAlerts(ctx, time.Time{}, time.Time{})
	if err != nil {
		return err
	}
	for _, al := range alerts {
		key := levelKey{target: al.Target, name: al.Name}
		switch al.State {
		case model.StateWarn:
			s.levels[key] = alert.LevelWarn
		case model.StateCritical:
			s.levels[key] = alert.LevelCritical
		case model.StateRecovered:
			s.levels[key] = alert.LevelOK
		}
	}
	s.loaded = true
	return nil
}

// adoptIdentity moves up/down onto identity when a collector's store key
// changes, such as a hostname whose first successful lookup replaces the
// collector name. An open outage on the previous key is closed so dump
// and later polls do not leave that row behind. Firing alerts on the
// previous key are recovered, and a down previous key stays down on the
// new identity. The caller does not hold s.mu. Notify runs after return.
func (s *Scheduler) adoptIdentity(ctx context.Context, name, identity string, now time.Time) ([]model.Alert, notify.Notifier, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := s.notifier
	prev := s.loadedKeys[name]
	if prev == identity {
		return nil, n, nil
	}
	var alerts []model.Alert
	if prev != "" {
		moved, err := s.retireIdentity(ctx, prev, identity, now)
		alerts = append(alerts, moved...)
		if err != nil {
			return alerts, n, err
		}
	}
	state, err := s.readState(ctx, identity)
	if err != nil {
		return alerts, n, err
	}
	s.states[name] = state
	s.stateLoaded[name] = struct{}{}
	s.loadedKeys[name] = identity
	return alerts, n, nil
}

// closeRetired closes identities dropped by Replace, such as a renamed
// collector whose store key was the old name. The caller holds s.mu.
func (s *Scheduler) closeRetired(ctx context.Context, now time.Time) ([]model.Alert, error) {
	if len(s.retiredKeys) == 0 {
		return nil, nil
	}
	live := make(map[string]struct{}, len(s.collectors))
	for _, c := range s.collectors {
		live[StoreKey(c)] = struct{}{}
		if key := s.loadedKeys[c.Name()]; key != "" {
			live[key] = struct{}{}
		}
	}
	var alerts []model.Alert
	for i, key := range s.retiredKeys {
		if key == "" {
			continue
		}
		if _, used := live[key]; used {
			continue
		}
		moved, err := s.retireIdentity(ctx, key, "", now)
		alerts = append(alerts, moved...)
		if err != nil {
			s.retiredKeys = s.retiredKeys[i:]
			return alerts, err
		}
	}
	s.retiredKeys = nil
	return alerts, nil
}

// retireIdentity closes open outages and recovers firing alerts on prev.
// When next is set and prev was down, the open outage moves to next so a
// host that is still down does not lose that state. The caller holds s.mu.
func (s *Scheduler) retireIdentity(ctx context.Context, prev, next string, now time.Time) ([]model.Alert, error) {
	if err := s.load(ctx); err != nil {
		return nil, err
	}
	prevState, err := s.readState(ctx, prev)
	if err != nil {
		return nil, err
	}
	if err := s.closeOpenOutages(ctx, prev, now); err != nil {
		return nil, err
	}
	alerts, err := s.recoverIdentityAlerts(ctx, prev, now)
	if err != nil {
		return alerts, err
	}
	if next == "" || prevState.Status != updown.StatusDown {
		return alerts, nil
	}
	moved, err := s.carryDown(ctx, next, prevState, now)
	alerts = append(alerts, moved...)
	return alerts, err
}

// carryDown opens an outage on next when prev was down and next is not
// already down. A down alert is stored when next has no firing updown
// alert. The caller holds s.mu.
func (s *Scheduler) carryDown(ctx context.Context, next string, prev updown.State, now time.Time) ([]model.Alert, error) {
	nextState, err := s.readState(ctx, next)
	if err != nil {
		return nil, err
	}
	if nextState.Status == updown.StatusDown {
		return nil, nil
	}
	start := prev.OutageStart
	if start.IsZero() {
		start = prev.Since
	}
	if start.IsZero() {
		start = now
	}
	if err := s.store.PutOutage(ctx, model.Outage{Target: next, Start: start}); err != nil {
		return nil, err
	}
	firing, err := s.alertFiring(ctx, next, updown.AlertName)
	if err != nil {
		return nil, err
	}
	if firing {
		return nil, nil
	}
	al := model.Alert{
		Time:    now,
		Target:  next,
		Name:    updown.AlertName,
		State:   model.StateCritical,
		Message: "down",
	}
	if err := s.emit(ctx, al); err != nil {
		return nil, err
	}
	return []model.Alert{al}, nil
}

// recoverIdentityAlerts stores a recovery for every warn or critical
// alert whose latest row is on target. The caller holds s.mu.
func (s *Scheduler) recoverIdentityAlerts(ctx context.Context, target string, now time.Time) ([]model.Alert, error) {
	stored, err := s.store.QueryAlerts(ctx, time.Time{}, time.Time{})
	if err != nil {
		return nil, err
	}
	latest := make(map[string]model.Alert)
	for _, al := range stored {
		if al.Target == target {
			latest[al.Name] = al
		}
	}
	names := make([]string, 0, len(latest))
	for name := range latest {
		names = append(names, name)
	}
	sort.Strings(names)
	var alerts []model.Alert
	for _, name := range names {
		al := latest[name]
		if al.State != model.StateWarn && al.State != model.StateCritical {
			continue
		}
		msg := "recovered"
		if name == updown.AlertName {
			msg = "up"
		}
		rec := model.Alert{
			Time:    now,
			Target:  target,
			Name:    name,
			State:   model.StateRecovered,
			Message: msg,
		}
		if err := s.emit(ctx, rec); err != nil {
			return alerts, err
		}
		s.levels[levelKey{target: target, name: name}] = alert.LevelOK
		alerts = append(alerts, rec)
	}
	return alerts, nil
}

func (s *Scheduler) alertFiring(ctx context.Context, target, name string) (bool, error) {
	stored, err := s.store.QueryAlerts(ctx, time.Time{}, time.Time{})
	if err != nil {
		return false, err
	}
	var latest model.Alert
	for _, al := range stored {
		if al.Target == target && al.Name == name {
			latest = al
		}
	}
	return latest.State == model.StateWarn || latest.State == model.StateCritical, nil
}

func (s *Scheduler) closeOpenOutages(ctx context.Context, target string, now time.Time) error {
	outages, err := s.store.ListOutages(ctx, target)
	if err != nil {
		return err
	}
	for _, outage := range outages {
		if !outage.End.IsZero() {
			continue
		}
		outage.End = now
		if err := s.store.PutOutage(ctx, outage); err != nil {
			return err
		}
	}
	return nil
}

// readState loads one target. The caller holds s.mu.
func (s *Scheduler) readState(ctx context.Context, name string) (updown.State, error) {
	outages, err := s.store.ListOutages(ctx, name)
	if err != nil {
		return updown.State{}, err
	}
	state := updown.State{Status: updown.StatusUp}
	var open *model.Outage
	for i := range outages {
		if !outages[i].End.IsZero() {
			continue
		}
		if open == nil || outages[i].Start.After(open.Start) {
			open = &outages[i]
		}
	}
	if open != nil {
		state = updown.State{
			Status:      updown.StatusDown,
			Since:       open.Start,
			OutageStart: open.Start,
		}
	}
	return state, nil
}

func (s *Scheduler) logf(format string, args ...any) {
	if s.log != nil {
		s.log.Printf(format, args...)
	}
}
