// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

// Package collect is the scheduler and the Collector interface.
//
// Collectors return samples. The scheduler is the writer: it stores those
// samples, calls the pure alert and up/down functions, stores their
// results, and then notifies. A notifier error is logged and the stored
// alert stays. Up/down streak counters live in the scheduler. An open
// outage is loaded from the store on the first poll, so a restart keeps
// Down, and the failure streak starts again. With ephemeral storage the
// outage is gone after the process exits, which is requirement 10.6.
package collect

import (
	"context"
	"errors"
	"fmt"
	"log"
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
			stopTimer(timer)
			return nil
		case <-timer.C:
		}
	}
}

func stopTimer(timer *time.Timer) {
	if !timer.Stop() {
		select {
		case <-timer.C:
		default:
		}
	}
}

// Poll runs every collector once.
// Collectors with no upstream, and collectors whose upstream is up, run
// together. The poll waits up to Interval for each of those collectors.
// One that is still inside Collect is left running and skipped on later
// polls until it returns, so a wedged probe cannot stall the others or
// stack a goroutine on every cycle. A target whose ping gate fails
// returns without starting its later checks, so this budget is not spent
// on an SNMP or SSH timeout.
//
// A target whose upstream device is down is not started. Ping and every
// later check on that target are skipped, including a target that depends
// on the skipped one, so a down gateway does not wait out a downstream
// timeout and does not open a cascade of outages. The skipped target
// writes no sample, alert, or outage, and its streak stays put. After the
// upstream poll, a target that was held only because that upstream was
// down is checked in parent-then-child order when the upstream is up
// again. The wait does not cancel Collect; shutdown does, through the
// parent context. Store writes from different collectors may overlap;
// the store is safe for that, and up/down state updates hold the scheduler
// lock. Samples are written first. Thresholds are then evaluated against
// those samples. Up/down runs on the liveness result. Each alert is stored
// under that lock and passed to Notify after the lock is released.
// Notify's error is logged and is not returned.
func (s *Scheduler) Poll(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	err := s.load(ctx)
	if err == nil {
		err = s.ensureStates(ctx)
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
	if err != nil {
		return err
	}
	wave := make([]Collector, 0, len(cols))
	pending := make(map[string]Collector)
	for _, c := range cols {
		if groupMembers(c) != nil {
			continue
		}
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
		if members := groupMembers(c); members != nil {
			continue
		}
		state, err := s.readState(ctx, StoreKey(c))
		if err != nil {
			return err
		}
		s.states[c.Name()] = state
		s.stateLoaded[c.Name()] = struct{}{}
	}
	s.refreshGroups()
	return nil
}

func groupMembers(c Collector) []string {
	group, ok := c.(interface{ Members() []string })
	if !ok {
		return nil
	}
	return group.Members()
}

func (s *Scheduler) refreshGroups() {
	for _, c := range s.collectors {
		members := groupMembers(c)
		if members == nil {
			continue
		}
		state := updown.State{Status: updown.StatusUp}
		for _, name := range members {
			if s.states[name].Status == updown.StatusDown {
				state = s.states[name]
				break
			}
		}
		s.states[c.Name()] = state
		s.stateLoaded[c.Name()] = struct{}{}
	}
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
	defer stopTimer(timer)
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
	if len(res.Samples) > 0 {
		now = res.Samples[0].Time
	}
	identity := StoreKey(c)
	if ip, err := model.CanonicalIP(identity); err == nil {
		if err := s.store.PutTargetMeta(ctx, model.TargetMeta{IP: ip, Name: c.Name()}); err != nil {
			return err
		}
	}
	alerts, n, err := s.record(ctx, c.Name(), identity, res, now)
	s.notify(ctx, n, alerts)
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
	s.refreshGroups()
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
