// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package ssh

import (
	"sync"

	gossh "golang.org/x/crypto/ssh"
)

// Slot is the signer and host-key pin for one target.
// The collector reads it on every poll. Key generation and preflight
// update it, so a pin saved while the process is running is used on the
// next poll without a restart.
type Slot struct {
	Target string
	KeyID  string
	Signer gossh.Signer
	Pinned string
}

// Slots is the set of live SSH credentials. It is safe for concurrent use.
type Slots struct {
	mu       sync.Mutex
	byTarget map[string]Slot
}

// NewSlots returns an empty set.
func NewSlots() *Slots {
	return &Slots{byTarget: map[string]Slot{}}
}

// Put stores slot, replacing any previous slot for the same target.
func (s *Slots) Put(slot Slot) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.byTarget == nil {
		s.byTarget = map[string]Slot{}
	}
	s.byTarget[slot.Target] = slot
}

// Names returns the live target names. The order is unspecified.
func (s *Slots) Names() []string {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	names := make([]string, 0, len(s.byTarget))
	for name := range s.byTarget {
		names = append(names, name)
	}
	return names
}

// Get returns a copy of the slot for target.
func (s *Slots) Get(target string) (Slot, bool) {
	if s == nil {
		return Slot{}, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	slot, ok := s.byTarget[target]
	return slot, ok
}

// SetSigner updates every target that uses keyID.
func (s *Slots) SetSigner(keyID string, signer gossh.Signer) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for name, slot := range s.byTarget {
		if slot.KeyID == keyID {
			slot.Signer = signer
			s.byTarget[name] = slot
		}
	}
}

// SetPinned updates the host-key pin for one target.
func (s *Slots) SetPinned(target, pinned string) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	slot, ok := s.byTarget[target]
	if !ok {
		slot.Target = target
	}
	slot.Pinned = pinned
	s.byTarget[target] = slot
}

// Delete removes the slot for target. A missing target stays absent.
func (s *Slots) Delete(target string) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.byTarget, target)
}

// ClearKey drops the signer for every target that uses keyID.
// The pin is kept.
func (s *Slots) ClearKey(keyID string) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for name, slot := range s.byTarget {
		if slot.KeyID == keyID {
			slot.Signer = nil
			s.byTarget[name] = slot
		}
	}
}
