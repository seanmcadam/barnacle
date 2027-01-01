// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package collect

import (
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/seanmcadam/barnacle/internal/model"
)

func TestAttachCollect(t *testing.T) {
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	var since time.Time
	fail := AttachCollect(Result{Success: true, Problem: errors.New("ssh: reset")}, "192.0.2.17", model.MetricSSHOK, model.BlobSSHCollect, now, &since)
	if fail.Samples[len(fail.Samples)-1].Value != 0 {
		t.Fatalf("fail sample %+v", fail.Samples)
	}
	if since != now {
		t.Fatalf("since %s", since)
	}
	var note model.CollectNote
	if err := json.Unmarshal(fail.Blobs[0].Data, &note); err != nil || note.Error != "ssh: reset" || !note.Since.Equal(now) {
		t.Fatalf("note %+v %v", note, err)
	}
	later := now.Add(time.Minute)
	fail = AttachCollect(Result{Success: true, Problem: errors.New("ssh: reset")}, "192.0.2.17", model.MetricSSHOK, model.BlobSSHCollect, later, &since)
	if err := json.Unmarshal(fail.Blobs[0].Data, &note); err != nil || !note.Since.Equal(now) {
		t.Fatalf("streak start moved %+v", note)
	}
	ok := AttachCollect(Result{Success: true}, "192.0.2.17", model.MetricSSHOK, model.BlobSSHCollect, later, &since)
	if ok.Samples[len(ok.Samples)-1].Value != 1 || !since.IsZero() {
		t.Fatalf("recovery %+v since %s", ok.Samples, since)
	}
	plain := Result{Success: true, Problem: errors.New("ssh: reset")}
	got := AttachCollect(plain, "", model.MetricSSHOK, model.BlobSSHCollect, now, &since)
	if len(got.Samples) != 0 || len(got.Blobs) != 0 {
		t.Fatalf("empty identity wrote %+v", got)
	}
}
