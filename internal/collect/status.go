// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package collect

import (
	"encoding/json"
	"time"

	"github.com/seanmcadam/barnacle/internal/model"
)

// AttachCollect records one SSH or SMART poll on res.
// A nil Problem is a success: the ok metric is 1 and the note is cleared.
// A problem is a failure: the ok metric is 0 and the note keeps the error
// and the start of this failure streak. since is the collector's streak
// start; AttachCollect sets it on the first failure and clears it on
// success. An empty identity leaves res unchanged.
func AttachCollect(res Result, identity, metric, kind string, now time.Time, since *time.Time) Result {
	if identity == "" || metric == "" || kind == "" || since == nil {
		return res
	}
	note := model.CollectNote{}
	value := 1.0
	if res.Problem != nil {
		value = 0
		if since.IsZero() {
			*since = now
		}
		note.Error = res.Problem.Error()
		note.Since = *since
	} else {
		*since = time.Time{}
	}
	res.Samples = append(res.Samples, model.Sample{
		Series: model.Series{
			Name:   metric,
			Labels: []model.Label{{Name: model.LabelTarget, Value: identity}},
		},
		Time:  now,
		Value: value,
	})
	data, err := json.Marshal(note)
	if err != nil {
		return res
	}
	res.Blobs = append(res.Blobs, model.Blob{
		Target: identity,
		Kind:   kind,
		Time:   now,
		Data:   data,
	})
	return res
}
