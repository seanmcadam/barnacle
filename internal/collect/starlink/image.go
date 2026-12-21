// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License, version 2, as
// published by the Free Software Foundation.

package starlink

import (
	"bytes"
	"encoding/json"
	"image"
	"image/color"
	"image/png"
)

// RenderMapPNG turns a stored obstruction-map blob into a PNG. SNR at or
// below zero is drawn dark; higher SNR is brighter green.
func RenderMapPNG(data []byte) ([]byte, error) {
	var m Map
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, err
	}
	if m.Rows <= 0 || m.Cols <= 0 {
		m.Rows, m.Cols = 1, 1
	}
	img := image.NewRGBA(image.Rect(0, 0, m.Cols, m.Rows))
	for y := 0; y < m.Rows; y++ {
		for x := 0; x < m.Cols; x++ {
			i := y*m.Cols + x
			var snr float32
			if i < len(m.SNR) {
				snr = m.SNR[i]
			}
			img.Set(x, y, snrColor(snr))
		}
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func snrColor(snr float32) color.RGBA {
	if snr <= 0 {
		return color.RGBA{R: 28, G: 25, B: 23, A: 255}
	}
	if snr > 12 {
		snr = 12
	}
	v := uint8(40 + snr/12*200)
	return color.RGBA{R: 20, G: v, B: 40, A: 255}
}
