// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// Drive graph.js with a stub document, fetch, and uPlot, then print the
// bands each chart received. Used by graph_js_test.go.

"use strict";

const fs = require("fs");

const spec = JSON.parse(fs.readFileSync(0, "utf8"));
const graphPath = process.argv[2];
if (!graphPath) {
  console.error("usage: graph_bands.js <graph.js> < spec.json");
  process.exit(2);
}

const captured = [];
global.uPlot = function (opts) {
  captured.push({
    bands: opts.bands || [],
    labels: (opts.series || []).map(function (s) { return s.label || ""; }),
  });
};

global.fetch = function () {
  return Promise.resolve({
    ok: true,
    status: 200,
    json: function () {
      return Promise.resolve({
        status: "success",
        data: { result: [{ values: [[1, "1"], [2, "2"]] }] },
      });
    },
  });
};

const el = {
  getAttribute: function (name) {
    return name === "data-chart" ? JSON.stringify(spec) : null;
  },
  clientWidth: 640,
  textContent: "",
};

global.document = {
  querySelectorAll: function () {
    return [el];
  },
};

eval(fs.readFileSync(graphPath, "utf8"));

function wait(left) {
  if (captured.length > 0 || left <= 0) {
    process.stdout.write(JSON.stringify(captured));
    return;
  }
  setTimeout(function () { wait(left - 1); }, 10);
}

wait(50);
