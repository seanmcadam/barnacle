// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// Drive graph.js with one failed series fetch and one live series, then
// print the labels and dashes the chart received.

"use strict";

const fs = require("fs");

const spec = JSON.parse(fs.readFileSync(0, "utf8"));
const graphPath = process.argv[2];
if (!graphPath) {
  console.error("usage: graph_home.js <graph.js> < spec.json");
  process.exit(2);
}

let captured = null;
global.uPlot = function (opts) {
  captured = {
    drawn: true,
    labels: (opts.series || []).map(function (s) { return s.label || ""; }),
    dashes: (opts.series || []).map(function (s) { return s.dash || []; }),
  };
};

let calls = 0;
global.fetch = function () {
  calls += 1;
  if (calls === 1) {
    return Promise.reject(new Error("missing series"));
  }
  return Promise.resolve({
    json: function () {
      return Promise.resolve({
        data: { result: [{ values: [[1, "1"], [2, "2"]] }] },
      });
    },
  });
};

const el = {
  getAttribute: function (name) {
    return name === "data-chart" ? JSON.stringify(spec) : null;
  },
  clientWidth: 350,
  textContent: "",
};

global.document = {
  querySelectorAll: function () {
    return [el];
  },
};

eval(fs.readFileSync(graphPath, "utf8"));

function wait(left) {
  if (captured || left <= 0) {
    process.stdout.write(JSON.stringify(captured || { drawn: false, text: el.textContent }));
    return;
  }
  setTimeout(function () { wait(left - 1); }, 10);
}

wait(50);
