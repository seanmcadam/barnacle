// Copyright (C) 2026 the Barnacle authors.
// SPDX-License-Identifier: GPL-2.0-only
//
// Drive graph.js with a stub document, fetch, and uPlot. The mode
// argument chooses a successful load, empty samples, or a query failure.

"use strict";

const fs = require("fs");

const spec = JSON.parse(fs.readFileSync(0, "utf8"));
const graphPath = process.argv[2];
const mode = process.argv[3] || "partial";
if (!graphPath) {
  console.error("usage: graph_home.js <graph.js> [mode] < spec.json");
  process.exit(2);
}

function markerFills(opts, wrap) {
  var series = opts.series || [];
  var fill = opts.legend && opts.legend.markers && opts.legend.markers.fill;
  if (typeof fill !== "function") {
    return [];
  }
  var view = series;
  if (wrap) {
    view = series.map(function (s) {
      return {
        stroke: function () { return s.stroke || ""; },
        fill: function () { return s.fill || ""; },
      };
    });
  }
  var u = { series: view };
  return series.map(function (_, i) {
    return fill(u, i) || "";
  });
}

let captured = null;
global.uPlot = function (opts, data, el) {
  var axis = [];
  if (opts.axes && opts.axes[0] && typeof opts.axes[0].values === "function") {
    axis = opts.axes[0].values(null, [0, 3600]);
  }
  captured = {
    drawn: true,
    labels: (opts.series || []).map(function (s) { return s.label || ""; }),
    dashes: (opts.series || []).map(function (s) { return s.dash || []; }),
    strokes: (opts.series || []).map(function (s) { return s.stroke || ""; }),
    fills: (opts.series || []).map(function (s) { return s.fill || ""; }),
    markerFills: markerFills(opts, false),
    markerFillsWrapped: markerFills(opts, true),
    axis: axis,
    queries: queries,
    xMin: opts.scales && opts.scales.x ? opts.scales.x.min : null,
    xMax: opts.scales && opts.scales.x ? opts.scales.x.max : null,
    points: data,
  };
  if (el) {
    el._drawn = true;
  }
};

function okBody() {
  return {
    ok: true,
    status: 200,
    json: function () {
      return Promise.resolve({
        status: "success",
        data: { result: [{ values: [[1, "1"], [2, "2"]] }] },
      });
    },
  };
}

function emptyBody() {
  return {
    ok: true,
    status: 200,
    json: function () {
      return Promise.resolve({
        status: "success",
        data: { result: [] },
      });
    },
  };
}

let calls = 0;
const queries = [];
global.fetch = function (url) {
  queries.push(String(url || ""));
  calls += 1;
  if (mode === "allfail" || mode === "partial" && calls === 2 || mode === "firstfail" && calls === 1) {
    return Promise.reject(new Error("missing series"));
  }
  if (mode === "http") {
    return Promise.resolve({
      ok: false,
      status: 500,
      json: function () {
        return Promise.resolve({ status: "error", error: "boom" });
      },
    });
  }
  if (mode === "prom") {
    return Promise.resolve({
      ok: true,
      status: 200,
      json: function () {
        return Promise.resolve({ status: "error", error: "bad query" });
      },
    });
  }
  if (mode === "empty") {
    return Promise.resolve(emptyBody());
  }
  if (mode === "multi") {
    return Promise.resolve({
      ok: true,
      status: 200,
      json: function () {
        return Promise.resolve({
          status: "success",
          data: {
            result: [
              { metric: { disk: "sda", target: "192.0.2.8" }, values: [[1, "30"], [2, "31"]] },
              { metric: { disk: "sdb", target: "192.0.2.8" }, values: [[1, "40"], [2, "41"]] },
            ],
          },
        });
      },
    });
  }
  return Promise.resolve(okBody());
};

let note = null;
const el = {
  getAttribute: function (name) {
    return name === "data-chart" ? JSON.stringify(spec) : null;
  },
  clientWidth: 350,
  textContent: "",
  innerHTML: "",
  nextSibling: null,
  parentNode: {
    querySelector: function (sel) {
      return sel === ".chart-note" ? note : null;
    },
    appendChild: function (child) {
      note = child;
    },
    insertBefore: function (child) {
      note = child;
    },
  },
  ownerDocument: {
    createElement: function () {
      return { className: "", textContent: "", innerHTML: "" };
    },
  },
};

global.document = {
  querySelectorAll: function () {
    return [el];
  },
  createElement: function () {
    return { className: "", textContent: "" };
  },
};

eval(fs.readFileSync(graphPath, "utf8"));

function wait(left) {
  if (captured || el.textContent || (note && note.textContent) || left <= 0) {
    const out = captured || { drawn: false };
    out.text = el.textContent || "";
    out.note = note && note.textContent ? note.textContent : "";
    out.html = (el.innerHTML || "") + ((note && note.innerHTML) || "");
    process.stdout.write(JSON.stringify(out));
    return;
  }
  setTimeout(function () { wait(left - 1); }, 10);
}

wait(50);
