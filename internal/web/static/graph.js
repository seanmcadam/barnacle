(function () {
  function num(v) {
    var n = Number(v);
    return Number.isFinite(n) ? n : null;
  }

  function seriesTarget(s) {
    if (s && s.target) {
      return s.target;
    }
    var m = /(?:^|[,{])target="((?:\\.|[^"\\])*)"/.exec((s && s.query) || "");
    if (!m) {
      return "";
    }
    return m[1].replace(/\\"/g, '"').replace(/\\\\/g, "\\");
  }

  function styleFor(role) {
    if (role === "in") {
      return { stroke: "#0f766e", fill: "rgba(15, 118, 110, 0.28)", width: 1 };
    }
    if (role === "out") {
      return { stroke: "#9a3412", fill: "rgba(0,0,0,0)", width: 2 };
    }
    if (role === "loss") {
      return { stroke: "#b45309", width: 1, scale: "loss", fill: "rgba(0,0,0,0)" };
    }
    if (role === "min" || role === "max") {
      return { stroke: "rgba(29, 78, 216, 0.45)", width: 1, fill: "rgba(0,0,0,0)" };
    }
    return { stroke: "#1d4ed8", width: 2, fill: "rgba(0,0,0,0)" };
  }

  var dashFor = [
    undefined,
    [7, 4],
    [2, 3],
    [8, 3, 2, 3]
  ];
  var strokeFor = ["#1d4ed8", "#0f766e", "#9a3412", "#7c3aed", "#b45309", "#0e7490"];

  // uPlot paints legend markers with the series fill, which is transparent
  // for most lines. Fill the marker with the stroke so the checkbox matches
  // its outline. Hidden series stay dimmed by uPlot's .u-off rule.
  function markerFill(u, i) {
    var series = u && u.series ? u.series[i] : null;
    if (!series) {
      return "rgba(0,0,0,0)";
    }
    var stroke = series.stroke;
    if (typeof stroke === "function") {
      stroke = stroke(u, i);
    }
    if (stroke) {
      return stroke;
    }
    var fill = series.fill;
    if (typeof fill === "function") {
      fill = fill(u, i);
    }
    return fill || "rgba(0,0,0,0)";
  }

  function showNote(el, text) {
    var parent = el.parentNode;
    var doc = el.ownerDocument || document;
    var note = null;
    if (parent && parent.querySelector) {
      note = parent.querySelector(".chart-note");
    }
    if (!note && parent && doc.createElement) {
      note = doc.createElement("p");
      note.className = "chart-note";
      if (el.nextSibling && parent.insertBefore) {
        parent.insertBefore(note, el.nextSibling);
      } else if (parent.appendChild) {
        parent.appendChild(note);
      }
    }
    if (note) {
      note.textContent = text;
    }
  }

  function seriesLabel(base, metric) {
    var extra = [];
    var keys = Object.keys(metric || {}).sort();
    for (var i = 0; i < keys.length; i++) {
      var name = keys[i];
      if (name === "__name__" || name === "target" || !metric[name]) {
        continue;
      }
      extra.push(metric[name]);
    }
    if (!extra.length) {
      return base || "";
    }
    if (!base) {
      return extra.join(" ");
    }
    return base + " " + extra.join(" ");
  }

  function readQuery(response) {
    if (!response || response.ok === false || (typeof response.status === "number" && response.status >= 400)) {
      return Promise.reject(new Error("query failed"));
    }
    return response.json().then(function (body) {
      if (body && body.status === "error") {
        return Promise.reject(new Error(body.error || "query failed"));
      }
      var result = body && body.data && Array.isArray(body.data.result) ? body.data.result : [];
      return result.map(function (item) {
        return {
          metric: item && item.metric ? item.metric : {},
          values: item && item.values ? item.values : []
        };
      });
    });
  }

  function pad2(n) {
    return (n < 10 ? "0" : "") + n;
  }

  // A six-hour window uses hour:minute ticks. Ranges longer than six
  // hours use uPlot's default date and time labels.
  function timeAxis(span) {
    if (!(span > 0) || span > 6 * 3600) {
      return {};
    }
    return {
      values: function (u, splits) {
        return splits.map(function (v) {
          var d = new Date(v * 1000);
          return pad2(d.getHours()) + ":" + pad2(d.getMinutes());
        });
      }
    };
  }

  function draw(el) {
    var spec;
    try {
      spec = JSON.parse(el.getAttribute("data-chart"));
    } catch (e) {
      return;
    }
    if (!spec || !spec.series || !spec.series.length || typeof uPlot !== "function") {
      return;
    }
    var end = Date.now() / 1000;
    var start = end - spec.span;
    var jobs = spec.series.map(function (s) {
      var q = "/api/v1/query_range?query=" + encodeURIComponent(s.query) +
        "&start=" + start + "&end=" + end + "&step=" + spec.step;
      return fetch(q).then(readQuery).then(function (found) {
        if (!found.length) {
          return [{ series: s, values: [], failed: false }];
        }
        return found.map(function (item) {
          var series = s;
          if (found.length > 1) {
            series = {};
            Object.keys(s).forEach(function (key) {
              series[key] = s[key];
            });
            series.label = seriesLabel(s.label, item.metric);
          }
          return { series: series, values: item.values, failed: false };
        });
      }).catch(function () {
        return [{ series: s, values: [], failed: true }];
      });
    });
    Promise.all(jobs).then(function (groups) {
      var rows = [];
      groups.forEach(function (group) {
        (group || []).forEach(function (row) {
          rows.push(row);
        });
      });
      var failed = [];
      var loaded = [];
      rows.forEach(function (row) {
        if (row.failed) {
          failed.push(row.series.label || row.series.query || "series");
        } else {
          loaded.push(row);
        }
      });
      if (!loaded.length) {
        el.textContent = "Could not load chart data.";
        return;
      }
      if (failed.length) {
        showNote(el, "Could not load: " + failed.join(", "));
      }
      var seen = {};
      var times = [];
      loaded.forEach(function (row) {
        row.values.forEach(function (pt) {
          if (!seen[pt[0]]) {
            seen[pt[0]] = true;
            times.push(pt[0]);
          }
        });
      });
      times.sort(function (a, b) { return a - b; });
      if (!times.length) {
        el.textContent = "No samples in this range.";
        return;
      }
      var data = [times];
      var series = [{}];
      var loss = false;
      var mins = {};
      var maxs = {};
      loaded.forEach(function (row, i) {
        var byT = {};
        row.values.forEach(function (pt) { byT[pt[0]] = num(pt[1]); });
        data.push(times.map(function (t) {
          return Object.prototype.hasOwnProperty.call(byT, t) ? byT[t] : null;
        }));
        var style = styleFor(row.series.role);
        if (row.series.stroke || row.series.style) {
          if (row.series.stroke) {
            style.stroke = row.series.stroke;
          }
          style.dash = row.series.dash && row.series.dash.length ? row.series.dash : undefined;
          style.fill = "rgba(0,0,0,0)";
        } else if (spec.dashes) {
          style.stroke = strokeFor[i % strokeFor.length];
          style.dash = dashFor[i % dashFor.length];
          style.fill = "rgba(0,0,0,0)";
        }
        style.label = row.series.label;
        style.spanGaps = spec.spanGaps !== false;
        series.push(style);
        if (row.series.role === "loss") {
          loss = true;
        }
        var key = seriesTarget(row.series);
        if (row.series.role === "min") {
          mins[key] = series.length - 1;
        }
        if (row.series.role === "max") {
          maxs[key] = series.length - 1;
        }
      });
      var width = chartWidth(el);
      var yLabel = spec.yLabel || (spec.kind === "bandwidth" ? "octets/s" : "ms");
      var axes = [
        timeAxis(spec.span),
        { label: yLabel, size: 72 }
      ];
      if (loss) {
        axes.push({ scale: "loss", side: 1, grid: { show: false }, label: "loss %" });
      }
      var opts = {
        width: width,
        height: 180,
        series: series,
        axes: axes,
        scales: {
          x: { time: true, min: start, max: end }
        },
        legend: { show: true, markers: { fill: markerFill } }
      };
      var bands = [];
      Object.keys(mins).forEach(function (key) {
        if (maxs[key] > 0) {
          bands.push({ series: [mins[key], maxs[key]], fill: "rgba(29, 78, 216, 0.15)" });
        }
      });
      if (bands.length) {
        opts.bands = bands;
      }
      var plot = new uPlot(opts, data, el);
      watchChartSize(el, plot);
    }).catch(function () {
      el.textContent = "Chart unavailable.";
    });
  }

  function chartWidth(el) {
    var width = el && el.clientWidth ? el.clientWidth : 0;
    if (width < 1 && el && el.parentNode && el.parentNode.clientWidth) {
      width = el.parentNode.clientWidth;
    }
    if (width < 1) {
      width = 640;
    }
    return width;
  }

  function watchChartSize(el, plot) {
    if (!el || !plot || typeof plot.setSize !== "function" || typeof ResizeObserver !== "function") {
      return;
    }
    var ro = new ResizeObserver(function () {
      var next = chartWidth(el);
      if (next > 0) {
        plot.setSize({ width: next, height: 180 });
      }
    });
    ro.observe(el);
  }

  document.querySelectorAll("[data-chart]").forEach(draw);
})();
