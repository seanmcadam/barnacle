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
      return fetch(q).then(function (r) { return r.json(); }).then(function (body) {
        var values = [];
        if (body && body.data && body.data.result && body.data.result[0]) {
          values = body.data.result[0].values || [];
        }
        return { series: s, values: values };
      });
    });
    Promise.all(jobs).then(function (rows) {
      var seen = {};
      var times = [];
      rows.forEach(function (row) {
        row.values.forEach(function (pt) {
          if (!seen[pt[0]]) {
            seen[pt[0]] = true;
            times.push(pt[0]);
          }
        });
      });
      times.sort(function (a, b) { return a - b; });
      var data = [times];
      var series = [{}];
      var loss = false;
      var mins = {};
      var maxs = {};
      rows.forEach(function (row) {
        var byT = {};
        row.values.forEach(function (pt) { byT[pt[0]] = num(pt[1]); });
        data.push(times.map(function (t) {
          return Object.prototype.hasOwnProperty.call(byT, t) ? byT[t] : null;
        }));
        var style = styleFor(row.series.role);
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
      var width = el.clientWidth || 640;
      if (width < 280) {
        width = 280;
      }
      var yLabel = spec.yLabel || (spec.kind === "bandwidth" ? "octets/s" : "ms");
      var axes = [
        {},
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
        legend: { show: true }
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
      new uPlot(opts, data, el);
    }).catch(function () {
      el.textContent = "Chart unavailable.";
    });
  }

  document.querySelectorAll("[data-chart]").forEach(draw);
})();
