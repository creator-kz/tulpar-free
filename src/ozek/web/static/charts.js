// SPDX-License-Identifier: BUSL-1.1
// The charts of the console with Apache ECharts (docs/STAGE20.md §8). The server draws every chart as SVG inside
// <figure class="echart" data-chart="…">: printing, a browser without scripts and a failure here keep it. With scripts
// the figure gets a chart of ECharts (the canvas renderer: no inline style for the CSP; tooltips as rich text, not
// HTML), from the same data. ECharts (1 MB) is loaded only by a page that has a chart.
(function () {
  "use strict";
  var LIB = "/ui/vendor/echarts/echarts.min.js";

  function figures() {
    return Array.prototype.slice.call(document.querySelectorAll("figure.echart[data-chart]:not(.echart-on)"));
  }

  function css(name, fallback) {
    var v = getComputedStyle(document.documentElement).getPropertyValue(name);
    return (v && v.trim()) || fallback;
  }

  function trim(x, digits) {
    var s = x.toFixed(digits);
    return s.indexOf(".") < 0 ? s : s.replace(/0+$/, "").replace(/\.$/, "");
  }

  // ozek.charts.fmt_value in JavaScript: the units' names come translated in the data of the chart («u»)
  function fmt(spec, v) {
    if (v === null || v === undefined || isNaN(v)) { return "—"; }
    var unit = spec.unit, u = spec.u || {}, x = Number(v), i = 0, names;
    if (unit === "%") { return trim(x, 2) + "%"; }
    if (unit === "B" || unit === "B/s") {
      names = u.bytes || ["B", "KB", "MB", "GB", "TB", "PB"];
      while (Math.abs(x) >= 1024 && i < names.length - 1) { x /= 1024; i += 1; }
      var b = (i === 0 || Math.abs(x) >= 100 ? x.toFixed(0) : x.toFixed(1)) + " " + names[i];
      return unit === "B/s" ? b + (u.per_s || "/s") : b;
    }
    if (unit === "bit/s") {
      names = u.bits || ["bit/s", "Kbit/s", "Mbit/s", "Gbit/s", "Tbit/s"];
      while (Math.abs(x) >= 1000 && i < names.length - 1) { x /= 1000; i += 1; }
      return (i === 0 || Math.abs(x) >= 100 ? x.toFixed(0) : x.toFixed(1)) + " " + names[i];
    }
    if (unit === "s") {
      var t = u.time || {};
      if (x !== 0 && Math.abs(x) < 1e-3) { return (x * 1e6).toFixed(0) + " " + (t.us || "µs"); }
      if (Math.abs(x) < 1) { return trim(x * 1e3, 1) + " " + (t.ms || "ms"); }
      if (Math.abs(x) < 120) { return trim(x, 1) + " " + (t.s || "s"); }
      if (Math.abs(x) < 7200) { return (x / 60).toFixed(0) + " " + (t.min || "min"); }
      if (Math.abs(x) < 172800) { return trim(x / 3600, 1) + " " + (t.h || "h"); }
      return (x / 86400).toFixed(0) + " " + (t.d || "d");
    }
    if (unit === "ops") {
      if (Math.abs(x) >= 1e6) { return trim(x / 1e6, 1) + " " + (u.mops || "M/s"); }
      if (Math.abs(x) >= 1e3) { return trim(x / 1e3, 1) + " " + (u.kops || "K/s"); }
      return (Number.isInteger(x) ? String(x) : trim(x, 1)) + (u.per_s || "/s");
    }
    var plain = Number.isInteger(x) ? String(x) : trim(x, 2);
    return (plain + " " + (unit || "")).trim();
  }

  // A point with no neighbour (a series of one sample, a sample between two gaps) is a line of nothing in ECharts:
  // it gets its symbol, as the server's SVG draws it a dot (ozek.charts.line). The other points stay without symbols.
  function lone(data) {
    var has = function (i) { return i >= 0 && i < data.length && data[i][1] !== null && data[i][1] !== undefined; };
    return data.map(function (p, i) { return has(i) && !has(i - 1) && !has(i + 1); });
  }

  function option(spec) {
    var axis = css("--c-axis", "#57606a"), grid = css("--c-grid", "#d0d7de");
    var colors = [0, 1, 2, 3, 4, 5].map(function (i) {
      return css("--c" + i, ["#0969da", "#8250df", "#1a7f37", "#bc4c00", "#bf3989", "#0a7c86"][i]);
    });
    var ms = spec.kind !== "spark";                // a line: seconds of time; a spark: the index of a value
    var series = (spec.series || []).map(function (s, i) {
      var one = {name: s.name, type: "line", showSymbol: false, connectNulls: false, lineStyle: {width: 2},
                 data: s.data.map(function (p) { return [ms ? p[0] * 1000 : p[0], p[1]]; })};
      var dots = lone(s.data);
      if (dots.indexOf(true) >= 0) {
        one.showSymbol = true;
        one.symbol = "circle";
        one.symbolSize = function (value, params) { return dots[params.dataIndex] ? 5 : 0; };
      }
      if (spec.kind === "spark") { one.areaStyle = {opacity: 0.15}; }
      if (i === 0 && (spec.thresholds || []).length) {
        one.markLine = {symbol: "none", silent: true, label: {show: false},
                        data: spec.thresholds.map(function (t) {
                          return {yAxis: t.value, lineStyle: {type: "dashed", width: 1,
                                  color: t.kind === "crit" ? css("--c-crit", "#cf222e") : css("--c-warn", "#bf8700")}};
                        })};
      }
      return one;
    });
    var valueFormatter = function (v) { return fmt(spec, v); };
    if (spec.kind === "spark") {
      return {animation: false, color: colors, grid: {left: 2, right: 2, top: 4, bottom: 2},
              tooltip: {trigger: "axis", renderMode: "richText", valueFormatter: valueFormatter},
              xAxis: {type: "value", show: false}, yAxis: {type: "value", show: false, min: spec.y_min,
              max: spec.y_max === null ? undefined : spec.y_max}, series: series};
    }
    return {
      animation: false, color: colors,
      grid: {left: 64, right: 18, top: series.length > 1 ? 30 : 12, bottom: 26},
      tooltip: {trigger: "axis", renderMode: "richText", valueFormatter: valueFormatter},
      legend: series.length > 1 ? {type: "scroll", top: 0, textStyle: {color: axis}} : undefined,
      xAxis: {type: "time", axisLabel: {color: axis, hideOverlap: true}, axisLine: {lineStyle: {color: grid}},
              splitLine: {show: false}},
      yAxis: {type: "value", min: spec.y_min === null ? undefined : spec.y_min,
              max: spec.y_max === null ? undefined : spec.y_max,
              axisLabel: {color: axis, formatter: valueFormatter}, splitLine: {lineStyle: {color: grid}}},
      dataZoom: [{type: "inside"}],
      series: series
    };
  }

  function draw(fig) {
    var spec;
    try {
      spec = JSON.parse(fig.getAttribute("data-chart"));
    } catch (e) {
      return;                                     // the server's SVG stays
    }
    var box = document.createElement("div");
    box.className = "echart-box";
    box.style.height = (spec.height || 180) + "px";   // CSSOM, not a style attribute: the CSP allows it
    fig.appendChild(box);
    try {
      var chart = window.echarts.init(box, null, {renderer: "canvas"});
      chart.setOption(option(spec));
      fig.classList.add("echart-on");
      if (window.ResizeObserver) {
        new window.ResizeObserver(function () { chart.resize(); }).observe(box);
      }
    } catch (e) {
      fig.removeChild(box);                       // the server's SVG stays
    }
  }

  function start() {
    var todo = figures();
    if (!todo.length) { return; }
    if (window.echarts) { todo.forEach(draw); return; }
    var s = document.createElement("script");
    s.src = LIB;
    s.onload = function () { figures().forEach(draw); };
    document.head.appendChild(s);
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", start);
  } else {
    start();
  }
}());
