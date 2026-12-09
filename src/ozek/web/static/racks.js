/* SPDX-License-Identifier: BUSL-1.1 */
/* The live layer of the racks (1.52.0, docs/superpowers/specs/2026-12-09-device-visualization-design.md §6.4).
   Over each drawn face (svg.rack-face, svg.device-face) a canvas lights what the console knows of each device:
   power — a steady glow of its light (green on, dark off, grey unknown); «внимание» — an amber halo breathing every
   2.4 s, «авария» — a red one every 1.2 s. Nothing blinks that is not a value. The state comes from the page
   (data-power, data-state of each device) and then every 5 s from the element's data-live-src (/racks/state);
   changes ease in over 0.6 s. With «less motion» asked by the system the halo stands still; a hidden tab neither
   asks nor draws; three failed asks in a row turn every light grey and say so. One animation loop for the page,
   idle while nothing breathes. Styles change through the CSSOM only (the CSP forbids style attributes). */
(function (root) {
  "use strict";
  var COLORS = {on: [58, 222, 120], off: [34, 38, 44], unknown: [128, 136, 146]};
  var HALO = {warn: [255, 178, 36], crit: [255, 58, 52]};
  var PERIOD = {warn: 2400, crit: 1200};
  var EASE = 600, POLL = 5000, GIVE_UP = 3, FRAME = 33;     // ~30 frames a second, not the display's 60

  function ledColor(power) { return (COLORS[power] || COLORS.unknown).slice(); }

  function haloAlpha(state, t, calm) {
    if (!PERIOD[state]) { return 0; }
    var top = state === "crit" ? 0.62 : 0.46;
    if (calm) { return top * 0.8; }
    var ph = (t % PERIOD[state]) / PERIOD[state];
    return top * (0.45 + 0.55 * (0.5 - 0.5 * Math.cos(2 * Math.PI * ph)));
  }

  function blend(a, b, k) {
    k = Math.max(0, Math.min(1, k));
    return a.map(function (x, i) { return x + (b[i] - x) * k; });
  }

  function stale(failures) { return failures >= GIVE_UP; }

  function due(now, last) { return now - last >= FRAME; }

  var api = {ledColor: ledColor, haloAlpha: haloAlpha, blend: blend, stale: stale, due: due, PERIOD: PERIOD,
             FRAME: FRAME};
  if (typeof module !== "undefined" && module.exports) { module.exports = api; return; }
  root.ozekRacks = api;

  var doc = root.document;
  var T = function (s, v) { return root.ozekT ? root.ozekT(s, v) : s.replace("{n}", String(v.n)); };
  var calm = root.matchMedia && root.matchMedia("(prefers-reduced-motion: reduce)").matches;
  var faces = [], devices = {}, raf = 0, failures = 0, lastOk = Date.now(), timer = 0, drawn = 0;

  function rgba(c, a) { return "rgba(" + Math.round(c[0]) + "," + Math.round(c[1]) + "," + Math.round(c[2]) + "," + a + ")"; }

  function Device(g) {
    this.power = g.getAttribute("data-power") || "unknown";
    this.state = g.getAttribute("data-state") || "unknown";
    this.from = ledColor(this.power); this.to = this.from; this.t0 = 0;
  }
  Device.prototype.set = function (power, state, now) {
    if (power === this.power && state === this.state) { return false; }
    this.from = this.color(now); this.to = ledColor(power); this.t0 = now;
    this.power = power; this.state = state;
    return true;
  };
  Device.prototype.color = function (now) { return blend(this.from, this.to, this.t0 ? (now - this.t0) / EASE : 1); };
  Device.prototype.moving = function (now) { return (this.t0 && now - this.t0 < EASE) || (!calm && !!PERIOD[this.state]); };

  function setup(svg) {
    var wrap = svg.parentNode;
    var canvas = doc.createElement("canvas");
    canvas.className = "rack-live";
    canvas.setAttribute("aria-hidden", "true");
    wrap.appendChild(canvas);
    var vb = (svg.getAttribute("viewBox") || "0 0 1 1").split(/\s+/).map(Number);
    var boxes = [];
    svg.querySelectorAll("g.dev[data-id]").forEach(function (g) {
      if (g.classList.contains("hidden")) { return; }
      var id = g.getAttribute("data-id");
      if (!devices[id]) { devices[id] = new Device(g); }
      boxes.push({id: id, x: +g.getAttribute("data-x"), y: +g.getAttribute("data-y"),
                  w: +g.getAttribute("data-w"), h: +g.getAttribute("data-h")});
    });
    faces.push({svg: svg, canvas: canvas, vw: vb[2] || 1, vh: vb[3] || 1, boxes: boxes});
  }

  function size(f) {
    var r = f.svg.getBoundingClientRect(), dpr = root.devicePixelRatio || 1;
    var w = Math.max(1, Math.round(r.width * dpr)), h = Math.max(1, Math.round(r.height * dpr));
    if (f.canvas.width !== w || f.canvas.height !== h) { f.canvas.width = w; f.canvas.height = h; }
    f.k = w / f.vw;
  }

  function drawFace(f, now) {
    var c = f.canvas.getContext("2d"), k = f.k;
    c.clearRect(0, 0, f.canvas.width, f.canvas.height);
    f.boxes.forEach(function (b) {
      var d = devices[b.id];
      if (!d) { return; }
      var col = d.color(now), lit = d.power === "on" || (d.t0 && now - d.t0 < EASE);
      var x = b.x * k, y = b.y * k, w = b.w * k, h = b.h * k;
      // the status strip at the ear and the power light, glowing when on
      c.fillStyle = rgba(col, lit ? 0.9 : 0.55);
      c.fillRect(x + 3.2 * k, y + 11 * k, 3 * k, Math.max(0, h - 14 * k));
      c.save();
      if (lit) { c.shadowColor = rgba(col, 0.95); c.shadowBlur = 10 * k; }
      c.beginPath(); c.arc(x + 4.7 * k, y + 7.5 * k, 2.6 * k, 0, 2 * Math.PI);
      c.fillStyle = rgba(lit ? blend(col, [255, 255, 255], 0.25) : col, 1); c.fill();
      c.restore();
      var a = haloAlpha(d.state, now, calm);
      if (a > 0) {
        var hc = HALO[d.state];
        c.save();
        c.shadowColor = rgba(hc, a); c.shadowBlur = 16 * k;
        c.strokeStyle = rgba(hc, Math.min(1, a + 0.2)); c.lineWidth = 2.2 * k;
        c.strokeRect(x + 1.1 * k, y + 1.1 * k, w - 2.2 * k, h - 2.2 * k);
        c.fillStyle = rgba(hc, a * 0.16); c.fillRect(x, y, w, h);
        c.restore();
      }
    });
  }

  function frame() {
    raf = 0;
    if (doc.hidden) { return; }
    var now = Date.now(), again = false;
    if (!due(now, drawn)) { raf = root.requestAnimationFrame(frame); return; }
    drawn = now;
    faces.forEach(function (f) { size(f); drawFace(f, now); });
    Object.keys(devices).forEach(function (id) { if (devices[id].moving(now)) { again = true; } });
    if (again) { raf = root.requestAnimationFrame(frame); }
  }

  function kick() { if (!raf && !doc.hidden) { raf = root.requestAnimationFrame(frame); } }

  function note(text) {
    doc.querySelectorAll("[data-live-note]").forEach(function (el) { el.textContent = text; });
  }

  function apply(body) {
    var now = Date.now(), got = (body && body.devices) || {};
    Object.keys(devices).forEach(function (id) {
      var s = got[id] || {power: "unknown", state: "unknown"};
      devices[id].set(s.power, s.state, now);
    });
    kick();
  }

  function ask(src) {
    if (doc.hidden) { return; }
    root.fetch(src, {credentials: "same-origin", headers: {"Accept": "application/json"}, cache: "no-store"})
      .then(function (r) { if (!r.ok) { throw new Error(String(r.status)); } return r.json(); })
      .then(function (body) { failures = 0; lastOk = Date.now(); note(""); apply(body); })
      .catch(function () {
        failures += 1;
        if (stale(failures)) {
          apply({devices: {}});
          var secs = Math.round((Date.now() - lastOk) / 1000);
          note(T("нет данных — {n} с", {n: secs}));
        }
      });
  }

  function start() {
    doc.querySelectorAll("svg.rack-face, svg.device-face").forEach(setup);
    if (!faces.length) { return; }
    var live = doc.querySelector("[data-live-src]");
    var src = live && live.getAttribute("data-live-src");
    if (src) { timer = root.setInterval(function () { ask(src); }, POLL); }
    doc.addEventListener("visibilitychange", function () {
      if (doc.hidden) { if (raf) { root.cancelAnimationFrame(raf); raf = 0; } return; }
      if (src) { ask(src); }
      kick();
    });
    var later = 0;
    root.addEventListener("resize", function () {
      root.clearTimeout(later);
      later = root.setTimeout(kick, 120);
    });
    kick();
  }

  if (doc.readyState === "loading") { doc.addEventListener("DOMContentLoaded", start); } else { start(); }
})(typeof window !== "undefined" ? window : this);
