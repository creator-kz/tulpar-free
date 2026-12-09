/* SPDX-License-Identifier: BUSL-1.1 */
/* The live layer of the racks (1.52.0–1.53.0, docs/superpowers/specs/2026-12-09-device-visualization-design.md
   §6.4–§6.5). Over each drawn face (svg.rack-face, svg.device-face) a canvas paints what racks_math.js says each
   device is at this moment: its power light and status strip, the halo of an alert, its ports' and disks' lights
   (where the drawing put its ports and bays, else on a bar along the photo's bottom), its load's meter and fans, the
   haze of its heat, a storage's path lights — and the slow sweep of light across the glass, the one decoration.

   Values: the page's #racks-state, then every 5 s the answer of [data-live-src] (/racks/state, or one node's);
   a change of power eases in over 0.6 s. One animation loop for the page, ~30 frames a second, painting only the
   faces in the viewport and idling while nothing moves (resting until the next sweep); glows are sprites drawn once
   per colour, not a blur per light. With «less motion» asked by the system nothing flickers, turns or sweeps; a
   hidden tab neither asks nor paints; three failed asks in a row turn every light grey and say so.

   The tooltip of a device (.rack-tip) — its words and its live values now; the flat view of the hall
   ([data-hall-flat]) is remembered in this browser. Styles change through the CSSOM only (the CSP forbids style
   attributes); words go in as text. */
(function (root) {
  "use strict";
  var M = root.ozekRacksMath, doc = root.document;
  if (!M || !doc) { return; }
  var T = function (s, v) {
    if (root.ozekT) { return root.ozekT(s, v); }
    return s.replace(/\{(\w+)\}/g, function (m, k) { return v && k in v ? String(v[k]) : m; });
  };
  var calm = !!(root.matchMedia && root.matchMedia("(prefers-reduced-motion: reduce)").matches);
  var FLAT = "ozek.racks.flat", WARM = [255, 138, 60], FAN = [196, 206, 216];
  var faces = [], devices = {}, sprites = {}, raf = 0, rest = 0, failures = 0, lastOk = Date.now(), drawn = 0;
  var tip = null, tipFor = null;

  function rgba(c, a) {
    return "rgba(" + Math.round(c[0]) + "," + Math.round(c[1]) + "," + Math.round(c[2]) + "," + a + ")";
  }

  // -- devices and their values ---------------------------------------------------------------------------------

  function Device(entry) {
    this.entry = entry;
    this.from = M.ledColor(entry.power); this.to = this.from; this.t0 = 0;
  }
  Device.prototype.color = function (now) {
    return M.blend(this.from, this.to, this.t0 ? (now - this.t0) / M.EASE : 1);
  };
  Device.prototype.set = function (entry, now) {
    if (entry.power !== this.entry.power) {
      this.from = this.color(now); this.to = M.ledColor(entry.power); this.t0 = now;
    }
    this.entry = entry;
  };
  Device.prototype.easing = function (now) { return !!this.t0 && now - this.t0 < M.EASE; };

  function unknown() { return {power: "unknown", state: "unknown"}; }

  function initial() {
    var el = doc.getElementById("racks-state");
    try { return (el && JSON.parse(el.textContent).devices) || {}; } catch (e) { return {}; }
  }

  // -- the faces --------------------------------------------------------------------------------------------------

  function num(el, name) { return +el.getAttribute(name) || 0; }

  function placesOf(g) {
    function rects(sel, attr) {
      var out = [];
      g.querySelectorAll(sel).forEach(function (el) {
        out[+el.getAttribute(attr)] = {x: num(el, "x"), y: num(el, "y"), w: num(el, "width"), h: num(el, "height")};
      });
      return out;
    }
    var fans = [];
    g.querySelectorAll("[data-fan]").forEach(function (el) {
      fans[+el.getAttribute("data-fan")] = {cx: num(el, "cx"), cy: num(el, "cy"), r: num(el, "r")};
    });
    return {ports: rects("[data-port]", "data-port"), bays: rects("[data-bay]", "data-bay"), fans: fans};
  }

  function kindOf(g) {
    var m = /\bk-(\w+)/.exec(g.getAttribute("class") || "");
    return m ? m[1] : "other";
  }

  function setup(svg, seeds) {
    var wrap = svg.parentNode;
    var canvas = doc.createElement("canvas");
    canvas.className = "rack-live";
    canvas.setAttribute("aria-hidden", "true");
    wrap.appendChild(canvas);
    var vb = (svg.getAttribute("viewBox") || "0 0 1 1").split(/\s+/).map(Number);
    var face = svg.getAttribute("data-face") === "rear" ? "rear" : "front";
    var boxes = [];
    svg.querySelectorAll("g.dev[data-id]").forEach(function (g) {
      if (g.classList.contains("hidden")) { return; }
      var id = g.getAttribute("data-id"), title = g.querySelector("title");
      if (title) {                               // the words stay with the device for readers; the tooltip shows them
        g.setAttribute("aria-label", title.textContent);
        g.setAttribute("role", "img");
        title.parentNode.removeChild(title);
      }
      if (!devices[id]) {
        devices[id] = new Device(seeds[id] || {power: g.getAttribute("data-power") || "unknown",
                                               state: g.getAttribute("data-state") || "unknown"});
      }
      boxes.push({id: id, kind: kindOf(g), x: num(g, "data-x"), y: num(g, "data-y"), w: num(g, "data-w"),
                  h: num(g, "data-h"), places: placesOf(g)});
    });
    faces.push({svg: svg, wrap: wrap, canvas: canvas, face: face, vw: vb[2] || 1, vh: vb[3] || 1, boxes: boxes,
                visible: true, k: 1});
  }

  function size(f) {
    // the layout box: the hall's 3D transforms skew a bounding rectangle, not the wrapper's own size
    var dpr = root.devicePixelRatio || 1;
    var w = Math.max(1, Math.round(f.wrap.offsetWidth * dpr)), h = Math.max(1, Math.round(f.wrap.offsetHeight * dpr));
    if (f.canvas.width !== w || f.canvas.height !== h) { f.canvas.width = w; f.canvas.height = h; }
    f.k = w / f.vw;
  }

  // -- painting ---------------------------------------------------------------------------------------------------

  function sprite(rgb) {
    var key = rgb.map(Math.round).join(",");
    if (!sprites[key]) {
      var s = doc.createElement("canvas");
      s.width = 32; s.height = 32;
      var c = s.getContext("2d"), g = c.createRadialGradient(16, 16, 0, 16, 16, 16);
      g.addColorStop(0, rgba(rgb, 0.95)); g.addColorStop(0.35, rgba(rgb, 0.42)); g.addColorStop(1, rgba(rgb, 0));
      c.fillStyle = g; c.fillRect(0, 0, 32, 32);
      sprites[key] = s;
    }
    return sprites[key];
  }

  function paintLight(c, l, k) {
    var x = l.x * k, y = l.y * k, w = l.w * k, h = l.h * k;
    if (l.glow) {
      var r = Math.max(w, h) * 1.9;
      c.globalAlpha = Math.min(1, l.a * 0.85);
      c.drawImage(sprite(l.rgb), x + w / 2 - r, y + h / 2 - r, 2 * r, 2 * r);
    }
    c.globalAlpha = l.a;
    c.fillStyle = rgba(l.glow ? M.blend(l.rgb, [255, 255, 255], 0.22) : l.rgb, 1);
    if (l.round) {
      c.beginPath(); c.arc(x + w / 2, y + h / 2, w / 2, 0, 2 * Math.PI); c.fill();
    } else {
      c.fillRect(x, y, w, h);
    }
    c.globalAlpha = 1;
  }

  function paintFan(c, f, k) {
    var cx = f.cx * k, cy = f.cy * k, r = f.r * k * 0.86;
    c.strokeStyle = rgba(FAN, 0.55); c.lineWidth = Math.max(1, 1.5 * k); c.lineCap = "round";
    c.beginPath();
    for (var j = 0; j < 5; j++) {
      var a = f.angle + j * 2 * Math.PI / 5;
      c.moveTo(cx + Math.cos(a) * r * 0.25, cy + Math.sin(a) * r * 0.25);
      c.quadraticCurveTo(cx + Math.cos(a + 0.5) * r * 0.7, cy + Math.sin(a + 0.5) * r * 0.7,
                         cx + Math.cos(a + 0.35) * r, cy + Math.sin(a + 0.35) * r);
    }
    c.stroke();
    c.fillStyle = rgba(FAN, 0.7);
    c.beginPath(); c.arc(cx, cy, r * 0.22, 0, 2 * Math.PI); c.fill();
  }

  function paintHaze(c, z, k) {
    var x = z.x * k, y = z.y * k, w = z.w * k, h = z.h * k;
    var g = c.createLinearGradient(0, y + h, 0, y);
    g.addColorStop(0, rgba(WARM, 0)); g.addColorStop(0.55, rgba(WARM, z.a)); g.addColorStop(1, rgba(WARM, 0));
    c.fillStyle = g; c.fillRect(x, y, w, h);
    c.strokeStyle = rgba(WARM, Math.min(1, z.a * 1.6)); c.lineWidth = Math.max(0.6, 0.9 * k);
    for (var j = 0; j < 3; j++) {
      var base = y + h * (0.25 + j * 0.2);
      c.beginPath();
      for (var s = 0; s <= 24; s++) {
        var px = x + w * s / 24, py = base + Math.sin(s * 0.9 + z.phase * (1 + j * 0.3) + j) * 2.2 * k;
        if (s) { c.lineTo(px, py); } else { c.moveTo(px, py); }
      }
      c.stroke();
    }
  }

  function paintHalo(c, b, state, a, k) {
    var hc = M.HALO[state], x = b.x * k, y = b.y * k, w = b.w * k, h = b.h * k;
    c.fillStyle = rgba(hc, a * 0.16); c.fillRect(x, y, w, h);
    c.strokeStyle = rgba(hc, a * 0.35); c.lineWidth = 6 * k; c.strokeRect(x + 1, y + 1, w - 2, h - 2);
    c.strokeStyle = rgba(hc, Math.min(1, a + 0.2)); c.lineWidth = 2.2 * k;
    c.strokeRect(x + 1.1 * k, y + 1.1 * k, w - 2.2 * k, h - 2.2 * k);
  }

  function paintSweep(c, f, s) {
    var W = f.canvas.width, H = f.canvas.height, x = -0.35 * W + s.pos * 1.7 * W, band = 0.22 * W;
    var g = c.createLinearGradient(x - band, 0, x + band, 0);
    g.addColorStop(0, "rgba(255,255,255,0)"); g.addColorStop(0.5, "rgba(255,255,255," + s.a + ")");
    g.addColorStop(1, "rgba(255,255,255,0)");
    c.save();
    c.transform(1, 0, -0.35, 1, 0.35 * H / 2, 0);        // a slanted band, as light falls on glass
    c.fillStyle = g; c.fillRect(x - band, 0, 2 * band, H);
    c.restore();
  }

  /* → the time of its next frame: 0 now (something moves), a later time (the glass rests until its next sweep),
     Infinity (still). */
  function paintFace(f, index, now) {
    var c = f.canvas.getContext("2d"), k = f.k, next = Infinity;
    c.clearRect(0, 0, f.canvas.width, f.canvas.height);
    f.boxes.forEach(function (b) {
      var d = devices[b.id];
      if (!d) { return; }
      d.entry.color = d.color(now);
      var fr = M.frame(d.entry, b, f.face, b.places, now, calm);
      if (fr.haze) { paintHaze(c, fr.haze, k); }
      fr.fans.forEach(function (fan) { paintFan(c, fan, k); });
      fr.lights.forEach(function (l) { paintLight(c, l, k); });
      if (fr.halo > 0) { paintHalo(c, b, d.entry.state, fr.halo, k); }
      if (fr.moving || d.easing(now)) { next = 0; }
    });
    if (!calm) {
      var s = M.sweep(now, index, false);
      if (s) { paintSweep(c, f, s); }
      next = Math.min(next, s ? 0 : now + M.sweepWait(now, index));
    }
    return next;
  }

  function frame() {
    raf = 0;
    if (doc.hidden) { return; }
    var now = Date.now();
    if (!M.due(now, drawn)) { raf = root.requestAnimationFrame(frame); return; }
    drawn = now;
    var next = Infinity;
    faces.forEach(function (f, i) {
      if (!f.visible) { return; }
      size(f);
      next = Math.min(next, paintFace(f, i, now));
    });
    if (next === 0) {
      raf = root.requestAnimationFrame(frame);
    } else if (next < Infinity) {
      root.clearTimeout(rest);
      rest = root.setTimeout(kick, Math.max(M.FRAME, next - now));
    }
  }

  function kick() {
    root.clearTimeout(rest);
    if (!raf && !doc.hidden) { raf = root.requestAnimationFrame(frame); }
  }

  // -- the values -------------------------------------------------------------------------------------------------

  function note(text) {
    doc.querySelectorAll("[data-live-note]").forEach(function (el) { el.textContent = text; });
  }

  function apply(got) {
    var now = Date.now();
    Object.keys(devices).forEach(function (id) { devices[id].set(got[id] || unknown(), now); });
    if (tipFor && tip && !tip.hidden) { words(tipFor); }
    kick();
  }

  function ask(src) {
    if (doc.hidden) { return; }
    root.fetch(src, {credentials: "same-origin", headers: {"Accept": "application/json"}, cache: "no-store"})
      .then(function (r) { if (!r.ok) { throw new Error(String(r.status)); } return r.json(); })
      .then(function (body) { failures = 0; lastOk = Date.now(); note(""); apply((body && body.devices) || {}); })
      .catch(function () {
        failures += 1;
        if (M.stale(failures)) {
          apply({});
          note(T("нет данных — {n} с", {n: Math.round((Date.now() - lastOk) / 1000)}));
        }
      });
  }

  // -- the tooltip ------------------------------------------------------------------------------------------------

  function rate(v) {
    if (v >= 1e9) { return T("{n} Гбит/с", {n: (v / 1e9).toFixed(1)}); }
    if (v >= 1e6) { return T("{n} Мбит/с", {n: (v / 1e6).toFixed(1)}); }
    return T("{n} кбит/с", {n: Math.round(v / 1e3)});
  }

  function liveLines(e) {
    var out = [], ports = e.ports || [], disks = e.disks || [], paths = e.paths || [];
    var power = {on: T("включено"), off: T("выключено")}[e.power] || T("питание неизвестно");
    var state = {ok: T("норма"), warn: T("внимание"), crit: T("авария")}[e.state] || T("нет данных");
    out.push(power + ", " + state);
    if (e.load !== null && e.load !== undefined) { out.push(T("нагрузка {n} %", {n: Math.round(e.load)})); }
    if (e.temp !== null && e.temp !== undefined) { out.push(Math.round(e.temp) + " °C"); }
    if (ports.length) {
      var up = ports.filter(function (p) { return p.link === true; }).length, bps = 0, any = false;
      ports.forEach(function (p) { if (p.bps !== null && p.bps !== undefined) { bps += p.bps; any = true; } });
      out.push(T("порты со связью: {up} из {total}", {up: up, total: ports.length}));
      if (any) { out.push(T("трафик: {what}", {what: rate(bps)})); }
    }
    var busy = disks.map(function (d) { return d.busy; })
      .filter(function (b) { return b !== null && b !== undefined; });
    if (busy.length) { out.push(T("диски заняты до {n} %", {n: Math.round(100 * Math.max.apply(null, busy))})); }
    if (paths.length) {
      var ok = 0, all = 0;
      paths.forEach(function (p) { ok += p.usable; all += p.total; });
      out.push(T("пути: {up} из {total} рабочих", {up: ok, total: all}));
      paths.forEach(function (p) {
        out.push(T("{name}: {up} из {total}", {name: p.node, up: p.usable, total: p.total}));
      });
    }
    return out;
  }

  function words(g) {                       // the tooltip's text: the device's words and its live values now
    var d = devices[g.getAttribute("data-id")];
    if (!d) { return false; }
    var base = (g.getAttribute("data-words") || "").split("\n");
    var lines = [base[0]].concat(liveLines(d.entry), base.slice(1));
    while (tip.firstChild) { tip.removeChild(tip.firstChild); }
    lines.forEach(function (s, i) {
      if (!s) { return; }
      var el = doc.createElement(i ? "div" : "b");
      el.textContent = s;
      tip.appendChild(el);
    });
    return true;
  }

  function showTip(g, x, y) {
    if (!tip) { return; }
    if (g !== tipFor || tip.hidden) {
      if (!words(g)) { return; }
      tipFor = g;
      tip.hidden = false;
    }
    var w = tip.offsetWidth, h = tip.offsetHeight, vw = root.innerWidth, vh = root.innerHeight;
    tip.style.left = Math.max(8, Math.min(x + 14, vw - w - 8)) + "px";
    tip.style.top = Math.max(8, y + 18 + h > vh ? y - h - 12 : y + 18) + "px";
  }

  function hideTip() { if (tip) { tip.hidden = true; } tipFor = null; }

  function devOf(el) { return el && el.closest ? el.closest("g.dev[data-id]") : null; }

  function tooltips() {
    tip = doc.querySelector(".rack-tip");
    if (!tip) { return; }
    doc.addEventListener("pointermove", function (ev) {
      var g = devOf(ev.target);
      if (g && !g.classList.contains("hidden")) { showTip(g, ev.clientX, ev.clientY); } else { hideTip(); }
    });
    doc.addEventListener("focusin", function (ev) {
      var g = ev.target && ev.target.querySelector ? ev.target.querySelector("g.dev[data-id]") : null;
      if (!g) { hideTip(); return; }
      var r = ev.target.getBoundingClientRect();         // where the focused link is on the screen, for the tooltip
      showTip(g, r.right - 40, r.top);
    });
    doc.addEventListener("focusout", hideTip);
    doc.addEventListener("keydown", function (ev) { if (ev.key === "Escape") { hideTip(); } });
  }

  // -- the hall: perspective or flat --------------------------------------------------------------------------------

  function flatView() {
    var hall = doc.querySelector(".rack-hall"), btn = doc.querySelector("[data-hall-flat]");
    if (!hall || !btn) { return; }
    function set(on, keep) {
      hall.classList.toggle("flat", on);
      btn.setAttribute("aria-pressed", on ? "true" : "false");
      if (keep) {
        try { root.localStorage.setItem(FLAT, on ? "1" : "0"); } catch (e) { /* not kept: a private window */ }
      }
      kick();
    }
    var saved = false;
    try { saved = root.localStorage.getItem(FLAT) === "1"; } catch (e) { saved = false; }
    set(saved, false);
    btn.addEventListener("click", function () { set(!hall.classList.contains("flat"), true); });
  }

  // -- start ------------------------------------------------------------------------------------------------------

  function start() {
    var seeds = initial();
    doc.querySelectorAll("svg.rack-face, svg.device-face").forEach(function (svg) { setup(svg, seeds); });
    if (!faces.length) { return; }
    if (root.IntersectionObserver) {
      var io = new root.IntersectionObserver(function (entries) {
        entries.forEach(function (en) {
          faces.forEach(function (f) { if (f.wrap === en.target) { f.visible = en.isIntersecting; } });
        });
        kick();
      }, {rootMargin: "120px"});
      faces.forEach(function (f) { f.visible = false; io.observe(f.wrap); });
    }
    tooltips();
    flatView();
    var live = doc.querySelector("[data-live-src]");
    var src = live && live.getAttribute("data-live-src");
    if (src) { root.setInterval(function () { ask(src); }, M.POLL); }
    doc.addEventListener("visibilitychange", function () {
      if (doc.hidden) {
        if (raf) { root.cancelAnimationFrame(raf); raf = 0; }
        root.clearTimeout(rest);
        return;
      }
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
