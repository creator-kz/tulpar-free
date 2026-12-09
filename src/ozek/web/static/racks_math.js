/* SPDX-License-Identifier: BUSL-1.1 */
/* The live layer's frame model (1.52.0–1.53.0, docs/superpowers/specs/2026-12-09-device-visualization-design.md §6.4):
   what each light, fan and haze of a device is at a moment, from the values the console has — pure arithmetic, no
   DOM, tested under Node (tests/unit/ozek/test_racks_math_js.py); racks.js paints it.

   Power — a steady light (green on, dark off, grey unknown); «внимание» and «авария» — a halo breathing every 2.4 and
   1.2 s. Ports (rear) — dark without a link, grey when unknown, green with one, flickering with traffic (faster and
   busier the more of the link's speed it uses); disks (front) — blue, flickering with their busy share; a node's load
   — six segments of a meter, and its fans turning faster; heat from 70 °C — a haze over the device, fuller to 90 °C
   (half of it on the front: the hot air leaves at the rear); a storage — one light per node with paths to it (green,
   amber, red). The sweep of light across the glass is the one decoration. Nothing flickers that is not a value; with
   «less motion» nothing flickers, turns, wobbles or sweeps — the values stand as steady lights.

   Places: a drawing names its ports, bays and fans (data-port, data-bay, data-fan); a photo does not — its lights
   stand on a bar along the bottom of the device. Units are those of the drawing (1U = 41.4). */
(function (root) {
  "use strict";
  var COLORS = {on: [58, 222, 120], off: [34, 38, 44], unknown: [128, 136, 146]};
  var HALO = {warn: [255, 178, 36], crit: [255, 58, 52]};
  var PERIOD = {warn: 2400, crit: 1200};
  var EASE = 600, POLL = 5000, GIVE_UP = 3, FRAME = 33;     // ~30 frames a second, not the display's 60
  var LINK = [58, 222, 120], DARK = [26, 30, 34], GREY = [128, 136, 146], DISK = [90, 200, 255];
  var PATH = {ok: [58, 222, 120], warn: [255, 178, 36], crit: [255, 58, 52]};
  var HOT_FROM = 70, HOT_FULL = 90;                          // °C
  var SWEEP = 14000, STAGGER = 900, SWEEP_SHOW = 0.3, SWEEP_TOP = 0.10;
  var BAR = {x: 22, w: 5, h: 3.2, step: 8, bottom: 6.5};
  var METER_N = 6, METER_W = 4, METER_GAP = 1.6, METER_END = 24;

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

  function known(v) { return v !== null && v !== undefined && isFinite(v); }

  function hash(text) {                       // FNV-1a, 32 bits
    var h = 0x811c9dc5;
    text = String(text);
    for (var i = 0; i < text.length; i++) { h ^= text.charCodeAt(i); h = Math.imul(h, 0x01000193) >>> 0; }
    return h >>> 0;
  }

  function rnd(n) {                           // one step of mulberry32: [0, 1)
    var t = (n + 0x6D2B79F5) >>> 0;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  }

  function activity(bps, speedMbps) {
    if (!known(bps) || bps < 1000) { return {hz: 0, duty: 0}; }
    var r = Math.sqrt(Math.min(1, bps / ((speedMbps > 0 ? speedMbps : 1000) * 1e6)));
    return {hz: 3 + 9 * r, duty: 0.35 + 0.5 * r};
  }

  function diskActivity(busy) {
    if (!known(busy) || busy < 0.005) { return {hz: 0, duty: 0}; }
    var b = Math.min(1, busy);
    return {hz: 2 + 10 * b, duty: 0.2 + 0.7 * b};
  }

  function blink(seed, t, act, calm) {
    if (!act || !(act.hz > 0)) { return 0; }
    if (calm) { return 1; }
    var slot = Math.floor(t * act.hz / 1000);
    return rnd((seed ^ slot) >>> 0) < act.duty ? 1 : 0;
  }

  function heat(temp, face) {
    if (!known(temp) || temp <= HOT_FROM) { return 0; }
    var k = Math.min(1, (temp - HOT_FROM) / (HOT_FULL - HOT_FROM));
    return face === "rear" ? k : k * 0.5;
  }

  function fanTurns(load) { return known(load) ? 0.2 + 1.3 * Math.max(0, Math.min(100, load)) / 100 : 0; }

  function loadSegments(load) {
    return known(load) ? Math.round(METER_N * Math.max(0, Math.min(100, load)) / 100) : -1;
  }

  function sweep(t, index, calm) {
    if (calm) { return null; }
    var ph = ((t + index * STAGGER) % SWEEP) / SWEEP;
    if (ph >= SWEEP_SHOW) { return null; }
    var pos = ph / SWEEP_SHOW;
    return {pos: pos, a: SWEEP_TOP * Math.sin(Math.PI * pos)};
  }

  function sweepWait(t, index) {             // ms until the glass of face ``index`` sweeps again (0: it sweeps now)
    var ph = (t + index * STAGGER) % SWEEP;
    return ph < SWEEP * SWEEP_SHOW ? 0 : SWEEP - ph;
  }

  function light(at, rgb, a, glow, round) {
    return {x: at.x, y: at.y, w: at.w, h: at.h, rgb: rgb, a: a, glow: !!glow, round: !!round};
  }

  function onBar(box, i) {
    return {x: box.x + BAR.x + i * BAR.step, y: box.y + box.h - BAR.bottom, w: BAR.w, h: BAR.h};
  }

  function corner(p, bottomRight) {          // a port's light at its top left corner, a bay's at its bottom right
    return bottomRight ? {x: p.x + p.w - 6, y: p.y + p.h - 5, w: 3.5, h: 2.4}
                       : {x: p.x + 1, y: p.y + 1, w: 3.5, h: 2.4};
  }

  function flicker(rgb, act, seed, t, calm, at) {
    var a = calm ? 1 : (blink(seed, t, act, false) ? 1 : 0.25);
    return {l: light(at, rgb, a, a >= 0.9), moving: !calm};
  }

  function portLight(port, at, seed, t, calm) {
    if (port.link === false) { return {l: light(at, DARK, 0.9), moving: false}; }
    if (port.link !== true) { return {l: light(at, GREY, 0.35), moving: false}; }
    var act = activity(port.bps, port.speed);
    return act.hz > 0 ? flicker(LINK, act, seed, t, calm, at) : {l: light(at, LINK, 0.9, true), moving: false};
  }

  function diskLight(disk, at, seed, t, calm) {
    if (!known(disk.busy)) { return {l: light(at, GREY, 0.3), moving: false}; }
    var act = diskActivity(disk.busy);
    return act.hz > 0 ? flicker(DISK, act, seed, t, calm, at) : {l: light(at, DISK, 0.18), moving: false};
  }

  function meter(box, load, out) {
    var lit = loadSegments(load);
    if (lit < 0) { return; }
    var x0 = box.x + box.w - METER_END - (METER_N * METER_W + (METER_N - 1) * METER_GAP);
    var y = box.y + box.h - BAR.bottom;
    for (var k = 0; k < METER_N; k++) {
      var share = (k + 1) / METER_N;
      var rgb = share <= 0.6 ? PATH.ok : (share <= 0.85 ? PATH.warn : PATH.crit);
      var at = {x: x0 + k * (METER_W + METER_GAP), y: y, w: METER_W, h: BAR.h};
      out.push(k < lit ? light(at, rgb, 0.95, true) : light(at, DARK, 0.6));
    }
  }

  function rearLights(entry, box, places, t, calm, lights) {
    var moving = false;
    (entry.ports || []).forEach(function (port, i) {
      var at = places.ports && places.ports[i] ? corner(places.ports[i], false) : onBar(box, i);
      var r = portLight(port, at, hash(box.id + ":p" + i), t, calm);
      lights.push(r.l);
      moving = moving || r.moving;
    });
    if (box.kind === "storage") {
      (entry.paths || []).forEach(function (p, i) {
        lights.push(light(onBar(box, i), PATH[p.state] || GREY, 0.95, true));
      });
    }
    return moving;
  }

  function frontLights(entry, box, places, t, calm, lights) {
    var moving = false;
    (entry.disks || []).forEach(function (disk, i) {
      var at = places.bays && places.bays[i] ? corner(places.bays[i], true) : onBar(box, i);
      var r = diskLight(disk, at, hash(box.id + ":d" + i), t, calm);
      lights.push(r.l);
      moving = moving || r.moving;
    });
    if (box.kind === "node") { meter(box, entry.load, lights); }
    return moving;
  }

  /* entry: the device's live state (/racks/state) and, from the painter, ``color`` — its eased power colour;
     box: {id, kind, x, y, w, h}; places: {ports: [{x, y, w, h}], bays: […], fans: [{cx, cy, r}]} of a drawing or
     null (a photo). → {lights: [{x, y, w, h, rgb, a, glow, round}], fans: [{cx, cy, r, angle}], haze: {x, y, w, h,
     a, phase} | null, halo: alpha, moving: does the next frame differ}. */
  function frame(entry, box, face, places, t, calm) {
    entry = entry || {power: "unknown", state: "unknown"};
    places = places || {ports: [], bays: [], fans: []};
    var col = entry.color || ledColor(entry.power), lit = entry.power === "on";
    var lights = [light({x: box.x + 3.2, y: box.y + 11, w: 3, h: Math.max(0, box.h - 14)}, col, lit ? 0.9 : 0.55),
                  light({x: box.x + 2.1, y: box.y + 4.9, w: 5.2, h: 5.2}, lit ? blend(col, [255, 255, 255], 0.25) : col,
                        1, lit, true)];
    var moving = face === "rear" ? rearLights(entry, box, places, t, calm, lights)
                                 : frontLights(entry, box, places, t, calm, lights);
    var turns = fanTurns(entry.load);
    var fans = (places.fans || []).map(function (f) {
      return {cx: f.cx, cy: f.cy, r: f.r, angle: calm ? 0 : (2 * Math.PI * turns * t / 1000) % (2 * Math.PI)};
    });
    moving = moving || (!calm && turns > 0 && fans.length > 0);
    var k = heat(entry.temp, face), haze = null;
    if (k > 0) {
      haze = {x: box.x, y: box.y - 8, w: box.w, h: box.h * 0.6 + 8, a: 0.3 * k,
              phase: calm ? 0 : (t / 1400) % (2 * Math.PI)};
      moving = moving || !calm;
    }
    moving = moving || (!calm && !!PERIOD[entry.state]);
    return {lights: lights, fans: fans, haze: haze, halo: haloAlpha(entry.state, t, calm), moving: moving};
  }

  var api = {ledColor: ledColor, haloAlpha: haloAlpha, blend: blend, stale: stale, due: due, hash: hash,
             activity: activity, diskActivity: diskActivity, blink: blink, heat: heat, fanTurns: fanTurns,
             loadSegments: loadSegments, sweep: sweep, sweepWait: sweepWait, frame: frame, PERIOD: PERIOD,
             FRAME: FRAME, EASE: EASE, POLL: POLL, GIVE_UP: GIVE_UP, HALO: HALO};
  if (typeof module !== "undefined" && module.exports) { module.exports = api; return; }
  root.ozekRacksMath = api;
})(typeof window !== "undefined" ? window : this);
