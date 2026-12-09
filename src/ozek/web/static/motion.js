/* SPDX-License-Identifier: BUSL-1.1 */
/* The motion of the console (docs/STAGE21.md §3): when a page opens its cards come up one after another (look.js
   names the motion before the first paint, this staggers the cards and ends it); the animations rest while the tab is
   hidden; with «less motion» asked by the system nothing moves. Styles change through the CSSOM only (the CSP forbids
   style attributes). */
(function () {
  "use strict";
  var root = document.documentElement;
  var calm = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  document.addEventListener("visibilitychange", function () { root.classList.toggle("paused", document.hidden); });
  if (calm) { root.classList.add("calm"); root.classList.remove("motion"); return; }

  var i = 0;
  document.querySelectorAll("main .card, main .tile, main .status-banner, main .scene").forEach(function (el) {
    el.style.setProperty("--i", String(Math.min(i++, 14)));
  });
  window.setTimeout(function () { root.classList.remove("motion"); }, 1800);
})();
