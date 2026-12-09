/* SPDX-License-Identifier: BUSL-1.1 */
/* The look of the page before it is drawn (docs/STAGE21.md §1). A person's own theme comes from the server already;
   «auto» follows the system: a dark one is «Линии логотипа», a light one «Объёмный реализм» — and changes with it. */
(function () {
  "use strict";
  var root = document.documentElement;
  var dark = window.matchMedia ? window.matchMedia("(prefers-color-scheme: dark)") : null;
  function set() {
    var theme = root.getAttribute("data-theme") || "auto";
    root.setAttribute("data-look", theme === "auto" ? (dark && dark.matches ? "lines" : "volume") : theme);
  }
  set();
  if (dark && dark.addEventListener) { dark.addEventListener("change", set); }
  // the cards come up once as the page opens (motion.js staggers them and ends it): named here, before the first
  // paint, so that nothing is shown and then hidden; never when the system asks for less motion
  var calm = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  if (!calm) { root.classList.add("motion"); }
})();
