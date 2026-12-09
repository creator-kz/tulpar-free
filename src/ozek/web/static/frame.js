// SPDX-License-Identifier: BUSL-1.1
/* Ozek: a page drawn inside a workspace tab (see tabs.js) shows no header and no menu of its own — the
 * workspace around it has them. Loaded before the page is drawn, so neither ever flashes. */
(function () {
  "use strict";
  try {
    if (window.top !== window.self) document.documentElement.classList.add("in-tab");
  } catch (e) { /* a foreign top window: its own page, drawn as usual */ }
})();
