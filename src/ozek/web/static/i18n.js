// SPDX-License-Identifier: BUSL-1.1
/* ozekT(text, values): a text of the scripts in the page's language — on the console's pages and the VDI portal's.
 * The page puts the translations into a JSON block (#ozek-i18n; none in Russian: the scripts carry it —
 * ozek/web/js_texts.py lists the texts); a {name} is filled from values. */
window.ozekT = function (text, values) {
  "use strict";
  var table = window.ozekT.table;
  if (!table) {
    var el = document.getElementById("ozek-i18n");
    table = {};
    try { if (el) table = JSON.parse(el.textContent) || {}; } catch (e) { table = {}; }
    if (el || document.readyState !== "loading") window.ozekT.table = table;
  }
  var out = Object.prototype.hasOwnProperty.call(table, text) ? String(table[text]) : text;
  if (values) {
    out = out.replace(/\{(\w+)\}/g, function (m, k) {
      return Object.prototype.hasOwnProperty.call(values, k) ? String(values[k]) : m;
    });
  }
  return out;
};
