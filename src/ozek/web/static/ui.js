// SPDX-License-Identifier: BUSL-1.1
/* Ozek — progressive enhancement only: every page and form also works without this script.
 *  [data-refresh="<seconds>"] + [data-src="<url>"]  periodically replaces the element with server-rendered HTML
 *  [data-joblog="<job id>"]                          streams a job log (JSON API) and updates [data-jobstate]
 *  form[data-confirm="<text>"]                       asks for confirmation before submit
 *  input[data-match="<value>"] + [data-match-target] enables the submit button only when the typed value matches
 *                     (+ [data-match-when="<checkbox name>"]: only while that checkbox of the form is checked)
 *  select[data-autosubmit]                           submits its form on change
 *  button[data-copy="<text>"]                        copies the text to the clipboard (hidden without JavaScript)
 * The workspace of tabs is tabs.js (frame.js marks a page drawn inside a tab).
 */
(function () {
  "use strict";
  const T = window.ozekT || function (s) { return s; };    // the page's language (i18n.js)

  function copyFallback(text) {
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.setAttribute("readonly", "");
    ta.className = "visually-hidden";
    document.body.appendChild(ta);
    ta.select();
    let ok = false;
    try { ok = document.execCommand("copy"); } catch (e) { ok = false; }
    ta.remove();
    return ok;
  }

  function copyText(text) {
    if (navigator.clipboard && window.isSecureContext) {
      return navigator.clipboard.writeText(text).catch(function () {
        if (!copyFallback(text)) throw new Error("copy failed");
      });
    }
    return copyFallback(text) ? Promise.resolve() : Promise.reject(new Error("copy failed"));
  }

  function copyButton(btn) {
    if (btn.getAttribute("data-copy-ready")) return;  // setup() runs again for refreshed blocks
    btn.setAttribute("data-copy-ready", "1");
    const label = btn.textContent;
    btn.hidden = false;
    btn.addEventListener("click", function () {
      copyText(btn.getAttribute("data-copy") || "").then(function () {
        btn.textContent = T("Скопировано");
        btn.setAttribute("data-copied", "1");
      }, function () {
        btn.textContent = T("Не скопировано — выделите текст");
      }).then(function () {
        setTimeout(function () { btn.textContent = label; }, 1500);
      });
    });
  }

  // a page in a background tab of the workspace (tabs.js) does not poll: it catches up when shown
  function hiddenTab() {
    try { return !!(window.frameElement && window.frameElement.hidden); } catch (e) { return false; }
  }

  function refresh(el) {
    const url = el.getAttribute("data-src");
    const secs = Math.max(5, parseInt(el.getAttribute("data-refresh"), 10) || 30);
    if (!url) return;
    setTimeout(async function tick() {
      if (document.hidden || hiddenTab()) { setTimeout(tick, secs * 1000); return; }
      try {
        // an automatic refresh is no activity of the person: the session still idles out (AUTH-06)
        const r = await fetch(url, { credentials: "same-origin", headers: { "X-Fragment": "1", "X-Tulpar-Background": "1" } });
        if (r.status === 401 || r.redirected) { location.reload(); return; }
        if (r.ok) {
          const html = await r.text();
          const tpl = document.createElement("template");
          tpl.innerHTML = html.trim();
          const fresh = tpl.content.firstElementChild;
          if (fresh) { el.replaceWith(fresh); setup(fresh.parentNode || document); return; }
        }
      } catch (e) { /* network hiccup: retry later */ }
      setTimeout(tick, secs * 1000);
    }, secs * 1000);
  }

  function joblog(el) {
    const id = el.getAttribute("data-joblog");
    if (!id) return;
    let offset = parseInt(el.getAttribute("data-offset") || "0", 10);
    const stateEl = document.querySelector("[data-jobstate]");
    const progressEl = document.querySelector("[data-jobprogress]");
    const phaseEl = document.querySelector("[data-jobphase]");
    const cancelEl = document.querySelector("[data-jobcancel]");
    async function tick() {
      try {
        const bg = { credentials: "same-origin", headers: { "X-Tulpar-Background": "1" } };
        const st = await (await fetch("/api/jobs/" + encodeURIComponent(id), bg)).json();
        const lg = await (await fetch("/api/jobs/" + encodeURIComponent(id) + "/log?offset=" + offset, bg)).json();
        if (lg && typeof lg.text === "string") {
          offset = lg.offset;
          if (lg.text) {
            const atEnd = el.scrollTop + el.clientHeight >= el.scrollHeight - 30;
            el.appendChild(document.createTextNode(lg.text));
            if (atEnd) el.scrollTop = el.scrollHeight;
          }
        }
        if (st && st.status) {
          if (stateEl) { stateEl.textContent = { succeeded: T("успешно"), failed: T("ошибка"), running: T("выполняется"), queued: T("в очереди"), cancelled: T("отменено") }[st.status] || st.status;
            stateEl.className = "badge " + ({ succeeded: "ok", failed: "crit", running: "run", queued: "muted", cancelled: "warn" }[st.status] || "muted"); }
          if (progressEl) progressEl.value = st.progress || 0;
          if (phaseEl) phaseEl.textContent = (st.phase || "") + (st.detail ? " — " + st.detail : "") + (st.error ? " — " + st.error : "");
          if (["succeeded", "failed", "cancelled"].includes(st.status)) {
            if (cancelEl) cancelEl.hidden = true;
            // reload once: the server renders the result (protocol link, component state, full log)
            setTimeout(function () { location.reload(); }, 700);
            return;
          }
        }
      } catch (e) { /* retry */ }
      setTimeout(tick, 1500);
    }
    el.scrollTop = el.scrollHeight;
    tick();
  }

  function setup(root) {
    root.querySelectorAll("[data-refresh]").forEach(refresh);
    // 1.21.0: a word for the value of a tile (HEALTH_WARN, «не используется») is smaller than a number (themes.css)
    root.querySelectorAll(".tile .v").forEach(function (v) { v.classList.toggle("long", v.textContent.trim().length > 9); });
    root.querySelectorAll("[data-joblog]").forEach(joblog);
    root.querySelectorAll("form[data-confirm]").forEach(function (f) {
      f.addEventListener("submit", function (ev) { if (!window.confirm(f.getAttribute("data-confirm"))) ev.preventDefault(); });
    });
    root.querySelectorAll("input[data-match]").forEach(function (inp) {
      const btn = document.getElementById(inp.getAttribute("data-match-target"));
      if (!btn) return;
      const when = inp.getAttribute("data-match-when");
      const gate = when && inp.form ? inp.form.querySelector("input[name='" + when + "']") : null;
      const initial = btn.disabled;
      const upd = function () {
        btn.disabled = initial || ((!gate || gate.checked) && inp.value !== inp.getAttribute("data-match"));
      };
      inp.addEventListener("input", upd);
      if (gate) gate.addEventListener("change", upd);
      upd();
    });
    root.querySelectorAll("button[data-copy]").forEach(copyButton);
    root.querySelectorAll("select[data-autosubmit]").forEach(function (s) {
      s.addEventListener("change", function () { s.form.submit(); });
    });
    root.querySelectorAll("[data-show-when]").forEach(function (el) {
      const [name, value] = el.getAttribute("data-show-when").split("=");
      const inputs = document.querySelectorAll("input[name='" + name + "']");
      const upd = function () { const c = document.querySelector("input[name='" + name + "']:checked"); el.hidden = !c || c.value !== value; };
      inputs.forEach(function (i) { i.addEventListener("change", upd); }); upd();
    });
  }

  // «☰ Меню» (1.18.0: at every width — the left of the frame is the inventory tree): the sections open over the page;
  // a section chosen in it (a tab), a click beside it or Esc close it. The header may be replaced by the workspace
  // (tabs.js), so the handlers are on the document.
  function menu(open) {
    const html = document.documentElement;
    const header = document.querySelector("header.top");
    if (open && header) html.style.setProperty("--hdr-h", header.getBoundingClientRect().height + "px");
    html.classList.toggle("menu-open", open);
    document.querySelectorAll(".menu-toggle").forEach(function (b) { b.setAttribute("aria-expanded", open ? "true" : "false"); });
  }
  document.addEventListener("click", function (ev) {
    const t = ev.target instanceof Element ? ev.target : null;
    const opened = document.documentElement.classList.contains("menu-open");
    if (t && t.closest(".menu-toggle")) {
      ev.preventDefault();
      menu(!opened);
      if (!opened) { const first = document.querySelector("nav.side a[href]"); if (first) first.focus({ preventScroll: true }); }
      return;
    }
    if (!opened) return;
    if (t && t.closest("nav.side")) { if (t.closest("a[href]")) menu(false); return; }
    if (t && t.closest("header.top")) { menu(false); return; }
    ev.preventDefault();      // a click on the dimmed page only closes the menu
    menu(false);
  }, true);
  document.addEventListener("keydown", function (ev) {
    if (ev.key === "Escape" && document.documentElement.classList.contains("menu-open")) {
      menu(false);
      const b = document.querySelector(".menu-toggle");
      if (b) b.focus();
    }
  });

  document.addEventListener("DOMContentLoaded", function () { setup(document); });
})();
