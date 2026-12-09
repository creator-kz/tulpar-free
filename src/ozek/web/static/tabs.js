// SPDX-License-Identifier: BUSL-1.1
/* Ozek — the workspace: every section and every object of the console (a guest, a node, a storage, a
 * component, a station group, the console of a VM, a job…) opens in a tab of its own inside the same window, like the
 * tabs of a folder. The tabs live side by side — switching is instant, a VM console in a background tab stays
 * connected, a half-filled form waits — and the set of tabs survives a reload of the page (sessionStorage of this
 * browser tab). Inside a tab, the object's own sub-tabs, filters, pages of a list and forms stay in that tab; a link
 * to another object opens its tab (or brings it forward, if it is open). At most MAX_TABS: the tab unused longest
 * closes first.
 *
 * The window keeps the header and the menu; each tab is a frame with a console page drawn without them (frame.js).
 * Turned off on this computer by «Без вкладок» in the header (localStorage "ozek.tabs" = "off"); without
 * JavaScript, or turned off, the console shows one page at a time as before. Ctrl/⌘/middle click — the browser's own
 * new tab, as everywhere.
 */
(function () {
  "use strict";
  const T = window.ozekT || function (s) { return s; };    // the page's language (i18n.js)
  const PREF = "ozek.tabs";
  const KEY = "ozek.workspace";
  const MAX_TABS = 12;
  const SUFFIX = /\s+—\s+Tulpar VE$/;
  const DOWNLOAD = /\.(md|json|csv|txt|log|deb|iso|rdp|pdf|zip|gz|tgz|xz|zst|tar|yaml|yml|sha256|png|svg)$/i;

  function storage(kind) {
    try { return window[kind] || null; } catch (e) { return null; }
  }
  function load(kind, key) {
    try { const s = storage(kind); return s ? s.getItem(key) : null; } catch (e) { return null; }
  }
  function keep(kind, key, value) {
    try {
      const s = storage(kind);
      if (!s) return;
      if (value === null) s.removeItem(key); else s.setItem(key, value);
    } catch (e) { /* storage full or turned off: the workspace just is not remembered */ }
  }

  function local(href) {
    if (typeof href !== "string" || !href) return null;
    let u;
    try { u = new URL(href, location.href); } catch (e) { return null; }
    return u.origin === location.origin && (u.protocol === "https:" || u.protocol === "http:") ? u : null;
  }
  function pageOf(u) { return u.pathname + u.search + u.hash; }
  function pathOf(page) { return String(page).split(/[?#]/)[0]; }

  // A click on a link: null — the browser's own way (this tab: the same object, its sub-tabs, a download, a
  // modified click), {away: url} — another site, in a new window of the browser (not inside a tab of the console),
  // otherwise {url, title} of the page for a tab of its own.
  function leaving(ev, here) {
    if (ev.defaultPrevented || ev.button !== 0 || ev.ctrlKey || ev.metaKey || ev.shiftKey || ev.altKey) return null;
    const a = ev.target instanceof Element ? ev.target.closest("a[href]") : null;
    if (!a || a.hasAttribute("download") || a.hasAttribute("data-notab")) return null;
    const u = local(a.getAttribute("href"));
    if (!u) {
      let x = null;
      try { x = new URL(a.getAttribute("href"), location.href); } catch (e) { x = null; }
      return x && (x.protocol === "https:" || x.protocol === "http:") ? { away: x.href } : null;
    }
    if (u.pathname.startsWith("/api/") || DOWNLOAD.test(u.pathname)) return null;
    const title = (a.getAttribute("title") && !a.textContent.trim() ? a.getAttribute("title") : a.textContent)
      .replace(/\s+/g, " ").trim().slice(0, 80);
    if (a.target === "_blank") return { url: u, title: title };
    if (a.target && a.target !== "_self") return null;
    if (a.closest(".tabs")) return null;
    if (here !== null && u.pathname === here) return null;
    return { url: u, title: title };
  }

  let framed;
  try { framed = window.top !== window.self; } catch (e) { framed = true; }

  // -- a page inside a tab: links to other objects go to the workspace ------------------------------------------
  if (framed) {
    const workspace = function () {
      try { return window.top.OzekTabs || null; } catch (e) { return null; }
    };
    document.addEventListener("click", function (ev) {
      const ws = workspace();
      if (!ws) return;
      const to = leaving(ev, location.pathname);
      if (!to) return;
      ev.preventDefault();
      if (to.away) window.open(to.away, "_blank", "noopener");
      else ws.open(pageOf(to.url), to.title);
    });
    // a GET form leading to another page (a search) shows its result in a tab of its own
    document.addEventListener("submit", function (ev) {
      const ws = workspace();
      const f = ev.target;
      if (!ws || ev.defaultPrevented || !(f instanceof HTMLFormElement) || f.getAttribute("target")) return;
      if ((f.getAttribute("method") || "get").toLowerCase() !== "get") return;
      const u = local(f.getAttribute("action") || location.href);
      if (!u || u.pathname === location.pathname) return;
      ev.preventDefault();
      const q = new URLSearchParams();
      new FormData(f).forEach(function (v, k) { if (typeof v === "string") q.append(k, v); });
      u.search = q.toString();
      ws.open(pageOf(u), "");
    });
    return;
  }

  // -- the window: header, menu and the tabs ---------------------------------------------------------------------
  const html = document.documentElement;
  const main = document.getElementById("main");
  let header = document.querySelector("header.top");
  let side = document.querySelector("nav.side");
  if (!main || !side || !header) return;
  const enabled = load("localStorage", PREF) !== "off";

  function toggle() {
    let b = header.querySelector(".tabs-toggle");
    if (!b) {
      b = document.createElement("button");
      b.type = "button";
      b.className = "link light tabs-toggle";
      // before the user's menu, wherever it sits (1.18.0: a <details> whose summary is «.user» — inserting before
      // the summary itself threw, and the workspace never started)
      const menu = header.querySelector(".usermenu") || header.querySelector(".user");
      (menu ? menu.parentNode : header).insertBefore(b, menu);
    }
    b.textContent = enabled ? T("Без вкладок") : T("Вкладки");
    b.title = enabled ? T("Открывать страницы по одной, без вкладок (на этом компьютере)")
      : T("Открывать разделы и объекты во вкладках внутри этого окна");
  }
  toggle();
  document.addEventListener("click", function (ev) {
    const b = ev.target instanceof Element ? ev.target.closest(".tabs-toggle") : null;
    if (!b) return;
    ev.preventDefault();
    if (enabled) {
      keep("localStorage", PREF, "off");
      keep("sessionStorage", KEY, null);
      location.href = current() ? current().url : location.href;
    } else {
      keep("localStorage", PREF, null);
      location.reload();
    }
  });
  if (!enabled) return;

  const state = { tabs: [], active: null, seq: 0, clock: 0 };
  try {
    const s = JSON.parse(load("sessionStorage", KEY) || "null");
    if (s && Array.isArray(s.tabs)) {
      for (const t of s.tabs.slice(0, MAX_TABS)) {
        const u = t && typeof t.id === "string" && /^t\d{1,9}$/.test(t.id) ? local(t.url) : null;
        if (u && !state.tabs.some(function (x) { return x.id === t.id; })) {
          state.tabs.push({ id: t.id, url: pageOf(u), title: String(t.title || "").slice(0, 200),
                            nav: typeof t.nav === "string" ? t.nav.slice(0, 300) : null, used: 0 });
        }
      }
      state.seq = Math.max(Number(s.seq) || 0, ...state.tabs.map(function (t) { return Number(t.id.slice(1)); }));
      state.active = typeof s.active === "string" ? s.active : null;
    }
  } catch (e) { state.tabs = []; }

  // the messages of this request (flash) go to its tab; the page's own notes and the licence's line do not — the page
  // in the tab draws them itself (taking every «.msg» showed them twice)
  const flashes = Array.from(main.querySelectorAll(":scope > .msg[data-flash]"));
  const firstNav = side.querySelector("a.active");
  // the page itself is drawn in its tab: nothing of it stays here (its scripts find nothing to start)
  main.replaceChildren();
  const ws = document.createElement("div");
  ws.className = "workspace";
  const strip = document.createElement("div");
  strip.className = "tabstrip";
  strip.setAttribute("role", "tablist");
  strip.setAttribute("aria-label", T("Открытые вкладки"));
  const frames = document.createElement("div");
  frames.className = "tabframes";
  ws.append(strip, frames);
  main.after(ws);
  html.classList.add("tabs-ready");

  function current() {
    return state.tabs.find(function (t) { return t.id === state.active; }) || null;
  }
  function byId(id) {
    return state.tabs.find(function (t) { return t.id === id; }) || null;
  }
  function save() {
    keep("sessionStorage", KEY, JSON.stringify({
      v: 1, active: state.active, seq: state.seq,
      tabs: state.tabs.map(function (t) { return { id: t.id, url: t.url, title: t.title, nav: t.nav }; }),
    }));
  }

  function frameOf(t, create) {
    let f = document.getElementById("frame-" + t.id);
    if (!f && create) {
      f = document.createElement("iframe");
      f.id = "frame-" + t.id;
      f.name = "tab-" + t.id;
      f.className = "tab-frame";
      f.title = t.title || T("Вкладка");
      f.setAttribute("role", "tabpanel");
      f.setAttribute("aria-labelledby", "tab-" + t.id);
      f.setAttribute("allow", "fullscreen; clipboard-write");
      f.setAttribute("allowfullscreen", "");
      f.hidden = true;
      f.addEventListener("load", function () { loaded(t, f); });
      t.loading = true;
      f.src = t.url;
      frames.appendChild(f);
    }
    return f;
  }

  // the header and the menu as the server drew them for the page just loaded: alerts, the running operation,
  // the menu's counters stay current while the window itself is never reloaded
  function syncChrome(d) {
    const h = d.querySelector("header.top");
    const n = d.querySelector("nav.side");
    if (h) {
      header.replaceChildren(...Array.from(h.childNodes).map(function (c) { return document.importNode(c, true); }));
      toggle();
    }
    if (n) side.replaceChildren(...Array.from(n.childNodes).map(function (c) { return document.importNode(c, true); }));
    chrome();
  }
  // the menu marks the active tab's section; «Спросить ИИ» asks about the active tab's page
  function chrome() {
    const t = current();
    side.querySelectorAll("a.active").forEach(function (a) {
      a.classList.remove("active");
      a.removeAttribute("aria-current");
    });
    if (t && t.nav) {
      const a = Array.from(side.querySelectorAll("a[href]")).find(function (x) { return x.getAttribute("href") === t.nav; });
      if (a) { a.classList.add("active"); a.setAttribute("aria-current", "page"); }
    }
    const ask = header.querySelector("a.ask-ai");
    if (ask && t) ask.setAttribute("href", "/ai/chat?from=" + encodeURIComponent(pathOf(t.url)));
  }

  function loaded(t, f) {
    t.loading = false;
    let w = null;
    let d = null;
    let loc = null;
    try { w = f.contentWindow; d = f.contentDocument; loc = w.location; } catch (e) { render(); return; }
    if (!w || !d || !loc || loc.origin !== location.origin) { render(); return; }
    if (loc.pathname === "/login") {           // the session ended: sign in again, then back to this tab
      save();
      location.href = "/login?next=" + encodeURIComponent(t.url);
      return;
    }
    t.url = loc.pathname + loc.search + loc.hash;
    t.title = (d.title || "").replace(SUFFIX, "").trim().slice(0, 200) || t.title || t.url;
    const na = d.querySelector("nav.side a.active");
    t.nav = na ? na.getAttribute("href") : t.nav;
    f.title = t.title;
    if (t.flashes && t.flashes.length) {          // messages of the window's own first page, shown in its tab
      const m = d.getElementById("main");
      if (m) t.flashes.slice().reverse().forEach(function (x) { m.prepend(d.importNode(x, true)); });
      t.flashes = null;
    }
    const titleEl = d.querySelector("title");
    if (titleEl && "MutationObserver" in window) {   // a page renaming itself (a VM console: the guest's name)
      new MutationObserver(function () {
        t.title = (d.title || "").replace(SUFFIX, "").trim().slice(0, 200) || t.title;
        if (t.id === state.active) document.title = d.title;
        render();
        save();
      }).observe(titleEl, { childList: true, characterData: true, subtree: true });
    }
    syncChrome(d);
    if (t.id === state.active) {
      history.replaceState(null, "", t.url);
      document.title = d.title || document.title;
      document.dispatchEvent(new CustomEvent("ozek:page", { detail: { url: t.url } }));   // the tree shows it (inv.js)
    }
    render();
    save();
  }

  function render() {
    const have = new Map(Array.from(strip.children).map(function (el) { return [el.getAttribute("data-tab"), el]; }));
    state.tabs.forEach(function (t, i) {
      let el = have.get(t.id);
      if (!el) {
        el = document.createElement("div");
        el.className = "tab";
        el.id = "tab-" + t.id;
        el.setAttribute("data-tab", t.id);
        el.setAttribute("role", "tab");
        el.setAttribute("aria-controls", "frame-" + t.id);
        const label = document.createElement("span");
        label.className = "tab-label";
        const x = document.createElement("button");
        x.type = "button";
        x.className = "tab-close";
        x.tabIndex = -1;
        x.textContent = "×";
        el.append(label, x);
      }
      have.delete(t.id);
      const on = t.id === state.active;
      el.setAttribute("aria-selected", on ? "true" : "false");
      el.tabIndex = on ? 0 : -1;
      el.classList.toggle("loading", !!t.loading);
      const name = t.title || pathOf(t.url);
      el.title = name;
      el.firstChild.textContent = name;
      el.lastChild.setAttribute("aria-label", T("Закрыть вкладку «{name}»", { name: name }));
      if (strip.children[i] !== el) strip.insertBefore(el, strip.children[i] || null);
    });
    have.forEach(function (el) { el.remove(); });
  }

  function activate(t, focus) {
    state.active = t.id;
    t.used = ++state.clock;
    const f = frameOf(t, true);
    state.tabs.forEach(function (x) {
      const fx = frameOf(x, false);
      if (fx) fx.hidden = x !== t;
    });
    history.replaceState(null, "", t.url);
    document.title = (t.title || "Tulpar VE") + " — Tulpar VE";
    document.dispatchEvent(new CustomEvent("ozek:page", { detail: { url: t.url } }));
    chrome();
    render();
    save();
    const el = document.getElementById("tab-" + t.id);
    if (el) {
      el.scrollIntoView({ block: "nearest", inline: "nearest" });
      if (focus) el.focus();
    }
    return f;
  }

  function close(t) {
    const i = state.tabs.indexOf(t);
    if (i < 0) return;
    state.tabs.splice(i, 1);
    const f = frameOf(t, false);
    if (f) f.remove();
    if (!state.tabs.length) { open("/", T("Обзор")); return; }
    if (state.active === t.id) activate(state.tabs[Math.min(i, state.tabs.length - 1)]);
    else { render(); save(); }
  }

  function navigate(t, page) {
    t.url = page;
    const f = frameOf(t, false);
    if (f) {
      t.loading = true;
      f.src = page;
    }
  }

  // the page for a tab: the tab of the same object brought forward (sent to the page asked, when the link names a
  // particular view of it), otherwise a new tab next to the active one
  function open(page, title) {
    const u = local(page);
    if (!u) return null;
    const want = pageOf(u);
    let t = state.tabs.find(function (x) { return pathOf(x.url) === u.pathname; });
    if (t) {
      if ((u.search || u.hash) && want !== t.url) navigate(t, want);
      activate(t);
      return t;
    }
    t = { id: "t" + (++state.seq), url: want, title: String(title || "").slice(0, 200), nav: null, used: 0 };
    const at = state.tabs.findIndex(function (x) { return x.id === state.active; });
    state.tabs.splice(at + 1, 0, t);
    while (state.tabs.length > MAX_TABS) {
      const old = state.tabs.filter(function (x) { return x !== t && x.id !== state.active; })
        .sort(function (a, b) { return a.used - b.used; })[0];
      if (!old) break;
      state.tabs.splice(state.tabs.indexOf(old), 1);
      const fo = frameOf(old, false);
      if (fo) fo.remove();
    }
    activate(t);
    return t;
  }

  strip.addEventListener("click", function (ev) {
    const el = ev.target instanceof Element ? ev.target.closest(".tab") : null;
    const t = el ? byId(el.getAttribute("data-tab")) : null;
    if (!t) return;
    if (ev.target.closest(".tab-close")) close(t); else activate(t, true);
  });
  strip.addEventListener("auxclick", function (ev) {
    const el = ev.target instanceof Element ? ev.target.closest(".tab") : null;
    const t = el ? byId(el.getAttribute("data-tab")) : null;
    if (t && ev.button === 1) { ev.preventDefault(); close(t); }
  });
  // a mouse wheel scrolls a long row of tabs sideways
  strip.addEventListener("wheel", function (ev) {
    if (Math.abs(ev.deltaY) > Math.abs(ev.deltaX) && strip.scrollWidth > strip.clientWidth) {
      strip.scrollLeft += ev.deltaY;
      ev.preventDefault();
    }
  }, { passive: false });
  strip.addEventListener("keydown", function (ev) {
    const t = current();
    if (!t) return;
    const i = state.tabs.indexOf(t);
    const go = { ArrowLeft: i - 1, ArrowRight: i + 1, Home: 0, End: state.tabs.length - 1 }[ev.key];
    if (go !== undefined) {
      ev.preventDefault();
      activate(state.tabs[Math.max(0, Math.min(state.tabs.length - 1, go))], true);
    } else if (ev.key === "Delete") {
      ev.preventDefault();
      close(t);
      const n = current();
      if (n) { const el = document.getElementById("tab-" + n.id); if (el) el.focus(); }
    }
  });
  // the header and the menu: every console link opens its tab (or brings it forward)
  document.addEventListener("click", function (ev) {
    if (ev.target instanceof Element && ev.target.closest(".tabstrip, .tabs-toggle")) return;
    const to = leaving(ev, null);
    if (!to) return;
    ev.preventDefault();
    if (to.away) window.open(to.away, "_blank", "noopener");
    else open(pageOf(to.url), to.title);
  });
  // signing out forgets the tabs of this window
  document.addEventListener("submit", function (ev) {
    const f = ev.target;
    if (f instanceof HTMLFormElement && (f.getAttribute("action") || "") === "/logout") keep("sessionStorage", KEY, null);
  });

  window.OzekTabs = { open: open };

  // this page's own tab (a tab of the same object, if one is open, follows the address)
  const here = pageOf(new URL(location.href));
  let first = state.tabs.find(function (x) { return pathOf(x.url) === location.pathname; });
  if (first) {
    first.url = here;
  } else {
    first = { id: "t" + (++state.seq), url: here, title: (document.title || "").replace(SUFFIX, "").trim(),
              nav: firstNav ? firstNav.getAttribute("href") : null, used: 0 };
    const at = state.tabs.findIndex(function (x) { return x.id === state.active; });
    state.tabs.splice(at < 0 ? state.tabs.length : at + 1, 0, first);
    while (state.tabs.length > MAX_TABS) state.tabs.splice(state.tabs[0] === first ? 1 : 0, 1);
  }
  first.flashes = flashes;
  render();
  activate(first);
})();
