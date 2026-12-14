// SPDX-License-Identifier: BUSL-1.1
/* Ozek 1.18.0 (docs/STAGE18.md §3): the frame like the vSphere Client.
 * - the inventory tree in four views — a branch is read when it is opened (/api/ui/tree/<view>?id=…), what was open
 *   stays open across the pages of the session; the keyboard (arrows, Home, End, Enter) and ARIA's tree roles;
 * - the menu of an object's actions — the right button in the tree, «Действия» on an object's page
 *   (/api/ui/actions?id=…): a page opens, an operation is the form its page posts, with the session's CSRF token;
 * - the suggestions of the header's search (/api/ui/search?q=…), the search page without JavaScript;
 * - the panel of recent tasks and alarms — two tabs, folded or not (this computer), refreshed every 10 s.
 * DOM nodes and text only: no markup from strings, no code from strings, only paths of the console's own origin. */
(function () {
  "use strict";
  const T = window.ozekT || function (s) { return s; };    // the page's language (i18n.js)
  const html = document.documentElement;
  const inTab = html.classList.contains("in-tab");        // a page of a workspace tab: the window has the frame
  const SVG = "http://www.w3.org/2000/svg";
  const ITEM = 'li[role="treeitem"]';

  function el(tag, cls, text) {
    const e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined && text !== null) e.textContent = String(text);
    return e;
  }
  function icon(name) {
    const svg = document.createElementNS(SVG, "svg");
    svg.setAttribute("class", "ico");
    svg.setAttribute("aria-hidden", "true");
    const use = document.createElementNS(SVG, "use");
    use.setAttribute("href", "/ui/icons.svg#" + String(name).replace(/[^a-z0-9-]/g, ""));
    svg.appendChild(use);
    return svg;
  }
  function kept(kind, key, value) {
    try {
      const s = window[kind];
      if (value === undefined) return s.getItem(key);
      if (value === null) s.removeItem(key); else s.setItem(key, value);
    } catch (e) { /* storage off (a private window): the frame works without memory */ }
    return null;
  }
  function local(href) {          // a path of the console's own origin
    return typeof href === "string" && href.charAt(0) === "/" && href.charAt(1) !== "/" && href.charAt(1) !== "\\";
  }
  function getJSON(url, background) {
    const headers = { "Accept": "application/json" };
    if (background) headers["X-Tulpar-Background"] = "1";   // a poll is no activity of the person (AUTH-06)
    return fetch(url, { credentials: "same-origin", headers: headers }).then(function (r) {
      if (r.redirected && new URL(r.url).pathname === "/login") throw new Error(T("требуется вход"));
      if (!r.ok) throw new Error(String(r.status));
      return r.json();
    });
  }
  function place(box, x, y) {      // a floating box kept inside the window
    box.style.left = "0px";
    box.style.top = "0px";
    const w = box.offsetWidth, h = box.offsetHeight;
    box.style.left = Math.max(4, Math.min(x, window.innerWidth - w - 4)) + "px";
    box.style.top = Math.max(4, Math.min(y, window.innerHeight - h - 4)) + "px";
  }

  // --- the menu of an object's actions -------------------------------------------------------------------------
  let menuBox = null;
  function closeMenu() {
    if (menuBox) { menuBox.remove(); menuBox = null; }
  }
  function submit(action, fields) {
    const token = document.querySelector('meta[name="csrf-token"]');
    const f = document.createElement("form");
    f.method = "post";
    f.action = action;
    const all = Object.assign({ _csrf: token ? token.getAttribute("content") : "" }, fields || {});
    Object.keys(all).forEach(function (k) {
      const i = document.createElement("input");
      i.type = "hidden";
      i.name = k;
      i.value = String(all[k]);
      f.appendChild(i);
    });
    document.body.appendChild(f);
    f.submit();
  }
  function showMenu(id, x, y) {
    closeMenu();
    const box = el("div", "ctxmenu");
    box.setAttribute("role", "menu");
    box.appendChild(el("div", "note", "…"));
    document.body.appendChild(box);
    menuBox = box;
    place(box, x, y);
    getJSON("/api/ui/actions?id=" + encodeURIComponent(id)).catch(function () { return { items: [] }; }).then(function (d) {
      if (menuBox !== box) return;
      box.textContent = "";
      (d.items || []).forEach(function (it) {
        if (it.href && local(it.href)) {
          const a = el("a", null, it.label);
          a.href = it.href;
          a.setAttribute("role", "menuitem");
          a.addEventListener("click", closeMenu);
          box.appendChild(a);
        } else if (it.post && local(it.post)) {
          const b = el("button", null, it.label);
          b.type = "button";
          b.setAttribute("role", "menuitem");
          b.addEventListener("click", function () {
            closeMenu();
            if (it.confirm && !window.confirm(it.confirm)) return;
            submit(it.post, it.fields);
          });
          box.appendChild(b);
        }
      });
      if (!box.childNodes.length) box.appendChild(el("div", "note", T("Нет доступных действий")));
      place(box, x, y);
      const first = box.querySelector("a, button");
      if (first) first.focus();
    });
  }
  document.addEventListener("click", function (ev) {
    const t = ev.target instanceof Element ? ev.target : null;
    const b = t && t.closest("[data-actions]");
    if (b) {
      ev.preventDefault();
      const r = b.getBoundingClientRect();
      showMenu(b.getAttribute("data-actions"), r.left, r.bottom + 4);
      return;
    }
    if (menuBox && !(t && t.closest(".ctxmenu"))) closeMenu();
  });
  document.addEventListener("keydown", function (ev) {
    if (!menuBox) return;
    if (ev.key === "Escape") { closeMenu(); return; }
    if (ev.key === "ArrowDown" || ev.key === "ArrowUp") {
      const all = Array.from(menuBox.querySelectorAll("a, button"));
      const i = all.indexOf(document.activeElement);
      const next = all[(i + (ev.key === "ArrowDown" ? 1 : all.length - 1)) % all.length];
      if (next) { next.focus(); ev.preventDefault(); }
    }
  });
  window.addEventListener("scroll", closeMenu, { passive: true });
  // «Действия» of a page's object work with scripts only: shown here (a page of a workspace tab too)
  function showActionButtons() {
    document.querySelectorAll("button[data-actions][hidden]").forEach(function (b) { b.hidden = false; });
  }
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", showActionButtons);
  else showActionButtons();
  if (inTab) return;                                       // the tree, the search and the panel are the window's

  // --- the tree ------------------------------------------------------------------------------------------------
  const inv = document.getElementById("inv");
  const tree = inv ? inv.querySelector("ul.tree") : null;
  let view = kept("localStorage", "ozek.tree.view") || "hosts";
  let opened = new Set();

  function loadOpened() {
    try { opened = new Set(JSON.parse(kept("sessionStorage", "ozek.tree.open." + view) || "[]")); } catch (e) { opened = new Set(); }
  }
  function saveOpened() {
    kept("sessionStorage", "ozek.tree.open." + view, JSON.stringify(Array.from(opened).slice(-300)));
  }
  function note(text) {
    const n = el("li", "note", text);
    n.setAttribute("role", "none");
    return n;
  }
  function treeItem(it, level) {
    const li = el("li");
    li.setAttribute("role", "treeitem");
    li.setAttribute("aria-level", String(level));
    li.tabIndex = -1;
    li.dataset.id = String(it.id);
    const row = el("div", "ti");
    const tw = el("span", "tw", it.children ? "▸" : "");
    tw.setAttribute("aria-hidden", "true");
    row.appendChild(tw);
    row.appendChild(icon(it.kind));
    if (it.state) {
      const d = el("span", "dot " + String(it.state).replace(/[^a-z]/g, ""));
      d.setAttribute("aria-hidden", "true");
      row.appendChild(d);
    }
    let label;
    if (it.url && local(it.url)) {
      label = el("a", null, it.label);
      label.href = it.url;
      label.tabIndex = -1;
      if (it.url === location.pathname) li.setAttribute("aria-selected", "true");
    } else {
      label = el("span", null, it.label);
    }
    row.appendChild(label);
    if (it.hint) row.appendChild(el("span", "hint", it.hint));
    li.appendChild(row);
    if (it.children) li.setAttribute("aria-expanded", "false");
    return li;
  }
  function fill(ul, id, level) {
    ul.replaceChildren(note(tree.getAttribute("data-wait") || "…"));
    const url = "/api/ui/tree/" + encodeURIComponent(view) + (id ? "?id=" + encodeURIComponent(id) : "");
    return getJSON(url).catch(function (e) { return { items: [], error: String(e && e.message || e) }; }).then(function (d) {
      ul.replaceChildren();
      if (d.error || d.note) ul.appendChild(note(d.error || d.note));
      else if (!(d.items || []).length) ul.appendChild(note(tree.getAttribute("data-empty") || ""));
      const again = [];
      (d.items || []).forEach(function (it) {
        const li = treeItem(it, level);
        ul.appendChild(li);
        if (it.children && opened.has(String(it.id))) again.push(li);     // what was open stays open
      });
      return Promise.all(again.map(function (li) { return expand(li); }));
    });
  }
  function expand(li) {
    if (li.getAttribute("aria-expanded") !== "false") return Promise.resolve();
    li.setAttribute("aria-expanded", "true");
    li.querySelector(".tw").textContent = "▾";
    opened.add(li.dataset.id);
    saveOpened();
    let group = li.querySelector(":scope > ul");
    if (group) { group.hidden = false; return Promise.resolve(); }
    group = el("ul");
    group.setAttribute("role", "group");
    li.appendChild(group);
    return fill(group, li.dataset.id, Number(li.getAttribute("aria-level")) + 1);
  }
  function collapse(li) {
    if (li.getAttribute("aria-expanded") !== "true") return;
    li.setAttribute("aria-expanded", "false");
    li.querySelector(".tw").textContent = "▸";
    opened.delete(li.dataset.id);
    saveOpened();
    const group = li.querySelector(":scope > ul");
    if (group) group.hidden = true;
  }
  function shown() {
    return Array.from(tree.querySelectorAll(ITEM)).filter(function (li) { return !li.parentElement.closest("ul[hidden]"); });
  }
  function focusItem(li) {
    shown().forEach(function (x) { x.tabIndex = -1; });
    li.tabIndex = 0;
    li.focus();
  }
  function setView(v) {
    view = v;
    kept("localStorage", "ozek.tree.view", v);
    loadOpened();
    inv.querySelectorAll(".inv-views [data-view]").forEach(function (a) {
      a.setAttribute("aria-selected", a.getAttribute("data-view") === v ? "true" : "false");
    });
    return fill(tree, "", 1).then(function () {
      const sel = tree.querySelector(ITEM + '[aria-selected="true"]') || tree.querySelector(ITEM);
      if (sel) sel.tabIndex = 0;
      return reveal(location.pathname);
    });
  }
  // 1.18.0: the object of the page shown in the tree, as the vSphere Client selects it — its branches opened, the
  // item selected and brought into view (a page of no object, or of an object the view does not hold: nothing)
  let revealing = 0;
  function itemOf(id) {
    return Array.from(tree.querySelectorAll(ITEM)).find(function (li) { return li.dataset.id === id; }) || null;
  }
  function reveal(path) {
    const mine = ++revealing;
    const url = "/api/ui/path?view=" + encodeURIComponent(view) + "&url=" + encodeURIComponent(path || "");
    return getJSON(url).catch(function () { return { ids: [], target: null }; }).then(function (d) {
      if (!d || !d.target || mine !== revealing) return;
      let chain = Promise.resolve();
      (d.ids || []).forEach(function (id) {
        chain = chain.then(function () {
          const li = itemOf(id);
          return li && mine === revealing ? expand(li) : null;
        });
      });
      return chain.then(function () {
        const li = itemOf(d.target);
        if (!li || mine !== revealing) return;
        tree.querySelectorAll(ITEM + '[aria-selected="true"]').forEach(function (x) { x.removeAttribute("aria-selected"); });
        li.setAttribute("aria-selected", "true");
        if (typeof li.scrollIntoView === "function") li.scrollIntoView({ block: "nearest" });
      });
    });
  }
  // a page opened in a tab, or another tab brought forward (tabs.js): its object in the tree
  document.addEventListener("ozek:page", function (ev) {
    if (!tree) return;
    try { reveal(new URL(String(ev.detail && ev.detail.url || ""), location.href).pathname); } catch (e) { /* not a URL */ }
  });
  if (tree) {
    inv.querySelector(".inv-views").addEventListener("click", function (ev) {
      const a = ev.target instanceof Element ? ev.target.closest("[data-view]") : null;
      if (!a) return;
      ev.preventDefault();      // a view of the tree (the link is the page of the list without JavaScript)
      setView(a.getAttribute("data-view"));
    });
    tree.addEventListener("click", function (ev) {
      const t = ev.target instanceof Element ? ev.target : null;
      const li = t && t.closest(ITEM);
      if (!li) return;
      if (li.hasAttribute("aria-expanded") && (t.closest(".tw") || !t.closest("a"))) {
        if (li.getAttribute("aria-expanded") === "true") collapse(li); else expand(li);
      }
      focusItem(li);
    });
    tree.addEventListener("contextmenu", function (ev) {
      const li = ev.target instanceof Element ? ev.target.closest(ITEM) : null;
      if (!li) return;
      ev.preventDefault();
      focusItem(li);
      showMenu(li.dataset.id, ev.clientX, ev.clientY);
    });
    tree.addEventListener("keydown", function (ev) {
      const li = ev.target instanceof Element ? ev.target.closest(ITEM) : null;
      if (!li) return;
      const items = shown();
      const i = items.indexOf(li);
      const open = li.getAttribute("aria-expanded");
      if (ev.key === "ArrowDown") { if (i < items.length - 1) focusItem(items[i + 1]); }
      else if (ev.key === "ArrowUp") { if (i > 0) focusItem(items[i - 1]); }
      else if (ev.key === "ArrowRight") {
        if (open === "false") expand(li);
        else if (open === "true") { const c = li.querySelector(":scope > ul > " + ITEM); if (c) focusItem(c); }
      } else if (ev.key === "ArrowLeft") {
        if (open === "true") collapse(li);
        else { const p = li.parentElement.closest(ITEM); if (p) focusItem(p); }
      } else if (ev.key === "Home") { if (items.length) focusItem(items[0]); }
      else if (ev.key === "End") { if (items.length) focusItem(items[items.length - 1]); }
      else if (ev.key === "Enter") { const a = li.querySelector(":scope > .ti a"); if (a) a.click(); }
      else if (ev.key === "ContextMenu" || (ev.key === "F10" && ev.shiftKey)) {
        const r = li.getBoundingClientRect();
        showMenu(li.dataset.id, r.left + 24, r.bottom);
      } else return;
      ev.preventDefault();
    });
    setView(inv.querySelector('.inv-views [data-view="' + view + '"]') ? view : "hosts");
  }
  // the tree of a narrow screen: a drawer from the header's button (without JavaScript the link to #inv shows it)
  function drawer(open) {
    const header = document.querySelector("header.top");
    if (open && header) html.style.setProperty("--hdr-h", header.getBoundingClientRect().height + "px");
    html.classList.toggle("inv-open", open);
    document.querySelectorAll(".inv-toggle").forEach(function (b) { b.setAttribute("aria-expanded", open ? "true" : "false"); });
  }
  document.addEventListener("click", function (ev) {
    const t = ev.target instanceof Element ? ev.target : null;
    if (t && t.closest(".inv-toggle")) {
      ev.preventDefault();
      drawer(!html.classList.contains("inv-open"));
      return;
    }
    if (html.classList.contains("inv-open") && !(t && t.closest("aside.inv")) && !(t && t.closest(".ctxmenu"))) drawer(false);
    else if (html.classList.contains("inv-open") && t && t.closest("aside.inv a[href]:not([data-view])")) drawer(false);
  }, true);
  document.addEventListener("keydown", function (ev) {
    if (ev.key === "Escape" && html.classList.contains("inv-open") && !menuBox) drawer(false);
  });

  // --- the search of the header --------------------------------------------------------------------------------
  let suggest = null, timer = null, asked = "";
  function closeSuggest() { if (suggest) { suggest.remove(); suggest = null; } }
  function showSuggest(input, items) {
    closeSuggest();
    if (!items.length) return;
    suggest = el("div", "search-suggest");
    suggest.setAttribute("role", "listbox");
    items.forEach(function (it) {
      if (!it.url || !local(it.url)) return;
      const a = el("a");
      a.href = it.url;
      a.setAttribute("role", "option");
      a.appendChild(icon(it.kind));
      a.appendChild(el("span", null, it.label));
      if (it.hint) a.appendChild(el("span", "hint", it.hint));
      suggest.appendChild(a);
    });
    document.body.appendChild(suggest);
    const r = input.getBoundingClientRect();
    place(suggest, r.left, r.bottom + 4);
  }
  document.addEventListener("input", function (ev) {
    const input = ev.target instanceof Element ? ev.target.closest("header.top .search input") : null;
    if (!input) return;
    clearTimeout(timer);
    const q = input.value.trim();
    if (q.length < 2) { closeSuggest(); return; }
    timer = setTimeout(function () {
      asked = q;
      getJSON("/api/ui/search?q=" + encodeURIComponent(q)).then(function (d) {
        if (asked === q && document.activeElement === input) showSuggest(input, (d.items || []).slice(0, 12));
      }).catch(function () { closeSuggest(); });
    }, 250);
  });
  document.addEventListener("keydown", function (ev) {
    if (!suggest) return;
    const input = ev.target instanceof Element ? ev.target.closest("header.top .search input") : null;
    const opts = Array.from(suggest.querySelectorAll("a"));
    if (ev.key === "Escape") { closeSuggest(); return; }
    if (ev.key === "ArrowDown" && (input || suggest.contains(ev.target))) {
      const i = opts.indexOf(document.activeElement);
      if (opts.length) { opts[Math.min(i + 1, opts.length - 1)].focus(); ev.preventDefault(); }
    } else if (ev.key === "ArrowUp" && suggest.contains(ev.target)) {
      const i = opts.indexOf(document.activeElement);
      if (i > 0) opts[i - 1].focus(); else { const box = document.querySelector("header.top .search input"); if (box) box.focus(); }
      ev.preventDefault();
    }
  });
  document.addEventListener("click", function (ev) {
    const t = ev.target instanceof Element ? ev.target : null;
    if (suggest && !(t && (t.closest(".search-suggest") || t.closest("header.top .search")))) closeSuggest();
    else if (suggest && t && t.closest(".search-suggest a")) setTimeout(closeSuggest, 0);
  });

  // --- the panel of recent tasks and alarms --------------------------------------------------------------------
  const panel = document.getElementById("recent");
  if (!panel) return;
  const tabs = Array.from(panel.querySelectorAll(".recent-tab"));
  const fold = panel.querySelector(".recent-toggle");
  function pick(which) {
    tabs.forEach(function (b) {
      const on = b.id === "recent-tab-" + which;
      b.setAttribute("aria-selected", on ? "true" : "false");
      const box = document.getElementById(b.getAttribute("aria-controls"));
      if (box) box.hidden = !on;
    });
    kept("localStorage", "ozek.recent.tab", which);
  }
  function folded(on) {
    panel.classList.toggle("folded", on);
    fold.setAttribute("aria-expanded", on ? "false" : "true");
    fold.textContent = on ? T("Показать панель") : T("Свернуть");
    html.style.setProperty("--recent-h", panel.getBoundingClientRect().height + "px");
    kept("localStorage", "ozek.recent.folded", on ? "1" : null);
  }
  panel.querySelector(".recent-bar").setAttribute("role", "tablist");
  tabs.forEach(function (b) {
    b.setAttribute("role", "tab");
    const box = document.getElementById(b.getAttribute("aria-controls"));
    if (box) box.setAttribute("role", "tabpanel");
    b.addEventListener("click", function () {
      if (panel.classList.contains("folded")) folded(false);
      pick(b.id.replace("recent-tab-", ""));
    });
  });
  fold.addEventListener("click", function () { folded(!panel.classList.contains("folded")); });
  pick(kept("localStorage", "ozek.recent.tab") === "alarms" ? "alarms" : "tasks");
  folded(kept("localStorage", "ozek.recent.folded") === "1");

  function row(href, badge, badgeTitle, what, who, progress) {
    const a = el("a", "row");
    a.href = local(href) ? href : "/";
    a.appendChild(el("span", "badge " + String(badge || "muted").replace(/[^a-z]/g, ""), badgeTitle));
    a.appendChild(el("span", "what", what));
    if (progress !== null && progress !== undefined) {
      const p = el("progress");
      p.max = 100;
      p.value = Number(progress) || 0;
      p.textContent = String(p.value) + " %";
      a.appendChild(p);
    }
    a.appendChild(el("span", "who muted small", who || ""));
    return a;
  }
  function draw(d) {
    const tasks = document.getElementById("recent-tasks");
    const alarms = document.getElementById("recent-alarms");
    if (tasks) {
      tasks.replaceChildren();
      (d.tasks || []).forEach(function (j) {
        tasks.appendChild(row(j.url, j.state, j.state_title, j.title, j.user, j.status === "running" ? j.progress : null));
      });
      if (!(d.tasks || []).length) tasks.appendChild(el("p", "muted small", tasks.getAttribute("data-empty") || ""));
    }
    if (alarms) {
      alarms.replaceChildren();
      (d.alarms || []).forEach(function (a) {
        alarms.appendChild(row(a.url || "/alerts", a.state, a.state === "crit" ? T("критично") : T("внимание"), a.title, a.object, null));
      });
      if (!(d.alarms || []).length) alarms.appendChild(el("p", "muted small", alarms.getAttribute("data-empty") || ""));
    }
    const nt = panel.querySelector('[data-count="tasks"]');
    if (nt) nt.textContent = String((d.tasks || []).length);
    // all active alerts, not the list's length (it stops at 20); the header's and the menu's counts follow
    const total = typeof d.alarms_total === "number" ? d.alarms_total : (d.alarms || []).length;
    const crit = typeof d.alarms_crit === "number" ? d.alarms_crit > 0
      : (d.alarms || []).some(function (a) { return a.state === "crit"; });
    const na = panel.querySelector('[data-count="alarms"]');
    if (na) {
      na.textContent = String(total);
      na.className = "cnt" + (total ? (crit ? " crit" : " warn") : "");
    }
    const pill = document.querySelector('[data-count="alerts-pill"]');
    if (pill && typeof d.alarms_pill === "string") {
      pill.textContent = d.alarms_pill;
      pill.className = "alerts-pill " + (crit ? "crit" : (total ? "warn" : "ok"));
    }
    const menu = document.querySelector('[data-count="alerts-menu"]');
    if (menu) {
      menu.textContent = String(total);
      menu.hidden = !total;
      menu.className = "cnt " + (crit ? "crit" : "warn");
    }
  }
  setInterval(function () {
    if (document.hidden) return;
    getJSON("/api/ui/recent", true).then(draw).catch(function () { /* the next round tries again */ });
  }, 10000);
})();
