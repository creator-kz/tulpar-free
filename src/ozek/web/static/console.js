// SPDX-License-Identifier: BUSL-1.1
/* Консоль ВМ: noVNC (с узла, /ui/novnc/) через ретранслятор Ozek (тот же источник, cookie сеанса).
 * Окно со вкладками (tabs.js) рисует страницу консоли во вкладке, а свою копию страницы убирает: без экрана
 * консоли здесь подключаться не к чему. */
import RFB from "/ui/novnc/core/rfb.js";

const T = window.ozekT || ((s) => s);    // the page's language (i18n.js)
const screen = document.getElementById("console-screen");
if (screen) start(screen);

function start(screen) {
  const status = document.getElementById("console-status");
  const url = new URL(screen.getAttribute("data-ws"), window.location.href);
  url.protocol = window.location.protocol === "https:" ? "wss:" : "ws:";
  const password = screen.getAttribute("data-password") || "";
  screen.removeAttribute("data-password");

  function setStatus(text, cls) {
    status.textContent = text;
    status.className = "badge " + cls;
  }

  const rfb = new RFB(screen, url.href, { credentials: { password: password }, wsProtocols: ["binary"] });
  rfb.scaleViewport = true;
  rfb.resizeSession = false;
  rfb.focusOnClick = true;
  rfb.addEventListener("connect", function () { setStatus(T("подключено"), "ok"); rfb.focus(); });
  rfb.addEventListener("disconnect", function (e) {
    setStatus(e.detail && e.detail.clean ? T("соединение закрыто") : T("соединение потеряно — откройте консоль заново"), e.detail && e.detail.clean ? "muted" : "crit");
  });
  rfb.addEventListener("credentialsrequired", function () { rfb.sendCredentials({ password: password }); });
  rfb.addEventListener("securityfailure", function () { setStatus(T("отказ в доступе к консоли"), "crit"); });
  rfb.addEventListener("desktopname", function (e) { if (e.detail && e.detail.name) document.title = T("{name} — консоль", { name: e.detail.name }); });
  document.getElementById("console-cad").addEventListener("click", function () { rfb.sendCtrlAltDel(); rfb.focus(); });
  document.getElementById("console-full").addEventListener("click", function () {
    if (screen.requestFullscreen) screen.requestFullscreen();
  });
}
