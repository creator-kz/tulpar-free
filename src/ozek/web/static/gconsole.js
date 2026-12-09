// SPDX-License-Identifier: BUSL-1.1
/* Консоль ВМ по одноразовой ссылке интеграционного API (1.26.0): ключ — во фрагменте адреса (#…), его не видит ни один
 * сервер в строке запроса и журнале. Скрипт забирает ключ, стирает его из адресной строки и истории и предъявляет
 * консоли (/console/claim) со своей страницы; консоль даёт cookie сеанса этой ВМ, и страница переходит к ней. */
const key = window.location.hash.slice(1);
window.history.replaceState(null, "", window.location.pathname);

function show(id) {
  for (const el of document.querySelectorAll("#gconsole-wait, #gconsole-gone, #gconsole-nokey")) {
    el.hidden = el.id !== id;
  }
}

if (!key) {
  show("gconsole-nokey");
} else {
  fetch("/console/claim", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ key: key }),
    credentials: "same-origin",
    cache: "no-store",
    redirect: "error",
  }).then(function (r) {
    if (!r.ok) throw new Error(String(r.status));
    return r.json();
  }).then(function (got) {
    const next = String(got.next || "");
    if (!next.startsWith("/console/g/")) throw new Error("next");
    window.location.replace(next);
  }).catch(function () { show("gconsole-gone"); });
}
