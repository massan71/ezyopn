"use strict";
// Terminale verso OPNsense. Ciò che arriva è un flusso; i tasti partono in ordine, uno per richiesta.
const $ = id => document.getElementById(id);
let id = null, term, fit, ctrl = false, queue = "", sending = false;
async function post(what, body) {
  const r = await fetch("/api/console/" + what, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) }), j = await r.json().catch(() => ({}));
  if (r.status === 401) location.href = "/";
  if (!r.ok) throw new Error(j.error || "Errore " + r.status);
  return j;
}
async function type(data) {
  if (!id) return;
  if (ctrl && data.length === 1) { const c = data.toUpperCase().charCodeAt(0); if (c > 63 && c < 96) data = String.fromCharCode(c - 64); hold(false); }
  queue += data;
  if (sending) return;
  sending = true;
  try { while (queue && id) { const part = queue.slice(0, 4000); queue = queue.slice(part.length); await post("input", { id, data: part }); } }
  catch (e) { term.write(`\r\n\x1b[33m${e.message}\x1b[0m\r\n`); queue = ""; }
  sending = false;
}
function hold(on) { ctrl = on; $("ctrl").setAttribute("aria-pressed", String(on)); }
function shut(why) {
  if (!id) return;
  id = null; queue = ""; $("end").hidden = true; $("keys").hidden = true;
  term.write(`\r\n\x1b[33m${why}\x1b[0m\r\n`);
  $("ask").hidden = false; $("ask").style.margin = "0 auto"; $("ask").querySelector("button").textContent = "Apri di nuovo";
}
async function listen(mine) {
  try {
    const r = await fetch("/api/console/stream", { headers: { "X-Console": mine } });
    if (!r.ok) throw new Error((await r.json().catch(() => ({}))).error || "Errore " + r.status);
    const from = r.body.getReader();
    for (;;) { const { done, value } = await from.read(); if (done) break; if (id === mine) term.write(value); }
    if (id === mine) shut("Console chiusa.");
  } catch (e) { if (id === mine) shut("Collegamento interrotto."); }
}
function build() {
  term = new Terminal({ cursorBlink: true, fontSize: innerWidth < 500 ? 12 : 14, scrollback: 5000, theme: { background: "#0F2A3D", foreground: "#E9EEF2", cursor: "#6FA8FF" } });
  fit = new FitAddon.FitAddon(); term.loadAddon(fit); term.open($("term")); term.onData(type);
  let wait; new ResizeObserver(() => { clearTimeout(wait); wait = setTimeout(() => { if ($("term").hidden) return; fit.fit(); if (id) post("size", { id, cols: term.cols, rows: term.rows }).catch(() => {}); }, 120); }).observe($("term"));
  for (const [t, k, l] of [["Ctrl", null, "Ctrl, vale per il tasto dopo"], ["Esc", "\x1b"], ["Tab", "\t"], ["^C", "\x03", "Interrompi"], ["←", "\x1b[D", "Sinistra"], ["↑", "\x1b[A", "Su"], ["↓", "\x1b[B", "Giù"], ["→", "\x1b[C", "Destra"]]) {
    const b = document.createElement("button"); b.type = "button"; b.textContent = t; if (l) b.setAttribute("aria-label", l);
    if (!k) { b.id = "ctrl"; b.setAttribute("aria-pressed", "false"); }
    b.onpointerdown = e => e.preventDefault(); // la tastiera del telefono resta aperta
    b.onclick = () => { k ? type(k) : hold(!ctrl); term.focus(); };
    $("keys").append(b);
  }
}
$("ask").onsubmit = async e => {
  e.preventDefault();
  const b = $("ask").querySelector("button"); b.disabled = true; $("say").textContent = "";
  try {
    $("term").hidden = false;
    if (!term) build(); else term.reset();
    fit.fit();
    const r = await post("open", { password: $("pw").value, code: $("code").value, cols: term.cols, rows: term.rows });
    id = r.id; $("pw").value = $("code").value = ""; $("ask").hidden = true; $("end").hidden = $("keys").hidden = false; fit.fit(); term.focus(); listen(id);
  } catch (x) { $("say").textContent = x.message; $("term").hidden = true; $("code").value = ""; (/codic|code/i.test(x.message) ? $("code") : $("pw")).select(); }
  b.disabled = false;
};
$("end").onclick = () => { const x = id; shut("Console chiusa."); post("close", { id: x }).catch(() => {}); };
addEventListener("pagehide", () => { if (id) navigator.sendBeacon("/api/console/close", new Blob([JSON.stringify({ id })], { type: "application/json" })); });
fetch("/api/console").then(r => r.status === 401 ? location.href = "/" : r.json()).then(c => { if (c?.host) { $("what").textContent = `${c.user}@${c.host}`; $("code").hidden = $("ask").querySelector("[for=code]").hidden = !c.twofa; $("code").required = c.twofa; } else { $("ask").hidden = true; $("what").textContent = "La console non è attiva"; } }).catch(() => {});
