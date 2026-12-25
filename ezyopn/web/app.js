"use strict";
// Nomi e testi arrivano dalla rete: si inseriscono sempre come testo, mai come HTML.
const view = document.getElementById("view"), nav = document.getElementById("nav");
let filter = "Tutti", run = 0;

function el(tag, props = {}, ...kids) {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (k.startsWith("on")) n.addEventListener(k.slice(2), v);
    else if (v !== false && v != null) n.setAttribute(k, v === true ? "" : v);
  }
  n.append(...kids.filter(k => k != null && k !== false));
  return n;
}
const num = n => Number(n || 0).toLocaleString("it-IT", { useGrouping: "always" });
const name = d => d.custom_name || d.name || d.vendor || d.ip || d.mac || "Dispositivo rimosso";
const hour = t => new Date(t * 1000).toLocaleTimeString("it-IT", { hour: "2-digit", minute: "2-digit" });
function when(t) {
  const d = new Date(t * 1000);
  return d.toDateString() === new Date().toDateString() ? "oggi, " + hour(t) : d.toLocaleDateString("it-IT", { day: "numeric", month: "short" }) + ", " + hour(t);
}

class NeedLogin extends Error { constructor(set) { super("login"); this.set = set; } }
async function api(path, body) {
  let r;
  try {
    r = await fetch(path, { redirect: "manual", ...(body && { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) }) });
  } catch { throw new Error("EzyOpn non risponde. Controlla la connessione."); }
  if (r.type === "opaqueredirect") { location.reload(); return new Promise(() => {}); } // sessione di Access scaduta
  const j = await r.json().catch(() => ({}));
  if (r.status === 401 && path !== "/api/login") throw new NeedLogin(j.password_set !== false);
  if (!r.ok) throw new Error(j.error || "Errore " + r.status);
  return j;
}

function chart(hours) {
  const NS = "http://www.w3.org/2000/svg", s = document.createElementNS(NS, "svg"), max = Math.max(1, ...hours.map(h => h.n));
  const top = hours.reduce((a, b) => b.n > a.n ? b : a);
  s.setAttribute("viewBox", "0 0 240 76"); s.setAttribute("preserveAspectRatio", "none"); s.setAttribute("class", "chart"); s.setAttribute("role", "img");
  s.setAttribute("aria-label", top.n ? `Blocchi per ora, massimo ${num(top.n)} alle ${hour(top.t)}` : "Nessun blocco");
  hours.forEach((h, i) => {
    const r = document.createElementNS(NS, "rect"), H = h.n ? Math.max(3, 76 * h.n / max) : 2;
    for (const [k, v] of Object.entries({ x: i * 10 + 1, y: 76 - H, width: 8, height: H, rx: 1.5, fill: h.n && h === top ? "#FF9A5C" : "#6FA8FF" })) r.setAttribute(k, v);
    s.append(r);
  });
  return s;
}

const pages = {
  async home() {
    const h = await api("/api/home"), f = h.status.firewall, s = h.status.siem, tot = h.hours.reduce((a, x) => a + x.n, 0);
    const siem = !s.enabled ? "Non configurato" : s.error ? "Non raggiungibile" : s.last_ok ? "Collegato" : "In attesa del primo evento";
    return [
      el("div", { class: "head" }, el("div", {}, el("div", { class: "brand" }, "EzyOpn"), el("h1", {}, f.name),
        el("div", { class: "mute" }, f.connected ? "OPNsense, collegato" : "OPNsense, non collegato")),
        el("button", { onclick: logout }, "Esci")),
      !f.connected && el("div", { class: "warn", role: "status" }, f.last_sync ? `OPNsense non risponde. Dati fermi a ${when(f.last_sync)}.` : "OPNsense non ha ancora risposto. Controlla indirizzo, impronta e chiave."),
      el("div", { class: "card dark" }, el("div", {}, el("div", { class: "mute" }, "Collegamenti bloccati, 24 ore"), el("div", { class: "big" }, num(tot))),
        chart(h.hours), el("div", { class: "axis" }, ...[0, 6, 12, 18].map(i => el("span", {}, hour(h.hours[i].t))), el("span", {}, "ora"))),
      el("div", { class: "tiles" },
        el("a", { class: "tile", href: "#devices" }, el("strong", {}, num(h.devices.online)), "collegati"),
        el("a", { class: "tile", href: "#devices" }, el("strong", {}, num(h.devices.total)), "conosciuti"),
        el("a", { class: "tile" + (h.alarms ? " warm" : ""), href: "#alarms" }, el("strong", {}, num(h.alarms)), "da vedere")),
      el("div", { class: "card list" },
        info("SIEM", !s.enabled ? "Facoltativo" : s.queued || s.dropped ? `${num(s.queued)} in coda, ${num(s.dropped)} persi` : `${num(s.sent)} eventi inviati dall'avvio`, siem),
        info("Memoria del firewall", f.loadavg ? "Carico " + f.loadavg : "", f.mem_usage == null ? "n.d." : num(f.mem_usage) + "%"),
        info("Acceso da", "", f.uptime || "n.d."))];
  },
  async devices() {
    const all = await api("/api/devices"), groups = ["Tutti", "Collegati", ...new Set(all.map(d => d.interface).filter(Boolean))];
    if (!groups.includes(filter)) filter = "Tutti";
    const list = all.filter(d => filter === "Tutti" || (filter === "Collegati" ? d.online : d.interface === filter));
    return [el("h1", {}, "Dispositivi"),
      el("div", { class: "chips" }, ...groups.map(g => el("button", { "aria-pressed": String(g === filter), onclick: () => { filter = g; show(); } }, g))),
      list.length ? el("div", { class: "card list" }, ...list.map(d => el("a", { class: "row", href: "#device/" + encodeURIComponent(d.mac) },
        el("div", {}, el("b", {}, name(d)), el("small", {}, [d.interface, d.ip].filter(Boolean).join(", "))),
        el("div", { class: "num" }, d.online ? "Collegato" : "Assente", el("small", {}, d.blocked ? num(d.blocked) + " bloccati" : "")))))
        : el("div", { class: "card" }, "Nessun dispositivo qui.")];
  },
  async device(mac) {
    const d = await api("/api/device?mac=" + encodeURIComponent(mac));
    const input = el("input", { id: "nm", maxlength: 40, value: d.custom_name || "", placeholder: d.name || "Per esempio: TV soggiorno", autocomplete: "off" });
    const say = el("div", { class: "mute", role: "status" });
    return [el("a", { class: "back", href: "#devices" }, "Tutti i dispositivi"),
      el("div", { class: "head" }, el("div", {}, el("h1", {}, name(d)), el("div", { class: "mute" }, d.online ? "Collegato" : "Assente, visto " + when(d.last_seen)))),
      el("form", { class: "card", onsubmit: async e => {
        e.preventDefault();
        try { await api("/api/device", { mac: d.mac, name: input.value }); input.blur(); show(); } catch (x) { fail(x, say); }
      } }, el("label", { for: "nm" }, "Nome"), input, el("button", { class: "main" }, "Salva nome"), say),
      el("div", { class: "card list" }, info("Indirizzo", d.mac, d.ip || "n.d."), info("Rete", "", d.interface || "n.d."), info("Produttore", "", d.random_mac ? "MAC casuale" : d.vendor || "Sconosciuto"), info("Prima volta", "", when(d.first_seen))),
      el("h2", {}, "Bloccati nelle ultime 24 ore"),
      d.destinations.length ? el("div", { class: "card list" }, ...d.destinations.map(x => info(x.dst || "Altre destinazioni", x.port ? "Porta " + x.port : "", num(x.n))))
        : el("div", { class: "card" }, "Nessun collegamento bloccato.")];
  },
  async alarms() {
    const a = await api("/api/alarms"), open = a.filter(x => !x.handled).length;
    return [el("div", { class: "head" }, el("div", {}, el("h1", {}, "Allarmi"), el("div", { class: "mute" }, open ? open + " da vedere" : "Tutto visto"))),
      ...(a.length ? a.map(x => el("div", { class: "card" + (x.handled ? " done" : "") },
        el("div", {}, el("div", { class: "mute" }, when(x.ts)), el("a", { class: "name", href: "#device/" + encodeURIComponent(x.mac) }, name(x)),
          el("div", { class: "mute" }, "Nuovo dispositivo in rete" + (x.ip ? ", " + x.ip : "") + (x.random_mac ? ", MAC casuale" : ""))),
        x.handled ? null : el("button", { onclick: async e => { e.target.disabled = true; try { await api("/api/alarm", { id: x.id }); show(); } catch (y) { fail(y); } } }, "Segna come visto")))
        : [el("div", { class: "card" }, "Nessun allarme. Ti avviso qui quando compare un dispositivo mai visto.")])];
  }
};
function info(a, b, c) { return el("div", { class: "row" }, el("div", {}, el("b", {}, a), b ? el("small", {}, b) : null), el("div", { class: "num" }, c)); }

function login(set) {
  nav.hidden = true;
  const pw = el("input", { id: "pw", type: "password", autocomplete: "current-password", required: true }), say = el("div", { class: "mute", role: "alert" });
  const go = el("button", { class: "main" }, "Entra");
  view.replaceChildren(el("div", { class: "head" }, el("div", {}, el("div", { class: "brand" }, "EzyOpn"), el("h1", {}, "Accedi"))),
    set ? el("form", { class: "card", onsubmit: async e => {
      e.preventDefault(); go.disabled = true;
      try { await api("/api/login", { password: pw.value }); show(); } catch (x) { say.textContent = x.message; go.disabled = false; pw.select(); }
    } }, el("label", { for: "pw" }, "Password"), pw, go, say)
      : el("div", { class: "card" }, "Manca la password. Impostala nell'LXC con il comando --set-password, poi ricarica questa pagina."));
}
async function logout() { try { await api("/api/logout", {}); } catch { /* si torna comunque all'accesso */ } show(); }
function fail(x, where) {
  if (x instanceof NeedLogin) return login(x.set);
  if (where) { where.textContent = x.message; return; }
  view.querySelector(".warn.net")?.remove();
  view.prepend(el("div", { class: "warn net", role: "alert" }, x.message));
}
async function show(jump) {
  const mine = ++run, [page, arg] = (location.hash.slice(1) || "home").split("/"), draw = pages[page] || pages.home;
  try {
    const kids = await draw(arg && decodeURIComponent(arg));
    if (mine !== run) return;
    view.replaceChildren(...kids.filter(Boolean));
    nav.hidden = false;
    const here = "#" + (page === "device" ? "devices" : pages[page] ? page : "home");
    for (const a of nav.children) a.hash === here ? a.setAttribute("aria-current", "page") : a.removeAttribute("aria-current");
    if (jump) scrollTo(0, 0);
  } catch (x) { if (mine === run) fail(x); }
}
addEventListener("hashchange", () => show(true));
const refresh = () => { if (!document.hidden && !nav.hidden && document.activeElement?.tagName !== "INPUT") show(); };
setInterval(refresh, 30000);
document.addEventListener("visibilitychange", refresh);
show();
