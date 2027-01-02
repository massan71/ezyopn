"use strict";
// Persone, modalità, filtri, traffico, linea, sicurezza, VPN, proposte e impostazioni.
const site = x => x.name ? x.name.split(".").slice(-3).join(".") : x.dst || "Altre destinazioni";
const mins = n => n >= 60 ? `${Math.floor(n / 60)} h${n % 60 ? " " + n % 60 + " min" : ""}` : n + " min";
const shaperError = e => /403/.test(e) ? "Manca un permesso: in OPNsense aggiungi all'utente ezyopn «Firewall: Shaper»." : e;
const groupState = g => g.paused ? (g.slowed ? "Linea lenta, " : "In pausa, ") + g.paused + (g.until ? ", fino a " + when(g.until) : "") : g.extra_until ? "Tempo in più fino a " + when(g.extra_until) : g.daily ? `Oggi ${mins(g.used)} su ${mins(g.daily)}` : `Oggi ${mins(g.used)}`;
const back = (t, href) => el("a", { class: "back", href }, t);
// Torna alla sezione di cui la pagina fa parte.
const up = () => { const k = sectionOf((location.hash.slice(1) || "home").split("/")[0]); return k ? back(SECTIONS[k][0], "#" + k) : back("Home", "#home"); };
const CMD = 'bash -c "$(curl -fsSL https://raw.githubusercontent.com/massan71/ezyopn/main/plugins.sh)" -- ';
const saying = () => el("div", { class: "mute", role: "alert" });
let form = null; // ciò che si sta modificando: resta anche quando la pagina si ridisegna

function clock(o, key) {
  const w = o[key];
  return [opts([[false, "Mai"], [true, "A orari"]], !!w, v => { o[key] = v ? w || { days: [0, 1, 2, 3, 4, 5, 6], from: "22:00", to: "07:00" } : null; }),
    ...(w ? [opts(["Lun", "Mar", "Mer", "Gio", "Ven", "Sab", "Dom"].map((t, i) => [i, t]), w.days, v => { w.days = w.days.includes(v) ? w.days.filter(x => x !== v) : [...w.days, v]; }),
      el("div", { class: "two" }, el("div", {}, el("label", { for: "c1" }, "Dalle"), el("input", { id: "c1", type: "time", value: w.from, onchange: e => w.from = e.target.value })),
        el("div", {}, el("label", { for: "c2" }, "Alle"), el("input", { id: "c2", type: "time", value: w.to, onchange: e => w.to = e.target.value })))] : [])];
}
function picks(items, list, set) {
  return el("div", { class: "card list" }, ...items.map(([v, t, s]) => el("label", { class: "pick" }, el("input", { type: "checkbox", checked: list.includes(v), onchange: e => { list = e.target.checked ? [...list, v] : list.filter(x => x !== v); set(list); } }), el("span", {}, t, s ? el("small", {}, s) : null))));
}
const devicePicks = async (list, set) => picks((await api("/api/devices")).map(d => [d.mac, name(d), [d.interface, name(d) !== d.ip && d.ip].filter(Boolean).join(", ")]), list, set);
const closedNote = r => { if (r.closed === false) fail(new Error("Fatto, ma i collegamenti già aperti possono durare ancora qualche minuto.")); };

function bars(hours, key, show, label) {
  const NS = "http://www.w3.org/2000/svg", s = document.createElementNS(NS, "svg"), max = Math.max(1, ...hours.map(h => h[key] || 0));
  for (const [k, v] of Object.entries({ viewBox: "0 0 240 76", preserveAspectRatio: "none", class: "chart", role: "img", "aria-label": `${label}, massimo ${show(max)}` })) s.setAttribute(k, v);
  hours.forEach((h, i) => {
    const r = document.createElementNS(NS, "rect"), bad = h.lost > 0, none = h[key] == null, H = none ? (h.tries ? 76 : 2) : Math.max(3, 76 * h[key] / max);
    for (const [k, v] of Object.entries({ x: i * 10 + 1, y: 76 - H, width: 8, height: H, rx: 1.5, fill: bad ? "#FF9A5C" : none ? "#4A6579" : "#6FA8FF" })) r.setAttribute(k, v);
    s.append(r);
  });
  return s;
}
const axis = hours => el("div", { class: "axis" }, ...[0, 6, 12, 18].map(i => el("span", {}, hour(hours[i].t))), el("span", {}, "adesso"));

let range = "hour", span = "day", lately = "day", flow = "up", seek = { text: "", kind: "", hours: 24, mac: "" };
// Senza un nome proprio, due apparecchi della stessa marca si distinguono dalla fine dell'indirizzo.
const distinct = x => name(x) + (x.custom_name || x.name || !x.vendor || !x.ip ? "" : " ." + x.ip.split(".").pop());
const speed = b => b >= 1e9 ? dec(b / 1e9) + " Gbit/s" : b >= 1e6 ? dec(b / 1e6) + " Mbit/s" : dec(Math.round(b / 1e3)) + " kbit/s";
// Ogni dispositivo tiene il suo colore finché la pagina resta aperta, anche se cambia posto in classifica.
const colours = new Map(), flags = new Map(), apColours = new Map();
let airBand = "", airHours = 24;
function slots(macs, colours_ = colours) {
  for (const m of [...colours_.keys()]) if (!macs.includes(m)) colours_.delete(m);
  for (const m of macs) if (!colours_.has(m)) colours_.set(m, [1, 2, 3, 4, 5].find(n => ![...colours_.values()].includes(n)));
  return colours_;
}
// Durante il riavvio l'app non risponde: si riprova finché torna, poi si ricarica con il codice nuovo.
let following = false;
async function follow() {
  if (following) return; following = true;
  for (let lost = 0; lost < 90; lost++) {
    await new Promise(r => setTimeout(r, 2000));
    try {
      const u = await api("/api/update");
      if (!u.busy) { if (u.last?.step === "done") { location.hash = "update"; return location.reload(); } break; }
      const t = view.querySelector("[role=status] b"); if (t && location.hash.startsWith("#update")) t.textContent = u.last.text;
      lost = 0;
    } catch (x) { if (x instanceof NeedLogin) break; }
  }
  following = false;
  if (location.hash.startsWith("#update")) show();
}
const nice = v => { const p = 10 ** Math.floor(Math.log10(Math.max(v, 1))); return [1, 1.5, 2, 3, 4, 5, 6, 8, 10].map(k => k * p).find(k => k >= v); };

// Linee o barre impilate. Toccando il grafico, o con le frecce, la riga sopra mostra i valori di quel momento.
function plot({ kind, xs, series, show: fmt, label, gap, step = 3600, stamp = hour, total = "Totale 24 ore", max }) {
  const NS = "http://www.w3.org/2000/svg", W = 320, H = 130, n = xs.length, stack = kind === "stack", sum = i => series.reduce((a, s) => a + s.values[i], 0);
  const top = max || nice(Math.max(1, ...(stack ? xs.map((_, i) => sum(i)) : series.flatMap(s => s.values.filter(v => v != null))))), y = v => H - H * v / top;
  const x = i => stack ? (i + .5) * W / n : W * (xs[i] - xs[0]) / Math.max(1, xs[n - 1] - xs[0]);
  const node = (t, a) => { const e = document.createElementNS(NS, t); for (const [k, v] of Object.entries(a)) e.setAttribute(k, v); return e; };
  const svg = node("svg", { viewBox: `0 0 ${W} ${H}`, preserveAspectRatio: "none", class: "plot", role: "img", "aria-label": `${label}. Scala fino a ${fmt(top)}`, tabindex: 0 });
  for (const f of [0, .5, 1]) svg.append(node("line", { x1: 0, x2: W, y1: H * f, y2: H * f, class: "grid" }));
  if (stack) xs.forEach((_, i) => { let base = 0; for (const s of series) { const v = s.values[i]; if (!v) continue; svg.append(node("rect", { x: i * W / n + 1, width: W / n - 2, y: y(base + v), height: Math.max(.5, H * v / top), class: "seg " + s.cls, "data-i": i })); base += v; } });
  else for (const s of series) {
    let d = ""; // la linea si interrompe dove mancano le misure
    let last = -1; s.values.forEach((v, i) => { if (v == null) return; const joined = last >= 0 && xs[i] - xs[last] <= gap; last = i; d += (joined ? "L" : "M") + x(i).toFixed(1) + " " + y(v).toFixed(1); });
    svg.append(node("path", { d, class: "path " + s.cls }));
  }
  const mark = node("line", { y1: 0, y2: H, class: "mark", visibility: "hidden" }); svg.append(mark);
  const say = el("div", { class: stack ? "sums" : "read" });
  let at = -1;
  const pick = i => {
    at = i; mark.setAttribute("visibility", i < 0 || stack ? "hidden" : "visible");
    svg.querySelectorAll(".seg").forEach(r => r.classList.toggle("dim", i >= 0 && r.dataset.i !== String(i)));
    if (stack) return say.replaceChildren(el("div", { class: "mute" }, i < 0 ? total + ". Tocca una barra per il dettaglio" : `Da ${stamp(xs[i])} a ${stamp(xs[i] + step)}`),
      ...series.map(s => el("div", { class: "row1" }, el("span", { class: "key" }, el("i", { class: s.cls }), s.name), el("b", {}, fmt(i < 0 ? s.values.reduce((a, v) => a + v, 0) : s.values[i])))));
    if (i < 0) return say.replaceChildren(el("span", { class: "mute" }, "Tocca il grafico per i valori"));
    mark.setAttribute("x1", x(i)); mark.setAttribute("x2", x(i));
    say.replaceChildren(el("span", { class: "mute" }, hour(xs[i])), ...series.map(s => el("span", { class: "key" }, el("i", { class: "ln " + s.cls }), el("b", {}, s.values[i] == null ? "n.d." : fmt(s.values[i])))));
  };
  const move = e => { const b = svg.getBoundingClientRect(), p = W * (e.clientX - b.left) / b.width; let k = 0; for (let i = 1; i < n; i++) if (Math.abs(x(i) - p) < Math.abs(x(k) - p)) k = i; pick(k); };
  svg.addEventListener("pointermove", move); svg.addEventListener("pointerdown", move); svg.addEventListener("pointerleave", e => { if (e.pointerType === "mouse") pick(-1); });
  svg.addEventListener("keydown", e => { const s = { ArrowLeft: -1, ArrowRight: 1 }[e.key]; if (s) { e.preventDefault(); pick(Math.max(0, Math.min(n - 1, (at < 0 ? n : at) + s))); } });
  pick(-1);
  const ticks = [0, 1, 2, 3].map(k => stack ? stamp(xs[Math.round(k * (n - 1) / 3)]) : hour(xs[0] + k * (xs[n - 1] - xs[0]) / 3));
  return el("div", { class: "fig" }, say, el("div", { class: "scale" }, fmt(top)), svg, el("div", { class: "axis" }, ...ticks.map(t => el("span", {}, t))),
    el("details", {}, el("summary", { class: "mute" }, "Vedi i numeri"), el("div", { class: "scroll" }, el("table", {}, el("thead", {}, el("tr", {}, el("th", {}, "Ora"), ...series.map(s => el("th", {}, s.name)))),
      el("tbody", {}, ...xs.map((t, i) => el("tr", {}, el("td", {}, stamp(t)), ...series.map(s => el("td", {}, s.values[i] == null ? "n.d." : fmt(s.values[i])))))))))) ;
}

// Siti scelti a mano: valgono per tutta la casa e contano più delle categorie.
let look = { mac: null, only: "", find: "" }, typed = "";
const choose = async (domain, what) => { await api("/api/site", { domain, what }); await show(); };
const askBlock = (d, extra = "") => confirm(`Bloccare ${d} per tutta la casa?\n\nVale anche per i siti che finiscono con .${d}.${extra}`);
const askAllow = (d, why) => confirm(`Consentire sempre ${d}?\n\n` + (why ? `Lo ferma l'elenco «${why}». ` : "") + "Fallo solo se conosci il sito: nessun filtro di EzyOpn lo fermerà più.");
// Blocca un elenco intero per tutta la casa, lasciando com'è il resto. Restituisce false se la persona ci ripensa.
async function blockList(key, title, on) {
  if (on && !confirm(`Bloccare «${title}» per tutta la casa?\n\nServono un paio di minuti. Puoi togliere il blocco quando vuoi.`)) return false;
  const all = (await api("/api/filters")).scopes[0].on;
  await api("/api/filters", { scope: "all", on: on ? [...new Set([...all, key])] : all.filter(k => k !== key) });
}
const blockIp = (ip, mac) => confirm(ip.includes("/") ? `Bloccare tutta la rete ${ip}?\n\nNessuno dei suoi indirizzi potrà più entrare, e nessun dispositivo di casa potrà parlarci. Lo togli quando vuoi dalla pagina Protezione.` : `Bloccare ${ip} per tutta la casa?\n\nNessun dispositivo potrà più parlarci. Se è condiviso, si fermano anche altri siti che lo usano. Lo togli quando vuoi dalla pagina Protezione.`) ? api("/api/protection/block", { ip, on: true, mac }).then(r => !r.ask || (confirm(`Attenzione: ${ip} è di ${r.ask}, un servizio usato da moltissimi siti e app.\n\nBloccarlo può fermare cose che usi ogni giorno. Bloccarlo lo stesso?`) ? api("/api/protection/block", { ip, on: true, mac, sure: true }).then(() => true) : false)) : false;
// Uscita da una VPN con il plugin di gluetun. Le credenziali restano solo in questa pagina finché non partono verso il modulo.
const PLUGIN_VPN = 'bash -c "$(curl -fsSL https://raw.githubusercontent.com/massan71/ezyopn/main/plugins.sh)" -- install gluetun';
const SECRETS = { private_key: ["Chiave privata WireGuard", "44 caratteri, finisce con ="], preshared_key: ["Chiave condivisa", "44 caratteri, finisce con ="], addresses: ["Indirizzo assegnato dal provider", "Per esempio 10.64.0.2/32"], user: ["Utente del servizio", ""], password: ["Password del servizio", ""],
  cert: ["Certificato", "Incolla tutto, da BEGIN a END"], key: ["Chiave del certificato", "Incolla tutto, da BEGIN a END"], encrypted_key: ["Chiave cifrata", "Incolla tutto, da BEGIN a END"], passphrase: ["Frase della chiave", ""] };
const LONG = ["cert", "key", "encrypted_key"], TYPES = { wireguard: "WireGuard", openvpn: "OpenVPN" };
let vpnDraft = null, landNames = null;
// gluetun scrive i paesi in inglese, ogni provider a modo suo.
const OTHER_NAMES = { CZ: "czechrepublic czech", HK: "hongkong hongkongsarchina", KR: "korea koreasouth", LA: "laopeoplesdemocraticrepublic", MO: "macao macau", MK: "macedonia", MM: "myanmar", RU: "russianfederation", TR: "turkey", GB: "uk", US: "usa", AE: "uae", BA: "bosnia", CC: "cocosislands", CI: "cotedivoire", PS: "palestine", DJ: "republicofdjibouti", SG: "republicofsingapore", CG: "republicofthecongo congo", SZ: "swaziland", VA: "vatican", BN: "bruneidarussalam", TW: "taiwanrepublicofchina", SY: "syrianarabrepublic", MA: "marocco" };
const landKey = n => n.normalize("NFD").replace(/&/g, "and").replace(/^St\. /, "Saint ").replace(/[^a-zA-Z]/g, "").toLowerCase();
function land(n) {
  if (!landNames) {
    landNames = {};
    const en = new Intl.DisplayNames(["en"], { type: "region", fallback: "none" }), it = new Intl.DisplayNames([LANG], { type: "region" }), A = [..."ABCDEFGHIJKLMNOPQRSTUVWXYZ"];
    for (const a of A) for (const b of A) { const t = en.of(a + b); if (t) landNames[landKey(t)] ??= it.of(a + b); }
    for (const [c, l] of Object.entries(OTHER_NAMES)) for (const k of l.split(" ")) landNames[k] = it.of(c);
  }
  return landNames[landKey(n)] || n;
}
const lasting = s => s < 60 ? "poco fa" : s < 3600 ? Math.floor(s / 60) + " min" : s < 86400 ? mins(Math.floor(s / 60)) : Math.floor(s / 86400) + (s < 172800 ? " giorno" : " giorni");
const poke = ms => setTimeout(() => location.hash.startsWith("#vpn") && !document.querySelector("dialog, button:disabled, details[open]") && !/INPUT|TEXTAREA/.test(document.activeElement?.tagName) && show(), ms);
function radios(items, cur, set, label) {
  const list = el("div", { class: "scroll tall", role: "radiogroup", "aria-label": label }, ...items.map(([v, t, s]) => el("label", { class: "pick", "data-t": (t + " " + v).toLowerCase() }, el("input", { type: "radio", name: "r", checked: v === cur, onchange: () => { set(v); show(); } }), el("span", {}, t, s ? el("small", {}, s) : null))));
  requestAnimationFrame(() => { const on = list.querySelector(":checked")?.parentNode; if (on) list.scrollTop = on.offsetTop - list.offsetTop - 120; }); // la pagina si ridisegna: la scelta resta in vista
  return list;
}
// Filtra l'elenco senza ridisegnare la pagina, così non si perde il cursore.
const finder = (id, label, list) => [el("label", { for: id }, label), el("input", { id, type: "search", autocomplete: "off", oninput: e => { const q = e.target.value.trim().toLowerCase(); for (const r of list.children) r.hidden = !r.dataset.t.includes(q); } }), list];
const vpnDevices = (all, v, f, key) => picks(all.filter(d => !v.outside.includes(d.mac) && (key === "free" || !f.free.includes(d.mac))).map(d => [d.mac, name(d), [d.interface, name(d) !== d.ip && d.ip].filter(Boolean).join(", ")]), f[key], x => f[key] = x);
const whoText = v => v.all ? (v.free.length ? "Tutti tranne " + v.free.length : "Tutta la casa") : v.macs.length === 1 ? "1 dispositivo" : v.macs.length + " dispositivi";

async function whoCards(v, f) {
  const all = await api("/api/devices"), sw = el("button", { type: "button", role: "switch", class: "switch", "aria-checked": String(f.dns), "aria-label": "DNS nella VPN", onclick: () => { f.dns = !f.dns; show(); } });
  return [el("div", { class: "card" }, opts([[false, "Solo alcuni"], [true, "Tutta la casa"]], f.all, x => f.all = x), el("div", { class: "mute" }, f.all ? "Passano tutti, anche i dispositivi nuovi, tranne quelli in «Mai dalla VPN». Lascia fuori telefoni di casa e allarmi: spesso con una VPN non funzionano." : "Passano solo quelli che scegli qui sotto.")),
    el("h2", {}, f.all ? "Mai dalla VPN" : "Dispositivi"), !f.all && f.free.length ? el("div", { class: "mute" }, (f.free.length === 1 ? "1 dispositivo non compare" : f.free.length + " dispositivi non compaiono") + ": non passano mai dalla VPN.") : null, vpnDevices(all, v, f, f.all ? "free" : "macs"),
    el("div", { class: "card" }, el("div", { class: "row1" }, el("div", {}, el("b", {}, "Anche le richieste DNS"), el("div", { class: "mute" }, f.dns ? "I nomi dei siti passano dalla VPN. Per questi dispositivi non valgono i filtri DNS e la pagina Siti visitati." : "I nomi dei siti si chiedono a OPNsense, dalla linea normale: filtri e siti visitati continuano a funzionare.")), sw)),
    el("div", { class: "card pale" }, el("b", {}, "Se la VPN cade"), el("div", {}, "Questi dispositivi restano senza Internet finché non torna. Non passano dalla linea normale, nemmeno con una regola «Consenti»."))];
}

async function vpnWho(v) {
  if (form?.key !== "vpnwho") form = { key: "vpnwho", all: v.all, macs: v.macs, free: v.free, dns: v.dns };
  const f = form, say = saying();
  return [back("VPN", "#vpn"), el("h1", {}, "Chi passa dalla VPN"), ...await whoCards(v, f), say,
    act("Salva", "main", async () => { await api("/api/vpn/who", { all: f.all, macs: f.macs, free: f.free, dns: f.dns }); form = null; location.hash = "vpn"; }, say)];
}

async function vpnNever(v) {
  if (form?.key !== "vpnnever") form = { key: "vpnnever", free: v.free };
  const f = form, say = saying(), all = await api("/api/devices");
  return [back("VPN", "#vpn"), el("h1", {}, "Mai dalla VPN"), el("div", { class: "card" }, "Questi dispositivi escono sempre dalla linea normale, con il tuo indirizzo di casa. Vale anche con «Tutta la casa» e se la VPN cade: loro continuano a navigare.",
    el("div", { class: "mute" }, "Mettici telefoni di casa, allarmi e TV con abbonamenti che rifiutano le VPN.")), vpnDevices(all, v, f, "free"),
    el("div", { class: "mute" }, "Salvando, i collegamenti aperti dei dispositivi che cambiano strada si chiudono e ripartono."), say,
    act("Salva", "main", async () => { await api("/api/vpn/never", { free: f.free }); form = null; location.hash = "vpn"; }, say)];
}

async function vpnSetup(v) {
  const m = v.module, c = m.config, all = await api("/api/vpn/providers"), say = saying();
  const d = vpnDraft ||= { step: c ? vpnStart : 0, provider: c?.provider || "", type: c?.type || "", place: c?.place || "", city: c?.city || "", name: c?.name || "", secrets: {}, all: v.all, macs: v.macs, free: v.free, dns: v.dns, tried: false };
  const p = all.find(x => x.id === d.provider), own = d.provider === "custom", kept = c && c.provider === d.provider && (own || c.type === d.type) ? c.saved : [];
  const go = n => { d.step = n; show(true); }, steps = own ? [0, 1, 3, 4] : [0, 1, 2, 3, 4], at = steps.indexOf(d.step), next = (t = "Avanti", ok = true) => el("button", { type: "button", class: "main", disabled: !ok, onclick: () => go(steps[at + 1]) }, t);
  const top = t => [at ? el("button", { type: "button", class: "back plain", onclick: () => go(steps[at - 1]) }, "Indietro") : el("a", { class: "back", href: "#vpn", onclick: () => { vpnDraft = null; } }, "Annulla"), el("h1", {}, t),
    el("div", { class: "steps", role: "img", "aria-label": `Passo ${at + 1} di ${steps.length}` }, ...steps.map((_, i) => el("i", { class: i <= at ? "on" : "" })))];
  if (d.step === 0) {
    const list = radios(all.filter(x => x.id !== "custom").map(x => [x.id, x.name, x.types.map(t => TYPES[t]).join(" e ")]), d.provider, x => { const q = all.find(y => y.id === x); Object.assign(d, { provider: x, type: q.types[0], place: "", city: "", secrets: {} }); }, "Provider");
    return [...top("Quale VPN usi?"), el("div", { class: "card" }, ...finder("vq", `Cerca tra ${all.length - 1} provider`, list)),
      el("label", { class: "card pick" }, el("input", { type: "radio", name: "r", checked: own, onchange: () => { Object.assign(d, { provider: "custom", type: "", place: "", city: "", secrets: {}, name: "" }); show(); } }), el("span", {}, "Personalizzata", el("small", {}, "Ho un file WireGuard o OpenVPN"))), next("Avanti", !!p)];
  }
  if (d.step === 1) {
    const s = d.secrets, inputs = [];
    if (own) {
      const what = el("div", { class: "mute", role: "status" }, d.file ? "Scelto: " + d.file : kept.length ? "Lascia vuoto per tenere il file di prima." : ".conf per WireGuard, .ovpn per OpenVPN");
      inputs.push(el("label", { for: "vn" }, "Nome"), el("input", { id: "vn", maxlength: 40, value: d.name, placeholder: "Per esempio: Ufficio", autocomplete: "off", oninput: e => d.name = e.target.value }), el("label", { for: "vf" }, "File di configurazione"),
        el("input", { id: "vf", type: "file", accept: ".conf,.ovpn,text/plain", onchange: async e => { const x = e.target.files[0]; if (!x) return; if (x.size > 24000) { say.textContent = "Il file è troppo grande: non sembra una configurazione."; return; } s.file = await x.text(); d.file = x.name; say.textContent = ""; show(); } }), what);
    }
    const ask = own ? (s.file && !/^\s*\[interface\]/im.test(s.file) && /^\s*auth-user-pass/im.test(s.file) ? ["user", "password"] : []) : p.fields[d.type].map(x => x.id), must = own ? ask : p.fields[d.type].filter(x => x.required).map(x => x.id);
    for (const k of ask) {
      const [t, hint] = SECRETS[k], ph = kept.includes(k) && !s[k] ? "Salvata: lascia vuoto per tenerla" : hint, on = { id: "v-" + k, placeholder: ph, autocomplete: "off", autocapitalize: "none", spellcheck: "false", oninput: e => s[k] = e.target.value };
      const box = LONG.includes(k) ? el("textarea", { ...on, rows: 4 }) : el("input", { ...on, type: ["user", "addresses"].includes(k) ? "text" : "password" });
      box.value = s[k] || "";
      inputs.push(el("label", { for: "v-" + k }, t + (must.includes(k) ? "" : ", se la usi")), box);
    }
    const where = d.type === "wireguard" ? (d.provider === "nordvpn" ? "NordVPN non mostra la chiave nel suo sito: si ricava con un token di accesso. Il token da solo non va bene." : "La trovi nel sito del provider, nella sezione WireGuard o configurazione manuale: apri il file che ti dà e copia PrivateKey e Address.") : "Di solito non sono quelli con cui entri nel sito: cercali nella sezione OpenVPN o configurazione manuale.";
    const guide = "https://github.com/qdm12/gluetun-wiki/tree/main/setup/providers";
    return [...top(own ? "VPN personalizzata" : "Accesso a " + p.name), p && p.types.length > 1 && !own ? el("div", { class: "card" }, el("b", {}, "Protocollo"), opts(p.types.map(t => [t, TYPES[t]]), d.type, t => { Object.assign(d, { type: t, place: "", city: "", secrets: {} }); }), el("div", { class: "mute" }, "WireGuard di solito è più veloce e pesa meno sul modulo.")) : null,
      el("div", { class: "card" }, ...inputs, own ? null : el("details", {}, el("summary", {}, "Dove trovo questi dati?"), el("div", {}, el("div", {}, where), el("a", { href: guide, target: "_blank", rel: "noopener noreferrer" }, "Guida di gluetun per ogni provider, in inglese")))),
      el("div", { class: "card pale" }, el("b", {}, "Resta nel modulo"), el("div", {}, "Dopo il salvataggio non si può più rileggere, solo sostituire. Non finisce nei registri, nelle copie di sicurezza di EzyOpn, a Ettore o a Claude.")), say,
      el("button", { type: "button", class: "main", onclick: () => { const no = must.find(k => !s[k]?.trim() && !kept.includes(k)); if (own && !s.file && !kept.length) say.textContent = "Scegli il file della VPN."; else if (no) say.textContent = "Manca: " + SECRETS[no][0][0].toLowerCase() + SECRETS[no][0].slice(1) + "."; else go(steps[at + 1]); } }, "Avanti")];
  }
  if (d.step === 2) {
    const g = await api(`/api/vpn/places?provider=${encodeURIComponent(d.provider)}&type=${d.type}`), names = Object.keys(g.places).map(k => [k, g.level === "country" ? land(k) : k, g.places[k].slice(0, 4).join(", ")]).sort((a, b) => a[1].localeCompare(b[1], LANG));
    if (d.place && !(d.place in g.places)) d.place = d.city = "";
    const cities = g.places[d.place] || [], word = { country: "paese", region: "luogo", city: "città" }[g.level], list = radios([["", "Scegli tu", "Il primo server che risponde"], ...names], d.place, x => { d.place = x; d.city = ""; }, "Luogo di uscita");
    const said = el("select", { id: "vc", onchange: e => d.city = e.target.value }, el("option", { value: "" }, "Scegli tu"), ...cities.map(x => el("option", { value: x, selected: x === d.city }, x)));
    return [...top("Da dove vuoi uscire?"), el("div", { class: "card" }, ...finder("vp", "Cerca " + (word === "città" ? "una " : "un ") + word, list)), cities.length > 1 ? el("div", { class: "card" }, el("label", { for: "vc" }, "Città"), said) : null, next()];
  }
  if (d.step === 3) return [...top("Chi passa dalla VPN?"), ...await whoCards(v, d), say, el("button", { type: "button", class: "main", onclick: () => { if (d.all || d.macs.length) go(4); else say.textContent = "Scegli almeno un dispositivo."; } }, "Avanti")];
  // prova: finché non riesce, nessun dispositivo cambia strada
  const body = { provider: d.provider, type: d.type, name: d.name, place: d.place, city: d.city, secrets: Object.fromEntries(Object.entries(d.secrets).filter(([, x]) => x?.trim())) };
  const start = async () => { await api("/api/vpn/attempt", body); d.tried = true; await show(); }, who = { all: d.all, macs: d.macs, free: d.free, dns: d.dns }, where = [d.city, d.place && land(d.place)].filter(Boolean).join(", ");
  if (!d.tried) return [...top("Prova e accendi"), el("div", { class: "card list" }, info("VPN", own ? "" : TYPES[d.type], own ? d.name || "Personalizzata" : p.name), own ? null : info("Uscita", "", where || "Scegli tu"), info("Dalla VPN", "", whoText(d))),
    el("div", { class: "card" }, v.own && v.on ? "Durante la prova chi usa già la VPN resta senza Internet, fino a un paio di minuti. Se non riesce, torna quella di prima." : "La prova dura fino a un paio di minuti. Finché non accendi, nessun dispositivo cambia strada."), say, act("Prova la VPN", "main", start, say)];
  if (m.busy) { poke(2500); return [...top("Provo la VPN").slice(1), el("div", { class: "card", role: "status" }, el("b", {}, "Mi collego…"), el("div", { class: "mute" }, "Di solito bastano pochi secondi. Se il provider non risponde, aspetto fino a un paio di minuti."))]; }
  if (m.last_error || m.error || !m.up) return [...top("La prova non è riuscita"), el("div", { class: "state" }, el("b", {}, m.last_error || m.error || "La VPN non si è collegata.")), el("button", { type: "button", class: "main", onclick: () => { d.tried = false; go(1); } }, "Correggi i dati"), act("Riprova", "", start, say), say,
    el("div", { class: "card" }, el("b", {}, "Niente è cambiato"), el("div", { class: "mute" }, "I dispositivi usano la stessa strada di prima. Se c'era già una VPN, è tornata quella.")), m.detail ? el("details", { class: "card" }, el("summary", {}, "Dettagli tecnici"), el("div", {}, el("pre", {}, m.detail))) : null];
  const done = on => async () => { await api("/api/vpn/who", who); await api("/api/vpn/power", { on }); vpnDraft = null; location.hash = "vpn"; };
  return [...top("La VPN risponde"), vpnPlace(m), el("div", { class: "card list" }, info("Passerà dalla VPN", "", whoText(d)), info("Richieste DNS", "", d.dns ? "Nella VPN" : "Da OPNsense")),
    el("div", { class: "mute" }, "Accendendo, i collegamenti aperti di questi dispositivi si chiudono e ripartono dalla VPN."), say, act(v.own && v.on ? "Usa questa VPN" : "Accendi la VPN", "main", done(true), say), v.own && v.on ? null : act("Salva e lascia spenta", "", done(false), say)];
}

const everyText = n => n % 1440 === 0 ? (n === 1440 ? "Ogni giorno" : `Ogni ${n / 1440} giorni`) : n % 60 === 0 ? (n === 60 ? "Ogni ora" : `Ogni ${n / 60} ore`) : `Ogni ${n} minuti`;

async function vpnTurn(v) {
  const m = v.module, c = m.config, say = saying(), page = [back("VPN", "#vpn"), el("h1", {}, "Rotazione")];
  if (!c || c.provider === "custom") return [...page, el("div", { class: "card" }, c ? "Una VPN personalizzata ha un server solo: non c'è un altro indirizzo da usare." : "Prima configura la VPN.")];
  if (form?.key !== "vpnturn") form = { key: "vpnturn", on: v.every > 0, every: v.every || 1440, places: v.places, turns: v.places.length > 0 };
  const f = form, sw = el("button", { type: "button", role: "switch", class: "switch", "aria-checked": String(f.on), "aria-label": "Cambia indirizzo da solo", onclick: () => { f.on = !f.on; show(); } });
  const save = act("Salva", "main", async () => {
    if (f.on && !(Number.isInteger(f.every) && f.every >= 5 && f.every <= 10080)) throw new Error("Scrivi un numero di minuti tra 5 e 10080.");
    if (f.on && f.turns && f.places.length < 2) throw new Error("Scegli almeno due paesi.");
    await api("/api/vpn/rotation", { every: f.on ? f.every : 0, places: f.on && f.turns ? f.places : [] }); form = null; location.hash = "vpn";
  }, say);
  const top = el("div", { class: "card" }, el("div", { class: "row1" }, el("div", {}, el("b", {}, "Cambia indirizzo da solo"), el("div", { class: "mute" }, "La VPN passa a un altro server di " + c.name + ", per tutti i dispositivi insieme.")), sw));
  const past = m.turns.length ? [el("h2", {}, "Ultimi cambi"), el("div", { class: "card list" }, ...m.turns.map(t => info(when(t.ts), { ok: t.country ? land(t.country) : "", same: "Ha trovato lo stesso indirizzo", down: "Nessun server ha risposto" }[t.result], t.result === "down" ? "Non riuscito" : t.ip || "Fatto")))] : [];
  if (!f.on) return [...page, top, say, save, ...past];
  const note = el("div", { class: "mute", role: "status" }), tell = () => { note.textContent = !(f.every >= 5 && f.every <= 10080) ? "Da 5 a 10080 minuti, cioè una settimana." : f.every < 60 ? "Sotto l'ora chiamate, streaming e download si interrompono spesso, e molti siti chiedono di nuovo l'accesso." : everyText(f.every) + "."; };
  tell();
  const box = [];
  if (f.turns) {
    const g = await api(`/api/vpn/places?provider=${encodeURIComponent(c.provider)}&type=${c.type}`), names = Object.keys(g.places).map(k => [k, g.level === "country" ? land(k) : k]).sort((a, b) => a[1].localeCompare(b[1], LANG));
    const label = Object.fromEntries(names), chosen = el("div", { class: "mute", role: "status" }), tally = () => { chosen.textContent = f.places.length ? "Scelti: " + f.places.map(k => label[k] || k).join(", ") : "Scegline almeno due."; };
    tally();
    const list = el("div", { class: "scroll tall" }, ...names.map(([k, t]) => el("label", { class: "pick", "data-t": (t + " " + k).toLowerCase() }, el("input", { type: "checkbox", checked: f.places.includes(k), onchange: e => { f.places = e.target.checked ? [...f.places, k] : f.places.filter(x => x !== k); tally(); } }), el("span", {}, t))));
    box.push(el("div", { class: "card" }, chosen, ...finder("vt", "Cerca un paese", list)));
  }
  return [...page, top, el("div", { class: "card" }, el("label", { for: "ve" }, "Ogni quanti minuti"), el("input", { id: "ve", type: "number", inputmode: "numeric", min: 5, max: 10080, step: 1, value: f.every, oninput: e => { f.every = e.target.value === "" ? null : Number(e.target.value); tell(); } }), note),
    el("div", { class: "card" }, el("b", {}, "Dove"), opts([[false, c.place ? "Sempre " + (c.city || land(c.place)) : "Come adesso"], [true, "Più paesi, a turno"]], f.turns, x => f.turns = x)), ...box,
    el("div", { class: "card pale" }, el("b", {}, "A ogni cambio"), el("div", {}, "Chi usa la VPN resta senza Internet per qualche secondo, fino a qualche minuto se un server non risponde. Niente passa dalla linea normale.")), say, save, ...past];
}

function vpnPlace(m, sw) {
  const c = m.config, place = m.city || c.city || (c.place ? land(c.place) : "") || c.name, country = m.country ? land(m.country) : c.place && place !== land(c.place) ? land(c.place) : "";
  return el("div", { class: "card dark" }, el("div", { class: "row1" }, el("div", { class: "mute" }, sw ? "VPN accesa" : "Uscirai da"), sw || null), el("div", {}, el("div", { class: "big" }, place), el("div", { class: "mute" }, [country, m.ip].filter(Boolean).join(", ") || TYPES[c.type])),
    sw ? el("div", { class: "two" }, el("div", {}, el("div", { class: "mute" }, "Collegata da"), el("b", {}, m.since ? lasting(Date.now() / 1000 - m.since) : "n.d.")), el("div", {}, el("div", { class: "mute" }, "Traffico"), el("b", {}, size(m.rx + m.tx)))) : null);
}

async function vpnModule(v) {
  const m = v.module, title = el("h2", {}, "Uscire su Internet da una VPN"), say = saying(), c = m.config;
  if (m.step || m.busy) poke(3000);
  const old = m.version && m.wanted && m.version !== m.wanted;
  const tech = el("details", { class: "card" }, el("summary", {}, el("b", {}, "Modulo"), el("small", { class: "mute" }, " " + (m.error ? "non raggiungibile" : m.busy ? m.busy + "…" : "pronto"))), el("div", {}, info("gluetun", "", (m.version || "n.d.").replace(/^v/, "")), act("Aggiorna il modulo", "", async () => { await api("/api/vpn/update", { ok: true }); await show(); }, say),
    m.ready ? el("div", { class: "mute" }, "Preparato OPNsense, puoi togliere all'utente ezyopn il permesso «Interfaces: Assign network ports». Serve di nuovo solo per rimuovere il modulo.") : null,
    el("div", { class: "mute" }, "Se è in arrivo una versione nuova, la VPN si riavvia. Se non torna su, resta quella di prima. Per togliere il modulo, nella shell di Proxmox:"), el("pre", {}, PLUGIN_VPN.replace("install", "remove"))));
  if (!m.ready) return [title, el("div", { class: "card" }, el("b", {}, m.step || "Ultimo passo: prepara OPNsense"), m.step ? el("div", { class: "mute", role: "status" }, "Può volerci un minuto. Le altre reti non cambiano.") : el("div", {}, "EzyOpn assegna la scheda del modulo e crea il suo gateway. Prima, in System, Access, Users, aggiungi all'utente ezyopn:"),
    m.step ? null : el("ul", { class: "tight" }, el("li", {}, "Interfaces: Assign network ports"), el("li", {}, "System: Gateways")), m.step ? null : el("div", { class: "mute" }, "Il primo permette di cambiare tutte le interfacce: quando ha finito puoi toglierlo.")),
    m.failed ? el("div", { class: "warn", role: "alert" }, m.failed[0].toUpperCase() + m.failed.slice(1) + ".") : null, say, m.step ? null : act("Prepara OPNsense", "main", async () => { await api("/api/vpn/setup", { ok: true }); await show(); }, say), tech];
  const set = el("a", { class: "btn main center", href: "#vpn/setup", onclick: () => { vpnDraft = null; } }, "Configura la VPN");
  const broken = m.error ? el("div", { class: "warn" }, m.error[0].toUpperCase() + m.error.slice(1) + "." + (v.own && v.on ? " Chi usa la VPN resta senza Internet." : "")) : v.error ? el("div", { class: "warn" }, "Non applicata: " + v.error) : null;
  if (!c) return [title, broken, el("div", { class: "card" }, el("div", { class: "big2" }, el("b", {}, "Scegli chi esce con un altro indirizzo")), el("div", {}, "Un dispositivo, alcuni o tutta la casa passano dalla VPN del tuo abbonamento. Gli altri restano sulla linea normale."), m.busy ? el("div", { class: "mute", role: "status" }, m.busy + "…") : set, el("div", { class: "mute" }, "Servono pochi minuti e le credenziali del tuo provider.")), tech];
  const on = v.own && v.on, power = x => act(x ? "Accendi la VPN" : "Spegni la VPN", x ? "main" : "stop", async () => { if (!x && !confirm("Spegnere la VPN?\n\nI dispositivi tornano su Internet dalla linea normale, con il tuo indirizzo di casa.")) return show(); await api("/api/vpn/power", { on: x }); await show(); }, say);
  const link = (a, b, x, href, fn) => el("a", { class: "row", href, onclick: fn }, el("div", {}, el("b", {}, a), b ? el("small", {}, b) : null), el("div", { class: "num" }, x + " ›")), jump = n => () => { vpnDraft = null; vpnStart = n; };
  const rows = el("div", { class: "card list" }, link("Provider", TYPES[c.type], c.name, "#vpn/setup", jump(0)), c.provider === "custom" ? null : link("Uscita", c.city || !c.place ? "" : "Qualsiasi città", [c.city, c.place && land(c.place)].filter(Boolean).join(", ") || "Scegli tu", "#vpn/setup", jump(2)), link("Dalla VPN", v.dns ? "Con le richieste DNS" : "Richieste DNS da OPNsense", whoText(v), "#vpn/who", () => { form = null; }), link("Mai dalla VPN", "Sempre dalla linea normale", !v.free.length ? "Nessuno" : v.free.length === 1 ? "1 dispositivo" : v.free.length + " dispositivi", "#vpn/never", () => { form = null; }), c.provider === "custom" ? null : link("Rotazione", m.next && on ? "Prossimo cambio: " + (m.next * 1000 <= Date.now() ? "tra poco" : when(m.next)) : "", v.every ? everyText(v.every) : "Spenta", "#vpn/turn", () => { form = null; }), link("Credenziali", "Salvate nel modulo", "Sostituisci", "#vpn/setup", jump(1)));
  if (!on) return [title, broken, el("div", { class: "card" }, el("b", {}, m.busy ? m.busy + "…" : "La VPN è spenta"), el("div", { class: "mute" }, "Tutti escono dalla linea normale."), m.busy ? null : v.all || v.macs.length ? power(true) : el("a", { class: "btn main center", href: "#vpn/who" }, "Scegli chi passa dalla VPN")), m.last_error ? el("div", { class: "warn" }, m.last_error) : null, say, rows, tech];
  const again = el("div", { class: "two" }, act("Cambia server", "", async () => { await api("/api/vpn/another", { ok: true }); await show(); }, say), el("button", { type: "button", onclick: () => show() }, "Ricontrolla"));
  if (m.up && !m.busy) return [title, broken, vpnPlace(m, el("button", { type: "button", role: "switch", class: "switch", "aria-checked": "true", "aria-label": "VPN accesa", onclick: async e => { if (!confirm("Spegnere la VPN?\n\nI dispositivi tornano su Internet dalla linea normale, con il tuo indirizzo di casa.")) return; e.currentTarget.disabled = true; try { await api("/api/vpn/power", { on: false }); await show(); } catch (x) { fail(x, say); } } })), say, rows, again, tech];
  poke(5000);
  return [title, el("div", { class: "state" }, el("b", { role: "status" }, m.busy ? m.busy + "…" : "La VPN non risponde"), el("div", {}, (v.all ? "La casa è senza Internet, tranne le eccezioni." : "Chi usa la VPN è senza Internet.") + " Niente passa dalla linea normale."), m.busy ? null : el("div", { class: "mute" }, "Il modulo continua a riprovare da solo.")), broken, m.last_error && !m.busy ? el("div", { class: "warn" }, m.last_error) : null, say,
    m.busy ? null : again, rows, el("div", { class: "card" }, el("b", {}, "Usare la linea normale"), el("div", { class: "mute" }, "I dispositivi tornano su Internet, ma con il tuo indirizzo di casa."), power(false)), m.detail ? el("details", { class: "card" }, el("summary", {}, "Dettagli tecnici"), el("div", {}, el("pre", {}, m.detail))) : null, tech];
}
let vpnStart = 0; // da quale passo ricominciare quando si cambia una cosa sola

// Pagina principale: linea e VPN.
function lineLamp(h) {
  const l = h.line, x = h.speed, t = x.last[0];
  return lamp("#line", "line", l?.down ? "bad" : l?.ms != null ? "ok" : "off", "Linea Internet", !l ? "Misura spenta" : l.down ? "Non funziona" : l.ms == null ? "In attesa" : "Funziona",
    [...(x.running ? ["Misuro la velocità…"] : t ? ["↓ " + speed(t.down), "↑ " + speed(t.up)] : ["Velocità non ancora misurata"]), l && !l.down && l.ms != null ? "Ritardo " + dec(l.ms) + " ms" : null, t && !x.running ? "Misurata " + when(t.ts).replace("oggi, ", "alle ") : null]);
}
const vpnLamp = v => lamp("#vpn", "vpn", !v.on ? "off" : v.up ? "ok" : v.busy ? "wait" : "bad", "VPN", !v.on ? "Spenta" : v.up ? "Accesa" : v.busy ? "Si collega…" : "Non risponde",
  !v.on ? ["Tutti escono dalla linea normale"] : [v.up && v.country ? land(v.country) : null, v.up ? v.ip : null, v.all ? (v.free ? "Tutti tranne " + v.free : "Tutta la casa") : v.n === 1 ? "1 dispositivo" : v.n + " dispositivi", v.up ? null : "Chi la usa è senza Internet"]);
const phoneLamp = p => lamp("#phone", "phone", p.state, "Telefono", p.error ? "Non verificabile" : { ok: "Operativo", bad: p.lost === p.total ? "Non operativo" : "Operativo in parte", wait: p.at ? "Stato sconosciuto" : "In attesa", off: p.total ? "Disattivato" : "Nessun numero" }[p.state],
  [p.error ? "Il FRITZ!Box non dà risposta" : p.lost ? (p.lost === 1 ? "1 numero caduto" : p.lost + " numeri caduti") + " su " + p.total : p.total === 1 ? "1 numero" : p.total ? p.total + " numeri" : null, p.call && !p.error ? "In chiamata" : null]);

const WIFI = { best: ["ok", "Ottimo"], good: ["ok", "Buono"], fair: ["wait", "Discreto"], bad: ["bad", "Da vedere"], none: ["off", "Nessuno collegato"], wait: ["wait", "Sconosciuto"] };
const wifiLamp = w => lamp("#omada", "omada", WIFI[w.word][0], "Wi-Fi", WIFI[w.word][1], [w.error ? "Omada non dà risposta" : w.why[0], w.why[1], w.why.length || w.error ? null : w.n === 1 ? "1 dispositivo" : num(w.n) + " dispositivi"]);

// Tailscale: entrare in casa da fuori. L'accesso si fa sul sito di Tailscale, qui non passa nessuna chiave.
let tailForm = null;
async function tailCards() {
  const say = saying(), title = el("h2", {}, "Entrare in casa da fuori");
  let t;
  try { t = await api("/api/tailscale"); } catch (x) { if (x instanceof NeedLogin) throw x; return [title, el("div", { class: "warn" }, "Tailscale non leggibile: " + x.message)]; }
  const again = act("Ricontrolla", "", show, say), out = (text, href) => el("a", { class: "btn main", href, target: "_blank", rel: "noopener noreferrer" }, text);
  if (t.state === "missing") return [title, el("div", { class: "card" }, el("b", {}, "Tailscale non è ancora installato"), el("div", {}, "Ti fa raggiungere casa ed EzyOpn da telefono e computer, ovunque sei, senza aprire porte. Serve un account Tailscale; per uso personale c'è un piano gratuito."),
    el("ol", {}, el("li", {}, "In OPNsense apri System, Firmware, Plugins, mostra anche i plugin della comunità e installa os-tailscale."), el("li", {}, "In System, Access, Users aggiungi all'utente ezyopn il permesso «Tailscale»."), el("li", {}, "Torna qui: il resto si fa dall'app.")), again, say)];
  if (t.state === "denied") return [title, el("div", { class: "warn" }, "Manca un permesso: in OPNsense aggiungi all'utente ezyopn «Tailscale»."), again, say];
  if (!["ready", "off"].includes(t.state)) setTimeout(() => location.hash === "#vpn" && !document.querySelector("dialog, details[open], button:disabled") && !/INPUT|TEXTAREA/.test(document.activeElement?.tagName) && show(), 5000);
  tailForm ??= { nets: (t.nets.length ? t.nets : t.suggest).join("\n"), exit: t.exit };
  const f = tailForm, send = async on => { await api("/api/tailscale", on ? { on, nets: f.nets.split(/[\s,;]+/).filter(Boolean), exit: f.exit } : { on }); tailForm = null; await show(); };
  const choices = [el("label", { for: "tn" }, "Reti di casa da raggiungere, una per riga"), el("textarea", { id: "tn", rows: 2, placeholder: "192.168.1.0/24", autocapitalize: "none", spellcheck: "false", oninput: e => f.nets = e.target.value }, f.nets),
    el("div", { class: "row1" }, el("div", {}, el("b", {}, "Internet passando da casa"), el("div", { class: "mute" }, "Utile sulle reti Wi-Fi pubbliche. Si sceglie poi dal telefono, nell'app Tailscale")), el("button", { type: "button", role: "switch", class: "switch", "aria-checked": String(f.exit), "aria-label": "Internet passando da casa", onclick: () => { f.exit = !f.exit; show(); } }))];
  const note = el("div", { class: "mute" }, "Chi entra da Tailscale si presenta alla rete come OPNsense: pause, filtri per gruppo e blocchi di EzyOpn non lo riconoscono. Chi può entrare si decide su login.tailscale.com.");
  if (t.state === "off") return [title, el("div", { class: "card" }, el("div", {}, "Raggiungi casa ed EzyOpn da fuori, senza aprire porte."), ...choices, act("Accendi Tailscale", "main", () => send(true), say), say, note)];
  const words = { login: "Manca l'accesso al tuo account", approve: "In attesa della tua approvazione su Tailscale", stopped: "Fermo", down: "Non risponde: può servire un minuto", starting: "Si sta avviando…" };
  const off = act("Spegni Tailscale", "stop", async () => { if (!confirm("Spegnere Tailscale?\n\nSe adesso sei collegato da fuori, perdi subito l'accesso a casa e a EzyOpn.")) return show(); await send(false); }, say);
  if (t.state !== "ready") return [title, el("div", { class: "card" }, el("b", { role: "status" }, words[t.state]),
    t.state === "login" ? (t.url ? out("Accedi con Tailscale", t.url) : el("div", {}, "Il link non è ancora pronto. Se non compare entro un minuto, crea una chiave su login.tailscale.com e incollala in OPNsense, VPN, Tailscale, Authentication. Non scriverla qui.")) : null,
    t.state === "login" && t.url ? el("div", { class: "mute" }, "Si apre il sito di Tailscale: accedi e autorizza OPNsense. Poi torna qui.") : null, t.state === "approve" ? out("Apri Tailscale", "https://login.tailscale.com/admin/machines") : null, off, say)];
  const todo = [...t.waiting.map(n => "la rete " + n), ...(t.exit && !t.exit_ok ? ["l'uscita su Internet da casa"] : [])], days = t.me.expires ? Math.ceil((t.me.expires - Date.now() / 1000) / 86400) : null;
  return [title, todo.length ? el("div", { class: "card warn" }, el("b", {}, "Manca un'approvazione"), el("div", {}, `Su Tailscale apri il menu di «${t.me.name}», Edit route settings, e approva ${todo.join(" e ")}.`), out("Apri Tailscale", "https://login.tailscale.com/admin/machines")) : null,
    el("div", { class: "card list" }, info("Tailscale", t.me.name, t.me.online ? "Collegato" : "Non collegato"), info("Indirizzo", "", t.me.ip), t.nets.length ? info("Reti raggiungibili", t.nets.join(", "), t.waiting.length ? "Da approvare" : "Attive") : null,
      t.exit ? info("Internet da casa", "", t.exit_ok ? "Attivo" : "Da approvare") : null, days == null ? null : info("L'accesso scade", days > 30 ? "Per evitarlo scegli «Disable key expiry» su Tailscale" : "Dopo non potrai più entrare da fuori: scegli «Disable key expiry» su Tailscale", days > 0 ? "tra " + days + (days === 1 ? " giorno" : " giorni") : "scaduto")),
    t.peers.length ? el("h2", {}, "I tuoi dispositivi su Tailscale") : null, t.peers.length ? el("div", { class: "card list" }, ...t.peers.map(p => info(p.name, [p.os, p.ip, !p.online ? (p.seen ? "visto " + when(p.seen) : "") : p.direct ? "diretto" : ""].filter(Boolean).join(", "), p.online ? "Collegato" : "Spento"))) : el("div", { class: "card" }, "Installa l'app Tailscale sul telefono ed entra con lo stesso account: poi apri EzyOpn con l'indirizzo che usi in casa."),
    el("details", { class: "card" }, el("summary", {}, el("b", {}, "Impostazioni di Tailscale")), el("div", {}, ...choices, act("Salva", "main", async () => { if (!confirm("Salvare?\n\nTailscale si riavvia: chi è collegato da fuori si stacca per qualche secondo.")) return show(); await send(true); }, say), off, say)), note];
}
// VirusTotal: quanti motori segnalano un indirizzo o un sito
const VT = { bad: r => `Pericoloso per ${r.bad} motori su ${r.total}`, doubt: r => `Segnalato da ${r.bad + r.odd} ${r.bad + r.odd === 1 ? "motore" : "motori"} su ${r.total}, può essere un errore`, clean: r => `Nessuna segnalazione da ${r.total} motori, ma non è una garanzia`, unknown: () => "VirusTotal non lo conosce" };
const whose = k => ({ service: "Servizio noto: ", study: "Scanner di ricerca: ", shared: "Uscita condivisa: " })[k.kind] + k.name;
const vtRow = r => el("div", { class: r.verdict === "bad" ? "warn" : "mute" }, el("b", {}, r.target), el("div", {}, VT[r.verdict](r) + "."), r.names.length ? el("div", {}, r.names.join(", ")) : null,
  el("a", { href: r.link, target: "_blank", rel: "noopener noreferrer" }, "Apri la scheda"), ", verificato " + when(r.ts));
function verified(x) {
  const all = x.checked || [], say = saying(), ask = !x.handled && (all.length < x.targets || all.some(r => r.old));
  return !all.length && !ask ? null : el("div", { class: "stack" }, ...all.map(vtRow), ask ? act("Verifica su VirusTotal", "", async () => { await api("/api/verify", { alarm: x.id }); await show(); }, say) : null, say);
}
function vtCard(p, sw) {
  if (!p.virustotal) return el("details", { class: "card" }, el("summary", {}, el("b", {}, "VirusTotal"), el("small", { class: "mute" }, " facoltativo")), el("div", { class: "mute" }, "Chiede a decine di antivirus se un indirizzo sospetto è pericoloso. Serve una chiave gratuita, per uso personale. Nella shell di Proxmox, con l'ID del container al posto di ID:"), el("pre", {}, "pct exec ID -- /usr/local/sbin/ezyopn --enable-virustotal"));
  const field = el("input", { id: "vt", autocomplete: "off", autocapitalize: "none", spellcheck: "false", placeholder: "Per esempio esempio.it", maxlength: 253 }), say = saying(), found = el("div", { class: "stack", role: "status" });
  return el("div", { class: "card" }, el("div", { class: "row1" }, el("div", {}, el("b", {}, "VirusTotal, verifica automatica"), el("div", { class: "mute" }, "Controlla gli avvisi e i segnali incerti. Ti avvisa se almeno tre motori confermano")), sw("vt", "Verifica automatica con VirusTotal", "Accendere la verifica automatica?\n\nA VirusTotal vanno gli indirizzi e i nomi dei siti che hanno generato un segnale, mai il dispositivo.")),
    p.virustotal.error ? el("div", { class: "warn" }, p.virustotal.error + ".") : null,
    el("form", { class: "stack", onsubmit: async e => { e.preventDefault(); const go = e.submitter; go.disabled = true; say.textContent = ""; try { found.replaceChildren(...(await api("/api/verify", { target: field.value })).results.map(vtRow)); } catch (x) { fail(x, say); } go.disabled = false; } }, el("label", { for: "vt" }, "Sito o indirizzo da verificare"), field, el("button", {}, "Verifica"), found, say),
    el("div", { class: "mute" }, `Ricerche di oggi: ${p.virustotal.today} su 500`));
}
// Il controllo di salute prima di un aggiornamento: verde, da sapere, da sistemare
const healthRows = items => el("div", { class: "list" }, ...items.map(x => el("div", { class: "row" }, el("div", {}, el("b", { class: "key" }, el("i", { class: "dot " + (x.ok === true ? "ok" : x.ok === false ? "bad" : "wait") }), x.what), el("small", {}, x.text)), el("div", { class: "num" }, x.ok === true ? "A posto" : x.ok === false ? "Da sistemare" : "Da sapere"))));
const healthCard = (title, h, more) => el("div", { class: "card" + (h.word === "stop" ? " warn" : "") }, el("b", {}, title), el("div", { class: "mute" }, { ready: "Tutto a posto: puoi aggiornare.", warn: "Puoi aggiornare. Leggi prima i punti «Da sapere».", stop: "Non si aggiorna finché non sistemi i punti «Da sistemare»." }[h.word]), healthRows(h.items), ...[].concat(more || []));
// Un programma che vive in un altro container: versione nuova, controlli, come aggiornarlo
async function keepCards(k, kind, name, why, steps) {
  const pre = k.state === "ok" || k.state === "unknown" ? null : await api("/api/preflight?kind=" + kind);
  return [el("div", { class: "card" }, el("b", {}, { ok: "Hai l'ultima versione", unknown: "Non so ancora se c'è una versione nuova", ready: "Pronto per l'aggiornamento", stop: "Non aggiornarlo ancora", check: "C'è una versione nuova: prima controlla il sistema", unsure: "C'è una versione nuova, con qualche dubbio" }[k.state]),
      el("div", { class: "mute" }, [k.now ? `Installata la ${k.now}` : "", pre ? `disponibile la ${k.new}` : "", pre && k.date ? "uscita il " + new Date(k.date).toLocaleDateString() : ""].filter(Boolean).join(", ")),
      pre && k.notes ? el("a", { href: k.notes, target: "_blank", rel: "noopener noreferrer" }, "Note della versione, in inglese") : null, k.error ? el("div", { class: "mute" }, "Ultimo controllo non riuscito: " + k.error) : null),
    pre ? healthCard("Controllo prima di aggiornare", pre) : null,
    pre ? el("div", { class: "card" }, el("b", {}, k.facts_at ? "Ripeti il controllo del container" : "Controlla il suo container"), el("div", {}, why), el("pre", {}, `bash -c "$(curl -fsSL https://raw.githubusercontent.com/massan71/ezyopn/main/plugins.sh)" -- check ${name}`), k.facts_at ? el("div", { class: "mute" }, "Ultimo controllo " + when(k.facts_at) + ". Vale 30 giorni") : null) : null,
    pre && ["ready", "unsure"].includes(k.state) ? el("div", { class: "card" }, el("b", {}, "Come aggiornare"), el("ol", {}, ...steps.map(x => el("li", {}, x)))) : null];
}
// Un indirizzo o una rete intera da bloccare a mano, in entrata e in uscita
function blockCard(p) {
  const field = el("input", { id: "ban", autocomplete: "off", autocapitalize: "none", spellcheck: "false", placeholder: "Per esempio 203.0.113.0/24", maxlength: 49 }), say = saying(), n = p.blocked.length;
  return el("details", { class: "card", ...(n && { open: "" }) }, el("summary", {}, el("b", {}, n ? `Bloccati da te, ${n}` : "Blocca un indirizzo o una rete")),
    el("form", { class: "stack", onsubmit: async e => { e.preventDefault(); const go = e.submitter, x = field.value.trim(); if (!x) return; go.disabled = true; say.textContent = ""; try { if (await blockIp(x)) return await show(); } catch (x) { fail(x, say); } go.disabled = false; } },
      el("label", { for: "ban" }, "Indirizzo o rete di Internet"), field, el("button", {}, "Blocca"), say),
    el("div", { class: "mute" }, "Vale per tutta la casa, in entrata e in uscita. Utile quando gli attacchi arrivano da molti indirizzi della stessa rete."),
    n ? el("div", {}, ...p.blocked.slice().reverse().map(x => el("div", { class: "row" }, el("div", {}, el("b", {}, x.ip), el("small", {}, when(x.ts))), act("Togli", "", async () => { await api("/api/protection/block", { ip: x.ip, on: false }); await show(); }, say)))) : null);
}
// Sul singolo dispositivo: accesso d'emergenza, appunti, accensione
function rescueCard(d) {
  if (!caps.control || d.quarantine) return null;
  const say = saying(), go = minutes => async () => { const r = await api("/api/rescue", { mac: d.mac, minutes }); await show(); if (minutes && !r.dns) fail(new Error("Fatto, ma i filtri DNS restano: in OPNsense manca all'utente ezyopn il permesso «Firewall: NAT: Destination NAT».")); };
  if (d.emergency) return el("div", { class: "state" }, el("div", {}, el("b", {}, "Accesso d'emergenza"), el("div", {}, "Niente lo blocca fino a " + when(d.emergency))), act("Finisci adesso", "dark", go(0), say), say);
  return el("details", { class: "card" }, el("summary", {}, el("b", {}, "Accesso d'emergenza"), el("small", { class: "mute" }, " sospende tutti i blocchi")), el("div", {}, el("div", { class: "mute" }, "Per un po' non valgono pause, regole, elenchi, paesi e filtri. Se è protetto da una VPN, continua a usarla."),
    el("div", { class: "opts" }, act("15 minuti", "", go(15), say), act("1 ora", "", go(60), say), act("4 ore", "", go(240), say)), say));
}
const signal = r => r >= -60 ? "ottimo" : r >= -67 ? "buono" : r >= -75 ? "discreto" : "debole";
function spotCard(d) {
  const w = d.spot;
  if (!w || !d.online) return null;
  return el("a", { class: "card row1" + (w.weak ? " warn" : ""), href: "#omada" }, el("div", {}, el("b", {}, w.wifi ? `Wi-Fi: ${w.at || "access point sconosciuto"}` : `Via cavo: ${w.at || "switch sconosciuto"}` + (w.port ? `, porta ${w.port}` : "")),
    w.wifi ? el("div", { class: "mute" }, [w.ssid ? `Rete «${w.ssid}»` : null, w.rssi ? `segnale ${signal(w.rssi)} (${w.rssi} dBm)` : null, w.band || null].filter(Boolean).join(", ")) : null,
    w.weak ? el("div", {}, "Se va piano, il motivo può essere questo.") : w.busy ? el("div", { class: "mute" }, `Il canale è occupato al ${w.busy}%: può rallentare.`) : null), "›");
}
function wifiHelp(d) {
  if (!d.spot?.wifi || !d.online) return null;
  const say = saying();
  return el("details", { class: "card" }, el("summary", {}, el("b", {}, "Il Wi-Fi va male?")), el("div", {}, el("div", {}, "Ricollegalo: si stacca per pochi secondi e sceglie di nuovo l'access point migliore."),
    act("Ricollega", "main", async () => { await api("/api/omada/reconnect", { mac: d.mac }); throw new Error("Fatto: torna tra pochi secondi."); }, say), say,
    el("a", { href: "#omada/" + d.spot.node }, `Non basta? Riavvia «${d.spot.at}»`)));
}
function banCard(d) {
  const say = saying(), set = on => async () => { await api("/api/omada/exclude", { mac: d.mac, on }); await show(); };
  if (d.banned === true) return el("div", { class: "card" }, el("b", {}, "Escluso dal Wi-Fi"), el("div", { class: "mute" }, "L'hai escluso da Omada: si riammette da lì."));
  if (d.banned) return el("div", { class: "state" }, el("div", {}, el("b", {}, "Escluso dal Wi-Fi"), el("div", {}, "Da " + when(d.banned) + ", finché non lo riammetti tu")), act("Riammetti", "dark", set(false), say), say);
  if (!d.spot?.wifi || d.safe) return null;
  return el("details", { class: "card" }, el("summary", {}, el("b", {}, "Escludi dal Wi-Fi"), el("small", { class: "mute" }, " fuori da tutta la rete")), el("div", {}, el("div", {}, "Non potrà più collegarsi al Wi-Fi di casa: niente Internet e niente altri dispositivi. Vale finché non lo riammetti."),
    d.random_mac ? el("div", { class: "warn" }, "Usa un indirizzo Wi-Fi privato: se lo cambia, può rientrare. Per tenerlo fuori davvero, cambia anche la password del Wi-Fi.") : null,
    act("Escludi dal Wi-Fi", "stop", async () => { if (!confirm(`Escludere ${name(d)} dal Wi-Fi?\n\nSe è il telefono che stai usando, perdi subito il collegamento e dovrai riammetterlo da un altro dispositivo.`)) return show(); await set(true)(); }, say), say));
}
function traitCard(d) {
  const say = saying(), row = (key, title, text) => el("div", { class: "row1" }, el("div", {}, el("b", {}, title), el("div", { class: "mute" }, text)),
    el("button", { type: "button", role: "switch", class: "switch", "aria-checked": String(!!d[key]), "aria-label": title, onclick: async e => { const b = e.currentTarget; b.disabled = true; try { await api("/api/trait", { mac: d.mac, key, on: !d[key] }); await show(); } catch (x) { b.disabled = false; fail(x, say); } } }));
  return el("div", { class: "card" }, caps.control && !d.quarantine ? row("safe", "Intoccabile", "Niente pausa, blocco, quarantena o linea lenta, nemmeno con un gruppo. Filtri, elenchi, paesi e regole per tutta la rete valgono ancora.") : null,
    row("p2p", "Bittorrent OK", "Qui BitTorrent è normale: niente avvisi per il suo uso e per gli indirizzi sospetti incontrati scambiando. Restano i blocchi e gli avvisi di malware."), say);
}
function fixedCard(d, f) {
  const say = saying(), box = el("input", { id: "fx", inputmode: "decimal", autocomplete: "off", maxlength: 15, value: f.ip || d.ip || "" });
  const put = ip => async () => { const r = await api("/api/fixed", { mac: d.mac, ip }); await show(); if (ip && !r.same) fail(new Error("Fatto. Lo prende quando si ricollega: spegni e riaccendi il suo Wi-Fi, o staccalo e riattaccalo."), document.querySelector("#fxsay") || say); };
  const body = f.state === "denied" ? [el("div", { class: "mute" }, `Per sceglierlo da qui, in OPNsense aggiungi all'utente ezyopn il permesso «${f.need}».`)]
    : f.state === "none" ? [el("div", { class: "mute" }, "In OPNsense non trovo un server DHCP Kea o Dnsmasq acceso.")]
    : f.state === "error" ? [el("div", { class: "mute" }, "Non leggibile adesso: " + f.error)]
    : f.mine === false ? [el("div", {}, `Fisso: ${f.ip}`), el("div", { class: "mute" }, "Impostato a mano in OPNsense: si cambia da lì.")]
    : [d.random_mac ? el("div", { class: "warn" }, "Usa un indirizzo Wi-Fi privato: se lo cambia, l'IP fisso non vale più. Sul telefono scegli «Fisso» o disattivalo per questa rete.") : null,
      el("label", { for: "fx" }, f.ip ? "Sempre questo indirizzo" : "Dagli sempre lo stesso indirizzo"), box, el("div", { class: f.ip ? "two" : "" }, act(f.ip ? "Cambia" : "Rendi fisso", "main", () => put(box.value.trim())(), say), f.ip ? act("Togli", "", put(null), say) : null),
      el("div", { class: "mute" }, "Meglio fuori dall'intervallo che OPNsense assegna da solo, oppure tieni quello di adesso.")];
  return el("details", { class: "card" }, el("summary", {}, el("b", {}, "Indirizzo IP"), el("small", { class: "mute" }, f.ip ? ` fisso, ${f.ip}` : " assegnato da OPNsense")), el("div", {}, ...body, say, el("div", { id: "fxsay", role: "status" })));
}
function noteCard(d) {
  const box = el("textarea", { id: "nt", rows: 3, maxlength: 1000, placeholder: "Per esempio: comprata nel 2024, garanzia nel cassetto" }, d.note || ""), say = saying();
  return el("details", { class: "card", open: !!d.note }, el("summary", {}, el("b", {}, "Appunti")), el("div", {}, box, act("Salva appunti", "", async () => { await api("/api/device", { mac: d.mac, note: box.value }); say.textContent = "Salvati."; }, say), say, el("div", { class: "mute" }, "Restano qui: non vanno a Ettore, a Claude o al SIEM.")));
}
function wakeCard(d) {
  const say = saying();
  return el("div", { class: "card" }, el("b", {}, "Accendi da remoto"), d.wakeable ? act("Accendi", "", async () => { await api("/api/wake", { mac: d.mac }); say.textContent = "Segnale inviato: può volerci un minuto."; }, say) : null, say,
    el("div", { class: "mute" }, d.wakeable ? "Funziona con i computer che hanno Wake-on-LAN acceso nel BIOS, meglio se collegati con il cavo." : "È in un'altra rete: da qui il segnale non arriva."));
}
function fluidCard(f, best) {
  const say = saying(), poll = () => setTimeout(() => location.hash === "#line" && show(), 2000);
  if (f.step) { poll(); return el("div", { class: "card", role: "status" }, el("b", {}, "Linea fluida"), el("div", {}, f.step + "…")); }
  const m = f.measured, down = el("input", { id: "fd", inputmode: "numeric", value: f.down || m?.down || "" }), up = el("input", { id: "fu", inputmode: "numeric", value: f.up || m?.up || "" });
  const send = on => async () => { await api("/api/fluid", { on, ...(on && { down: down.value, up: up.value }) }); await show(); };
  return el("div", { class: "card" }, el("b", {}, "Linea fluida" + (f.on ? ", accesa" : "")), f.error ? el("div", { class: "warn" }, shaperError(f.error)) : null,
    el("div", { class: "mute" }, "Divide la linea in modo equo: un download non fa più scattare videochiamate e giochi. Costa circa il 10% della velocità massima."),
    el("div", { class: "two" }, el("div", {}, el("label", { for: "fd" }, "Scarica, Mbit/s"), down), el("div", {}, el("label", { for: "fu" }, "Invia, Mbit/s"), up)),
    f.on ? el("div", { class: "two" }, act("Aggiorna", "", send(true), say), act("Spegni", "", send(false), say)) : act("Accendi", "main", send(true), say), say,
    el("div", { class: "mute" }, f.on ? "Le velocità sono quelle vere della linea, senza limite. Per rimisurarle spegni prima la linea fluida." : m ? "Le velocità vengono dalle ultime prove. Oltre i 500 Mbit/s il processore di OPNsense può non farcela: dopo averla accesa rifai una prova." : "Fai prima una prova di velocità, qui sopra."));
}
function threatAlarm(x) {
  const a = x.about, done = async () => { await api("/api/alarm", { id: x.id }); await show(); };
  return el("div", { class: "stack" }, el("div", { class: "mute" }, "Propongo di bloccarlo:"), el("div", { class: "two" },
      a.site ? act("Blocca il sito", "stop", async () => { if (!askBlock(a.site)) return show(); await api("/api/site", { domain: a.site, what: "block" }); await done(); }) : null,
      a.ip ? act("Blocca l'indirizzo", "stop", async () => { if (!await blockIp(a.ip, x.mac)) return show(); await done(); }) : null),
    el("div", { class: "two" }, x.mac && !x.hold && !x.safe ? act("Isola il dispositivo", "", async () => { if (!confirm(`Togliere la rete a ${name(x)}?`)) return show(); await hold(x.mac, "block"); await done(); }) : null, act("Ignora allarme", "", done)));
}
// Indagini: il modello legge il fascicolo dell'avviso e propone, la persona decide.
const money = n => Number(n).toLocaleString(LOC, { minimumFractionDigits: 2, maximumFractionDigits: 2 });
const cents = n => n < .01 ? "meno di 1 centesimo" : n < 1 ? Math.round(n * 100) + " centesimi di dollaro" : money(n) + " $";
// la chiave API di Claude: si scrive e si sostituisce, non si rilegge
function claudeKey(b) {
  const say = saying(), box = el("input", { id: "ck", type: "password", autocomplete: "off", autocapitalize: "none", spellcheck: "false", placeholder: "sk-ant-…" });
  const save = act(b.off ? "Verifica e salva" : "Sostituisci", b.off ? "main" : "", async () => { const key = box.value.trim(); if (!key) { say.textContent = "Incolla la chiave."; return; } await api("/api/brain/key", { key }); box.value = ""; await show(); }, say);
  const form = [el("label", { for: "ck" }, "Chiave API"), box, save, say, el("div", { class: "mute" }, "Resta nel container di EzyOpn e va solo ad Anthropic. Non si può rileggere, solo sostituire, e non finisce nelle copie di sicurezza o nei registri.")];
  if (b.off) return el("div", { class: "card" }, el("b", {}, "Collega Claude"), el("div", {}, "Serve una chiave API di Anthropic, a consumo e separata dall'abbonamento a Claude."), el("a", { href: "https://platform.claude.com/settings/keys", target: "_blank", rel: "noopener noreferrer" }, "Crea la chiave su platform.claude.com"), ...form);
  return el("details", { class: "card" }, el("summary", {}, el("b", {}, "Chiave API"), el("div", { class: "mute" }, b.key === "app" ? "Salvata nell'app" : "Impostata dal container")), ...form,
    b.key === "app" ? act("Togli la chiave", "stop", async () => { if (!confirm("Togliere la chiave?\n\nIndagini e Sentinella si fermano. Se non ti serve più, revocala anche su platform.claude.com.")) return; await api("/api/brain/key", { remove: true }); await show(); }, say) : null);
}
// la Sentinella: le ronde di Claude, nella pagina Claude
function sentinel(s) {
  if (s.off) return [];
  const say = saying(), set = b => async () => { try { await api("/api/sentry", b); await show(); } catch (x) { fail(x, say); } };
  if (s.running) setTimeout(() => location.hash === "#claude" && show(), 5000);
  const done = s.rounds.filter(r => r.state === "done"), last = s.rounds.filter(r => r.state !== "running");
  const title = { harmless: "Tutto bene", check: "Da verificare", serious: "Serio: conviene agire" }, why = { alarm: "Per un avviso nuovo", patrol: "Ronda regolare", asked: "Chiesta da te" };
  const round = r => el("details", { class: "card" + (r.state !== "done" || r.result.verdict === "serious" ? " warn" : "") }, el("summary", {}, el("b", {}, r.state === "done" ? title[r.result.verdict] : "Ronda non riuscita"), el("div", { class: "mute" }, when(r.ts))),
    ...(r.state !== "done" ? [el("div", {}, r.error)] : [el("div", {}, r.result.summary), r.result.why.length ? el("ul", { class: "tight" }, ...r.result.why.map(x => el("li", {}, x))) : null,
      r.result.checks.length ? el("b", {}, "Cosa puoi controllare") : null, r.result.checks.length ? el("ol", { class: "tight" }, ...r.result.checks.map(x => el("li", {}, x))) : null,
      ...r.result.actions.map(a => el("a", { class: "row", href: "#" + a.page }, el("div", {}, el("b", {}, a.sentence), el("small", {}, a.reason)), el("div", { class: "num" }, "›")))]),
    el("div", { class: "mute" }, why[r.why]), r.usd ? el("div", { class: "mute" }, `Costo: ${cents(r.usd)}`) : null);
  return [el("h2", {}, "Sentinella"), el("div", { class: "card" }, el("div", { class: "row1" }, el("div", {}, el("b", {}, "Sorveglia da sola"), el("div", { class: "mute" }, "Claude controlla la rete a intervalli regolari e quando arriva un avviso che conta. Legge soltanto: ogni proposta aspetta la tua approvazione")),
      el("button", { type: "button", role: "switch", class: "switch", "aria-checked": String(s.on), "aria-label": "Sorveglia da sola", onclick: async () => {
        if (!s.on && !confirm("Accendere la Sentinella?\n\nA ogni ronda i dati della rete vanno ad Anthropic senza chiedertelo ogni volta. I nomi diventano sigle; MAC e siti visitati non escono. Si paga a consumo, dentro il tetto mensile.")) return;
        await set({ on: !s.on })(); } })),
      s.on ? el("b", {}, "Ronda regolare") : null, s.on ? opts([[6, "Ogni 6 ore"], [12, "Ogni 12 ore"], [24, "Ogni giorno"]], s.hours, v => set({ hours: v })()) : null,
      el("div", { class: "mute" }, done.length ? `Le ultime ronde sono costate in media ${cents(done.reduce((n, r) => n + r.usd, 0) / done.length)}.` : `Una ronda costa ${guess(s)}, come stima.`), el("div", { class: "mute" }, "Usa al massimo l'80% del tetto mensile: il resto è per le indagini."),
      s.running ? el("div", { class: "card pale", role: "status" }, "Una ronda è in corso. Può servire qualche minuto.") : act("Fai una ronda adesso", "", async () => { await api("/api/sentry/now", {}); setTimeout(show, 500); }, say), say),
    ...last.slice(0, 10).map(round)];
}
const guess = d => d.high < .01 ? "meno di 1 centesimo di dollaro" : `da ${Math.max(1, Math.round(d.low * 100))} a ${Math.round(d.high * 100)} centesimi di dollaro`;
const investigate = async (id, again) => {
  const d = caps.detective;
  if (d.cloud && !confirm(`${again ? "Rifare" : "Avviare"} l'indagine con ${d.model}?\n\n` + (d.paid ? `Costo stimato: ${guess(d)}.\n\nI dati dell'avviso e del dispositivo vanno ad Anthropic. I nomi diventano sigle; MAC e registro dei siti non partono.` : "I dati dell'avviso e del dispositivo, nomi compresi, vanno al servizio online."))) return show();
  await api("/api/investigate", { alarm: id }); location.hash === "#inquiry/" + id ? await show() : location.hash = "inquiry/" + id;
};
function investigateButton(x) {
  if (x.kind === "site") return null;
  if (x.inquiry) return el("a", { class: "btn plain", href: "#inquiry/" + x.id }, x.inquiry === "running" ? "Indagine in corso" : "Vedi l'indagine");
  return caps.detective && !x.handled ? act("Indaga", "main", () => investigate(x.id)) : null;
}
// «Aggiungi a un elenco»: tra quelli scritti a mano, o in uno nuovo
function keepIn(item) {
  if (!item) return null;
  const say = saying(), box = el("div", { class: "stack" });
  const put = b => async () => { await api("/api/list/add", { item, ...b }); box.replaceChildren(el("div", { class: "mute", role: "status" }, `${item} è nell'elenco.`)); };
  return el("details", { class: "keep", ontoggle: async e => {
    if (!e.currentTarget.open || box.childElementCount) return;
    try {
      const mine = (await api("/api/watch")).lists.filter(l => l.mine && !l.url), name = el("input", { "aria-label": "Nome del nuovo elenco", placeholder: "Nuovo elenco", maxlength: 40 });
      box.replaceChildren(...mine.map(l => act(l.name, "", put({ id: l.key }), say)), name, act("Crea e aggiungi", "", async () => { if (!name.value.trim()) throw new Error("Scrivi un nome per l'elenco."); await put({ name: name.value })(); }, say), say);
    } catch (x) { box.replaceChildren(say); fail(x, say); }
  } }, el("summary", {}, "Aggiungi a un elenco"), el("div", { class: "mute" }, item), box);
}
function siteAlarm(x) {
  const done = async () => { await api("/api/alarm", { id: x.id }); await show(); }, a = x.about || {};
  return el("div", { class: "stack" }, caps.control && (a.site || a.ip) && !a.blocked ? el("div", { class: "two" },
      !a.site ? null : act("Blocca il sito", "stop", async () => { if (!askBlock(a.site)) return show(); await api("/api/site", { domain: a.site, what: "block" }); await done(); }),
      act("Blocca l'elenco", "stop", async () => { if (await blockList(a.list, a.name, true) === false) return show(); await done(); })) : null,
    act("Segna come visto", "", done));
}
function chosen(c, busy) {
  const say = saying(), box = el("input", { "aria-label": "Nome del sito", placeholder: "esempio.it", value: typed, autocapitalize: "none", autocomplete: "off", spellcheck: "false", oninput: e => typed = e.target.value });
  const add = what => async () => { const t = box.value.trim(); if (!t) throw new Error("Scrivi il nome di un sito."); await api("/api/site", { domain: t, what }); typed = ""; await show(); };
  const line = what => d => el("div", { class: "row" }, el("div", {}, el("b", {}, d), el("small", {}, what)), act("Togli", "", () => choose(d, null), say));
  return el("details", { class: "card" }, el("summary", {}, el("b", {}, "Siti scelti da te" + (c.block.length + c.allow.length ? `, ${c.block.length + c.allow.length}` : ""))),
    el("div", {}, box, el("div", { class: "two" }, act("Blocca", "stop", add("block"), say), act("Consenti sempre", "", add("allow"), say)), say, ...c.block.map(line("Bloccato")), ...c.allow.map(line("Sempre consentito")),
      el("div", { class: "mute" }, busy ? "OPNsense sta applicando le scelte: servono un paio di minuti." : "Valgono per tutta la casa, sottodomini compresi. Un filtro creato da te in OPNsense può comunque bloccare un sito consentito qui.")));
}

let side = "home", dnsData = null, dnsError = null, asking = false;
function dnsPage(top, list, pc) {
  const d = dnsData, retry = act("Riprova", "", async () => { dnsData = dnsError = null; await show(); });
  if (dnsError && !asking) return [...top, el("div", { class: "warn" }, /403/.test(dnsError) ? "Manca un permesso: in OPNsense aggiungi all'utente ezyopn «Services: Unbound»." : dnsError), retry];
  if (!d) return [...top, el("div", { class: "card mute", role: "status" }, "Chiedo i numeri a OPNsense: servono alcuni secondi…")];
  if (d.off) return [...top, el("div", { class: "card" }, el("b", {}, "Le statistiche DNS sono spente"), el("div", {}, "In OPNsense apri Reporting, Unbound DNS, scheda delle impostazioni. Metti la spunta su Enabled e premi Apply."), el("div", { class: "mute" }, "Usano un po' di memoria. OPNsense conserva le richieste per sette giorni."), retry)];
  const sum = a => a.reduce((x, y) => x + y, 0), stopped = sum(d.blocked), failed = sum(d.failed), since = d.since ? "dal " + when(d.since) : "";
  const tile = (n, t) => el("div", { class: "tile" }, el("strong", {}, n), t);
  return [...top, el("div", { class: "tiles" }, tile(num(d.total), "richieste, 24 ore"), tile(pc(stopped, d.total), "bloccate"), tile(pc(d.cached, d.total), "già in memoria")),
    el("div", { class: "card" }, el("b", {}, "Richieste, ora per ora"), d.total ? plot({ kind: "stack", xs: d.times, series: [{ name: "Risposte", cls: "c1", values: d.ok }, { name: "Bloccate", cls: "c2", values: d.blocked }, ...(failed ? [{ name: "Senza risposta", cls: "cx", values: d.failed }] : [])], show: num, label: "Richieste DNS per ora" }) : el("div", { class: "mute" }, "Ancora nessuna richiesta. Le prime arrivano entro un paio di minuti.")),
    el("div", { class: "card list" }, info("Tempo di risposta medio", "Quando deve chiedere fuori, dall'ultimo avvio", d.ms == null ? "n.d." : dec(d.ms) + " ms"), info("Nomi negli elenchi di blocco", "", num(d.list_size)), info("In tutto", since, num(d.all)), info("Bloccate in tutto", since, `${num(d.all_blocked)}, ${pc(d.all_blocked, d.all)}`)),
    ...list("Più bloccati", d.top_blocked.map(x => [x.site, x.list, x.n]), "Nessun sito bloccato."), ...list("Più richiesti", d.top.map(x => [x.site, "", x.n]), "Ancora nessuno."),
    ...(d.devices.length ? list("Dispositivi più attivi, 24 ore", d.devices.map(x => [distinct(x), x.ip, x.n, x.mac && "#device/" + encodeURIComponent(x.mac)])) : []),
    el("a", { class: "card row1", href: "#sites" }, el("div", {}, el("b", {}, "Siti visitati"), el("div", { class: "mute" }, "Per sbloccare un sito o vedere chi lo chiede")), "›"),
    el("div", { class: "mute" }, "I numeri vengono da Unbound e si aggiornano al massimo ogni due minuti. Un sito può generare più richieste.")];
}

// Le categorie dei filtri, nello stesso ordine in Filtri e in Siti da controllare.
const KINDS = [["Pubblicità e pericoli", ["ads", "threats", "new"]], ["Famiglia", ["adult", "gambling", "piracy", "social", "games", "video"]], ["Per aggirare i filtri", ["bypass", "relay", "tor"]]];
const byKind = (list, draw) => [...KINDS.map(([t, keys]) => [t, keys.map(k => list.find(x => x.key === k)).filter(Boolean)]), ["Elenchi tuoi", list.filter(x => !KINDS.some(([, k]) => k.includes(x.key)))]]
  .flatMap(([t, x]) => x.length ? [el("h2", {}, t), el("div", { class: "card list" }, ...x.map(draw))] : []);
const swich = (on, label, fn) => el("button", { type: "button", role: "switch", class: "switch", "aria-checked": String(on), "aria-label": label, onclick: fn });
const door = (href, title, about, extra) => el("a", { class: "row", href }, el("div", {}, el("b", {}, title), el("small", {}, about)), el("div", { class: "num" }, extra || "›"));

Object.assign(pages, {
  async sites(mac) {
    await getCaps();
    if (!caps.control) return [up(), el("h1", {}, "Siti visitati"), off("--enable-control")];
    if (mac && mac !== look.arg) look = { arg: mac, mac, only: "", find: "" }; else if (!mac && look.arg) look = { mac: null, only: "", find: "" };
    const q = Object.entries(look).filter(([k, v]) => k !== "arg" && v).map(([k, v]) => k + "=" + encodeURIComponent(v)).join("&"), s = await api("/api/sites" + (q ? "?" + q : "")), say = saying();
    const top = [back(mac ? "Dispositivo" : "Home", mac ? "#device/" + encodeURIComponent(mac) : "#home"), el("h1", {}, "Siti visitati")];
    if (!s.on) return [...top, el("div", { class: "card" }, el("div", {}, "Il registro mostra quali siti chiede ogni dispositivo, con «Blocca» e «Consenti» accanto. È utile quando un filtro ferma qualcosa per sbaglio."),
      el("div", { class: "mute" }, "Mostra le abitudini di chi vive in casa: avvisa le persone prima di accenderlo. Lo vede chiunque abbia la password di EzyOpn. Resta qui: non va a Ettore, a Claude o al SIEM. Si cancella dopo tre giorni, o quando lo spegni."),
      act("Accendi il registro", "main", async () => { await api("/api/sites", { on: true }); await show(); }, say), say), chosen(s.chosen, s.busy)];
    const who = new Map(s.devices.map(d => [d.mac, d.mac ? distinct(d) : "Non riconosciuto"])), times = n => n === 1 ? "1 volta" : num(n) + " volte";
    const find = el("input", { type: "search", "aria-label": "Cerca un sito", placeholder: "Cerca un sito", value: look.find, autocapitalize: "none", onchange: e => { look.find = e.target.value; show(); } });
    const block = (d, extra) => async () => { if (!askBlock(d, extra)) return show(); await choose(d, "block"); }, allow = (d, why) => async () => { if (!askAllow(d, why)) return show(); await choose(d, "allow"); };
    const mark = d => s.chosen.block.some(x => d === x || d.endsWith("." + x)) ? "block" : s.chosen.allow.some(x => d === x || d.endsWith("." + x)) ? "allow" : null;
    const button = (d, blocked, why, ours) => { const m = mark(d); return m ? el("div", { class: "num mute" }, m === "block" ? "Bloccato da te" : "Consentito da te") : blocked ? (ours ? act("Consenti", "", allow(d, why), say) : el("div", { class: "num mute" }, "Filtro di OPNsense")) : act("Blocca", "", block(d), say); };
    return [...top, say,
      s.error ? el("div", { class: "warn" }, /403/.test(s.error) ? "Manca un permesso: in OPNsense aggiungi all'utente ezyopn «Services: Unbound»." : "Registro fermo: " + s.error) : null,
      s.filters_error ? el("div", { class: "warn" }, "Scelte non applicate: " + s.filters_error) : null,
      s.stats_off ? el("div", { class: "card" }, el("b", {}, "Accendi prima le statistiche in OPNsense"), el("div", {}, "Apri Reporting, Unbound DNS, scheda delle impostazioni. Metti la spunta su Enabled e premi Apply."), el("div", { class: "mute" }, "OPNsense conserva le richieste per sette giorni, anche se spegni il registro qui."), act("Ricontrolla", "", async () => { await api("/api/sites", { on: true }); await new Promise(r => setTimeout(r, 1500)); await show(); }, say)) : null,
      s.blind ? el("div", { class: "warn" }, "Tutte le richieste arrivano da OPNsense stesso: probabilmente Dnsmasq risponde al posto di Unbound, quindi i dispositivi non si distinguono.") : null,
      s.busy ? el("div", { class: "card mute", role: "status" }, "OPNsense sta applicando le scelte: servono un paio di minuti.") : null,
      s.devices.length > 1 ? el("details", { class: "card" }, el("summary", {}, el("b", {}, look.mac ? who.get(look.mac === "-" ? "" : look.mac) || "Un dispositivo" : "Tutti i dispositivi")), opts([[null, "Tutti"], ...s.devices.map(d => [d.mac || "-", who.get(d.mac)])], look.mac, v => { look.mac = v; if (mac) location.hash = "sites"; })) : null,
      el("div", { class: "card" }, opts([["", "Tutti i siti"], ["blocked", "Solo bloccati"]], look.only, v => look.only = v), find),
      s.sites.length ? el("div", { class: "card list" }, ...s.sites.map(g => { const all = g.blocked === g.n; return el("details", { class: "row site" }, el("summary", {}, el("b", {}, g.site), el("small", {}, [when(g.ts), look.mac ? "" : g.macs.length > 2 ? g.macs.length + " dispositivi" : g.macs.map(m => who.get(m)).join(", "), g.blocked ? (all ? "bloccato" : `bloccato ${times(g.blocked)} su ${num(g.n)}`) : times(g.n)].filter(Boolean).join(", "))),
        el("div", {}, g.shared ? el("div", { class: "mute" }, "Ospita contenuti di molti siti diversi: scegli i singoli nomi.") : !all && !mark(g.site) && g.hosts.some(h => h.host !== g.site) ? act(`Blocca tutto ${g.site}`, "stop", block(g.site), say) : null, g.shared ? null : keepIn(g.site),
          ...g.hosts.map(h => el("div", { class: "row" }, el("div", {}, el("b", {}, h.host), el("small", {}, times(h.n) + (h.blocked ? (h.why ? `, elenco: ${h.why}` : ", bloccato") : ""))), button(h.host, h.blocked, h.why, h.ours))))); }))
        : el("div", { class: "card" }, look.find || look.only || look.mac ? "Nessun sito con questi criteri." : "Ancora nessun sito. I primi arrivano entro un paio di minuti."),
      s.more ? el("div", { class: "mute" }, `Altri ${num(s.more)} siti: usa la ricerca o scegli un dispositivo.`) : null, s.gap ? el("div", { class: "mute" }, "Nell'ultima ora le richieste sono state tantissime: qualcuna può mancare.") : null,
      chosen(s.chosen, s.busy),
      el("details", { class: "card" }, el("summary", {}, el("b", {}, "Impostazioni del registro")), el("div", {}, el("b", {}, "Conserva per"), el("div", { class: "opts" }, ...[[1, "1 giorno"], [3, "3 giorni"], [7, "7 giorni"]].map(([v, t]) => el("button", { type: "button", "aria-pressed": String(s.days === v), onclick: async () => { try { await api("/api/sites", { days: v }); await show(); } catch (x) { fail(x, say); } } }, t))),
        el("b", {}, "Non registrare"), await devicePicks(s.free, v => s.free = v), act("Salva esclusi", "", async () => { await api("/api/sites", { free: s.free }); await show(); }, say),
        act("Cancella tutto adesso", "", async () => { if (!confirm("Cancellare il registro raccolto finora?")) return show(); await api("/api/sites", { clear: true }); await show(); }, say),
        act("Spegni e cancella", "stop", async () => { if (!confirm("Spegnere il registro e cancellare tutto?")) return show(); await api("/api/sites", { on: false }); await show(); }, say))),
      el("div", { class: "mute" }, "Mostra i nomi chiesti al DNS, non le pagine lette. Anche le app in sottofondo chiedono siti che nessuno ha aperto. Chi usa un DNS diverso qui non compare.")];
  },
  async apps(who) {
    await getCaps();
    const home = [up(), el("h1", {}, "App usate")];
    if (!caps.apps) return [...home, el("div", { class: "card" }, el("b", {}, "Plugin facoltativo, non installato"), el("div", {}, "Riconosce le app con ntopng: quanto YouTube, quanti giochi, e chi usa una VPN o Tor. Tutto il resto di EzyOpn funziona anche senza."),
      el("div", { class: "mute" }, "Aggiunge un container di servizio su Proxmox, con 2 GB di memoria. Poi si accende, si spegne e si aggiorna da qui. OPNsense non viene toccato."), el("div", {}, "Nella shell di Proxmox:"), el("pre", {}, 'bash -c "$(curl -fsSL https://raw.githubusercontent.com/massan71/ezyopn/main/plugins.sh)" -- install ntopng'))];
    const week = span === "week", a = await api("/api/apps?" + (who ? "who=" + encodeURIComponent(who) + "&" : "") + (week ? "range=week" : "")), say = saying();
    const i = a.plugin, busy = i?.busy;
    if (busy || (a.on && !i?.on && !a.error)) setTimeout(() => location.hash.startsWith("#apps") && !document.querySelector("dialog, details[open]") && show(), 4000);
    const card = el("details", { class: "card" }, el("summary", {}, el("b", {}, "Plugin"), el("small", { class: "mute" }, " " + (busy ? busy + "…" : a.error ? "non raggiungibile" : !i ? "in attesa" : i.on ? "acceso" : "spento"))), el("div", {},
      i ? el("div", {}, info("ntopng", "", i.version || "n.d."), i.on ? info("Memoria usata", "", num(i.memory) + " MB") : null, info("Disco occupato", "", num(i.disk) + "%")) : null, i?.error ? el("div", { class: "warn" }, i.error) : null,
      act("Aggiorna il plugin", "", async () => { await api("/api/apps/update", { ok: true }); await show(); }, say), el("div", { class: "mute" }, "Per toglierlo, nella shell di Proxmox:"), el("pre", {}, 'bash -c "$(curl -fsSL https://raw.githubusercontent.com/massan71/ezyopn/main/plugins.sh)" -- remove ntopng')));
    if (!a.on) return [...home, el("div", { class: "card" }, el("div", {}, busy ? busy + "…" : a.signs ? "Il plugin lavora solo per i segnali della pagina Protezione: le app non vengono registrate. Per cancellare anche ciò che ha raccolto ntopng spegni i segnali." : "Il plugin è spento: non riceve e non conserva nulla."),
      el("div", { class: "mute" }, "Mostra quali app usa ogni persona di casa: avvisa prima di accenderlo. Lo vede chiunque abbia la password di EzyOpn. Resta qui: non va a Ettore, a Claude o al SIEM. Dura tre giorni. Quando lo spegni si ferma tutto e si cancella anche ciò che ha raccolto ntopng."),
      act("Accendi", "main", async () => { await api("/api/apps", { on: true }); await show(); }, say), say), card];
    const time = s => s < 60 ? "" : mins(Math.round(s / 60)), pe = a.people.find(p => p.who === who), dv = a.devices.find(d => d.who === who), five = a.apps.filter(x => x.app !== "Altro traffico").slice(0, 5), rest = a.apps.filter(x => !five.includes(x));
    const series = five.map((x, i) => ({ name: x.app, cls: "c" + (i + 1), values: x.values })).concat(rest.length ? [{ name: "Altro", cls: "cx", values: a.times.map((_, i) => rest.reduce((n, x) => n + x.values[i], 0)) }] : []);
    const day = t => new Date(t * 1000).toLocaleDateString(LOC, { weekday: "short", hour: "2-digit", minute: "2-digit" }), max = Math.max(1, ...a.apps.map(x => x.down + x.up));
    const users = (title, list, label) => list.length ? [el("h2", {}, title), el("div", { class: "card list" }, ...list.map(x => el("a", { class: "row", href: "#apps/" + encodeURIComponent(x.who) }, el("div", {}, el("b", {}, label(x)), el("small", {}, x.top.map(t => [t.app, time(t.secs)].filter(Boolean).join(" ")).join(", ") || "Ancora niente")), el("div", { class: "num" }, "›"))))] : [];
    return [who ? back("App usate", "#apps") : home[0], el("h1", {}, who ? (pe ? pe.name : dv ? distinct(dv) : "Dispositivo") : "App usate"), say,
      a.error ? el("div", { class: "warn" }, a.error[0].toUpperCase() + a.error.slice(1) + ". Il resto di EzyOpn continua a funzionare.") : busy || !i?.on ? el("div", { class: "card mute", role: "status" }, (busy || "Il plugin si sta avviando") + "…") : null,
      el("div", { class: "card" }, a.days > 1 ? opts([["day", "24 ore"], ["week", a.days + " giorni"]], span, v => span = v) : null,
        a.apps.length ? plot({ kind: "stack", xs: a.times, step: a.step, stamp: week ? day : hour, total: week ? `Totale ${a.days} giorni` : "Totale 24 ore", series, show: size, label: "Traffico per app" }) : el("div", { class: "mute" }, a.seen ? "Ancora niente in questo periodo." : "I primi dati arrivano entro un paio di minuti.")),
      a.apps.length ? el("div", { class: "card list" }, ...a.apps.map(x => el("div", { class: "row" }, el("div", { class: "grow" }, el("b", { class: "key" }, el("i", { class: five.includes(x) ? "c" + (five.indexOf(x) + 1) : "cx" }), x.app), el("small", {}, size(x.down + x.up)), el("progress", { max, value: x.down + x.up, "aria-hidden": "true" })), el("div", { class: "num" }, who ? time(x.secs) : "")))) : null,
      ...(who ? [] : [...users("Persone e gruppi", a.people, x => x.name), ...users("Dispositivi", a.devices, distinct)]),
      who ? null : el("details", { class: "card" }, el("summary", {}, el("b", {}, "Impostazioni")), el("div", {}, el("div", { class: "row1" }, el("div", {}, el("b", {}, "Avvisi"), el("div", { class: "mute" }, "VPN, Tor, torrent e controllo remoto")), el("button", { type: "button", role: "switch", class: "switch", "aria-checked": String(a.watch), "aria-label": "Avvisi su VPN, Tor, torrent e controllo remoto", onclick: async () => { try { await api("/api/apps", { watch: !a.watch }); await show(); } catch (x) { fail(x, say); } } })),
        el("b", {}, "Conserva per"), el("div", { class: "opts" }, ...[[1, "1 giorno"], [3, "3 giorni"], [7, "7 giorni"]].map(([v, t]) => el("button", { type: "button", "aria-pressed": String(a.days === v), onclick: async () => { try { await api("/api/apps", { days: v }); await show(); } catch (x) { fail(x, say); } } }, t))),
        el("b", {}, "Non registrare"), await devicePicks(a.free, v => a.free = v), act("Salva esclusi", "", async () => { await api("/api/apps", { free: a.free }); await show(); }, say),
        act("Cancella tutto adesso", "", async () => { if (!confirm("Cancellare i dati raccolti finora?")) return show(); await api("/api/apps", { clear: true }); await show(); }, say),
        act("Spegni e cancella", "stop", async () => { if (!confirm("Spegnere il plugin e cancellare tutto quello che ha raccolto?")) return show(); await api("/api/apps", { on: false }); await show(); }, say))),
      who ? null : card, el("div", { class: "mute" }, "Il tempo è una stima: conta i minuti in cui un'app scambia dati, anche in sottofondo. «Altro traffico» è quello che ntopng non riconosce.")];
  },
  async scan(mac) {
    await getCaps();
    const top = [back("Dispositivo", "#device/" + encodeURIComponent(mac || "")), el("h1", {}, "Controllo di sicurezza")];
    if (!caps.nuclei) return [...top, el("div", { class: "card" }, "Nuclei cerca nel dispositivo falle note e password di fabbrica. Serve 1 GB di memoria per il container di EzyOpn."), off("--enable-nuclei")];
    const [d, s] = await Promise.all([api("/api/device?mac=" + encodeURIComponent(mac)), api("/api/scan?mac=" + encodeURIComponent(mac))]), say = saying(), r = s.running, mine = r?.mac === mac, last = s.scans[0];
    if (r) setTimeout(() => location.hash.startsWith("#scan") && !document.querySelector("dialog, details[open]") && show(), 3000);
    const level = { critical: "Critico", high: "Alto", medium: "Medio", low: "Basso" }, link = c => /^CVE-\d{4}-\d+$/.test(c) ? el("a", { href: "https://nvd.nist.gov/vuln/detail/" + c, target: "_blank", rel: "noopener noreferrer" }, c) : c;
    const finds = list => list.map(f => el("details", { class: "card" + (["critical", "high"].includes(f.level) ? " warn" : "") }, el("summary", {}, el("span", { class: "tag" }, level[f.level] + " "), el("b", {}, f.name)),
      el("div", {}, f.about ? el("div", {}, f.about) : null, f.fix ? el("div", {}, "Rimedio: " + f.fix) : null, el("div", { class: "mute" }, f.at), f.cve.length ? el("div", {}, ...f.cve.flatMap(c => [link(c), " "])) : null,
        caps.ai ? el("button", { onclick: () => askEttore(`Un controllo di sicurezza su ${name(d)} ha trovato: ${f.name}${f.cve.length ? " (" + f.cve.join(", ") + ")" : ""}. Spiegami in parole semplici che rischio corro e cosa devo fare.`) }, "Chiedi a Ettore") : null)));
    const go = async logins => { if (!confirm(`Controllare ${name(d)}?\n\nDura da uno a dieci minuti. Un apparecchio vecchio o delicato può bloccarsi: tieni presente che potresti doverlo riavviare.` + (logins ? "\n\nProvo anche le password di fabbrica: alcuni apparecchi, dopo troppi tentativi, bloccano l'accesso per qualche minuto." : ""))) return show(); await api("/api/scan", { mac, logins }); await show(); };
    return [...top, el("div", { class: "mute" }, name(d)), say,
      r ? el("div", { class: "card", role: "status" }, el("b", {}, mine ? r.step + "…" : "È in corso il controllo di un altro dispositivo"), mine && r.ports.length ? el("div", { class: "mute" }, "Porte aperte: " + r.ports.join(", ")) : null, act("Annulla", "", async () => { await api("/api/scan/stop", { ok: true }); await new Promise(x => setTimeout(x, 1200)); await show(); }, say))
        : el("div", { class: "card" }, el("div", {}, "Cerca servizi aperti, falle note e configurazioni pericolose. Invia solo richieste di prova e lascia fuori i controlli noti per essere rischiosi."), act("Controlla", "main", () => go(false), say), act("Controlla, con le password di fabbrica", "", () => go(true), say)),
      ...(mine ? finds(r.found) : []),
      ...(last && !mine ? [el("h2", {}, "Ultimo controllo, " + when(last.ts)), last.state === "failed" ? el("div", { class: "card" }, "Non completato: " + (last.error || "errore")) : null,
        last.state === "done" && !last.found.length ? el("div", { class: "card ok" }, el("div", { class: "tag" }, "Niente da segnalare"), last.ports.length ? "Nessuna delle falle cercate." : "Nessuna porta aperta tra quelle controllate.") : null, ...finds(last.found),
        last.ports.length ? el("div", { class: "card list" }, info("Porte aperte", last.ports.join(", "), num(last.ports.length))) : null] : []),
      s.scans.length > 1 ? el("details", { class: "card" }, el("summary", {}, el("b", {}, "Controlli precedenti")), el("div", {}, ...s.scans.slice(1).map(x => info(when(x.ts), x.state === "failed" ? x.error || "" : `${x.ports.length} porte aperte`, x.state === "failed" ? "Non completato" : x.found.length ? num(x.found.length) + " problemi" : "A posto")))) : null,
      el("div", { class: "mute" }, "Un risultato pulito non vuol dire sicuro: trova solo problemi già noti. Le descrizioni sono in inglese, come le scrive Nuclei. I controlli si aggiornano da soli ogni settimana.")];
  },
  async dns() {
    await getCaps();
    if (!caps.control) return [back("Filtri", "#filters"), el("h1", {}, "DNS cifrato"), off("--enable-control")];
    const d = await api("/api/cipher"), say = saying(), top = [back("Filtri", "#filters"), el("h1", {}, "DNS cifrato")];
    if (d.step) { setTimeout(() => location.hash === "#dns" && show(), 2000); return [...top, el("div", { class: "card", role: "status" }, el("b", {}, d.step + "…"), el("div", { class: "mute" }, "Di solito meno di un minuto. I siti possono non aprirsi per qualche secondo."))]; }
    if (form?.key !== "dns") form = { key: "dns", provider: d.provider, servers: d.servers, name: d.name };
    const f = form, own = f.provider === "own", changed = !d.on || f.provider !== d.provider || own && (f.servers !== d.servers || f.name !== d.name);
    const send = b => async () => { await api("/api/cipher", b); form = null; await show(); };
    const sw = (k, title, about) => el("div", { class: "row1" }, el("div", {}, el("b", {}, title), el("div", { class: "mute" }, about)), el("button", { type: "button", role: "switch", class: "switch", "aria-checked": String(d[k]), "aria-label": title, onclick: async e => { e.currentTarget.disabled = true; try { await send({ [k]: !d[k] })(); } catch (x) { fail(x, say); } } }));
    return [...top, d.error ? el("div", { class: "warn" }, /403/.test(d.error) ? "Manca un permesso: in OPNsense aggiungi all'utente ezyopn " + (/d_nat/.test(d.error) ? "«Firewall: NAT: Destination NAT»." : "«Services: Unbound».") : d.error) : null,
      d.on ? el("div", { class: "card " + (d.down ? "warn" : "ok") }, el("div", { class: "tag" }, d.down ? "Non risponde" : "Acceso"), el("b", {}, d.title), el("div", {}, d.down ? (d.fallback ? "Per ora le richieste passano senza cifratura." : "I siti possono non aprirsi: scegli un altro fornitore.") : d.ms ? `Risponde in ${num(d.ms)} ms` : "Lo controllo tra poco"))
        : el("div", { class: "card" }, "Oggi le richieste DNS escono in chiaro: l'operatore può vedere quali siti cerca la casa. Con il DNS cifrato le vede solo il fornitore che scegli qui. I filtri di EzyOpn continuano a funzionare."), say,
      el("h2", {}, "Fornitore"), el("div", { class: "card list" }, ...[...d.providers, { key: "own", name: "Un altro", about: "Con DNS over TLS, per esempio il tuo profilo NextDNS" }].map(p => el("label", { class: "pick" }, el("input", { type: "radio", name: "dp", checked: f.provider === p.key, onchange: () => { f.provider = p.key; show(); } }), el("span", {}, p.name, el("small", {}, p.about))))),
      own ? el("div", { class: "card" }, el("label", { for: "ds" }, "Indirizzi IP, uno o due"), el("input", { id: "ds", value: f.servers, placeholder: "9.9.9.9, 149.112.112.112", autocomplete: "off", oninput: e => f.servers = e.target.value }), el("label", { for: "dn" }, "Nome del server"), el("input", { id: "dn", value: f.name, placeholder: "dns.esempio.it", autocapitalize: "none", autocomplete: "off", spellcheck: "false", oninput: e => f.name = e.target.value })) : null,
      changed || own ? act(d.on ? "Usa questo" : "Accendi il DNS cifrato", "main", send({ on: true, provider: f.provider, ...(own && { servers: f.servers, name: f.name }) }), say) : null,
      d.on ? act("Spegni", "", send({ on: false }), say) : null,
      d.on ? el("div", { class: "card" }, sw("fallback", "Se non risponde, usa il DNS normale", "Acceso: la casa naviga sempre, anche senza cifratura. Spento: cifratura sempre, ma se il fornitore si ferma i siti non si aprono")) : null,
      el("div", { class: "card" }, sw("catch", "Porta tutti al DNS di casa", "Anche chi ha un altro DNS impostato, come 8.8.8.8: così valgono i filtri e la cifratura. Solo IPv4"), d.bypass ? null : el("div", { class: "mute" }, "I browser con un DNS cifrato proprio lo aggirano: blocca anche «Aggiramento» nei Filtri.")),
      el("div", { class: "mute" }, "Cifra le domande, non la navigazione: l'operatore vede ancora gli indirizzi a cui ti colleghi. I dispositivi in VPN con «Anche le richieste DNS» usano il DNS della VPN. Se dopo il cambio la casa non risolve più i nomi, EzyOpn torna da solo a com'era.")];
  },
  async opnsense() {
    await getCaps();
    const top = [back("Impostazioni", "#settings"), el("h1", {}, "Aggiornamento di OPNsense")];
    if (!caps.control) return [...top, off("--enable-control")];
    const u = await api("/api/opnsense"), f = u.found, l = u.last, say = saying(), again = () => setTimeout(() => location.hash === "#opnsense" && show(), 4000);
    if (u.busy) { again(); return [...top, el("div", { class: "card", role: "status" }, el("b", {}, l.text + "…"), l.snapshot ? el("div", { class: "mute" }, "Punto di ripristino: " + l.snapshot) : null, el("div", {}, "Dura di solito da 5 a 20 minuti." + (l.reboot ? " A un certo punto Internet manca, finché OPNsense si riavvia." : "")), el("div", { class: "mute" }, "Puoi chiudere la pagina. Non spegnere OPNsense. Alla fine arriva una notifica."))]; }
    if (u.denied) return [...top, el("div", { class: "card" }, el("b", {}, "Serve un permesso in più"), el("div", {}, "In OPNsense, System, Access, Users, aggiungi all'utente ezyopn «System: Firmware» e «System: Snapshots»."),
      el("div", { class: "warn" }, "«System: Firmware» è un permesso forte: chi avesse la chiave di EzyOpn potrebbe installare programmi in OPNsense, cioè comandarlo del tutto. Se preferisci non darlo, continua ad aggiornare da OPNsense: il resto dell'app funziona lo stesso.")), el("button", { onclick: show }, "Ho aggiunto i permessi")];
    if (u.checking) { again(); return [...top, el("div", { class: "card", role: "status" }, "OPNsense controlla se ci sono novità…")]; }
    const check = act("Controlla adesso", f?.kind === "update" ? "" : "main", async () => { await api("/api/opnsense", { check: true }); await show(); }, say), list = el("div", { class: "stack" });
    const go = async () => {
      if (!confirm(`Aggiornare OPNsense${f.to ? " alla " + f.to : ""}?\n\n` + (f.reboot ? "Si riavvia: la casa resta senza Internet per qualche minuto." : "Alcuni servizi ripartono: Internet può fermarsi per qualche secondo.") + (u.snapshot ? "\n\nPrima creo un punto di ripristino." : "\n\nATTENZIONE: non posso creare un punto di ripristino."))) return show();
      await api("/api/opnsense", { start: true, sure: !u.snapshot }); await show();
    };
    const pre = f?.kind === "update" ? await api("/api/preflight?kind=opnsense") : null;
    return [...top, l?.step === "failed" ? el("div", { class: "warn" }, l.text, l.snapshot ? el("div", {}, `Per tornare a prima: in OPNsense, System, Snapshots, attiva «${l.snapshot}» e riavvia. Se non si apre, scegli lo stesso nome nel menu di avvio, voce Boot Environments.`) : null) : l?.step === "done" ? el("div", { class: "card pale" }, `${l.text}, ${when(l.ts)}.`, l.snapshot ? el("div", { class: "mute" }, "Punto di ripristino conservato: " + l.snapshot) : null) : null,
      u.error ? el("div", { class: "warn" }, u.error) : null,
      el("div", { class: "card" }, el("b", {}, !f || f.kind === "error" ? "Non ancora controllato" : f.kind === "none" ? "Nessun aggiornamento" : f.kind === "upgrade" ? "C'è una versione nuova di OPNsense" : `C'è un aggiornamento${f.to ? ": " + f.to : ""}`),
        f?.now ? el("div", { class: "mute" }, `Installata la ${f.now}` + (u.checked ? `, controllato ${when(u.checked)}` : "")) : null, f?.why ? el("div", { class: "mute" }, f.why) : null,
        f?.kind === "upgrade" ? el("div", {}, "È un salto di versione: fallo da OPNsense, in System, Firmware, leggendo prima le note.") : null,
        f?.kind === "update" ? el("div", {}, (f.count === 1 ? "Un pacchetto" : `${num(f.count)} pacchetti`) + (f.reboot ? ", con riavvio di OPNsense" : ", senza riavvio")) : null,
        f?.kind === "update" ? el("button", { onclick: async ev => { const k = ev.currentTarget; k.disabled = true; try { const n = (await api("/api/opnsense", { news: true })).news; list.replaceChildren(...(n.length ? n.map(t => el("div", { translate: "no" }, t)) : [el("div", { class: "mute" }, "Note non disponibili.")])); k.remove(); } catch (x) { k.disabled = false; fail(x, say); } } }, "Cosa cambia") : null, list,
        pre && pre.word !== "stop" ? act("Aggiorna OPNsense", "main", go, say) : null, check, say),
      pre ? healthCard("Controllo prima di aggiornare", pre) : null,
      f?.kind === "update" && !u.snapshot ? el("div", { class: "warn" }, u.snapshot === null ? "Per il punto di ripristino aggiungi all'utente ezyopn il permesso «System: Snapshots»." : "Niente punto di ripristino: serve OPNsense installato su ZFS. Fai prima una copia della macchina in Proxmox.") : null,
      el("div", { class: "card row1" }, el("div", {}, el("b", {}, "Controlla ogni giorno"), el("div", { class: "mute" }, "Ti avviso quando c'è qualcosa. L'installazione parte solo da te")), el("button", { type: "button", role: "switch", class: "switch", "aria-checked": String(u.auto), "aria-label": "Controlla ogni giorno", onclick: async () => { try { await api("/api/opnsense", { auto: !u.auto }); await show(); } catch (x) { fail(x, say); } } })),
      el("div", { class: "mute" }, "Tengo gli ultimi due punti di ripristino creati da qui; quelli fatti da te non li tocco.")];
  },
  async census() {
    await getCaps();
    const c = await api("/api/census"), r = c.running, say = saying(), last = c.runs.at(-1), top = [up(), el("h1", {}, "Scansione della rete")];
    if (r) setTimeout(() => location.hash === "#census" && !document.querySelector("dialog, details[open]") && show(), 3000);
    const names = new Map((r || c.free.length ? await api("/api/devices") : []).map(d => [d.mac, name(d)])), many = (n, a, b) => num(n) + " " + (n === 1 ? a : b);
    const go = (deep, logins) => async () => {
      if (!confirm(`Controllare ${many(c.targets, "dispositivo", "dispositivi")}?\n\n` + (deep ? "Dura da pochi minuti a più di un'ora, e gira in sottofondo." : "Di solito dura meno di un quarto d'ora, in sottofondo.") + " Un apparecchio vecchio può bloccarsi: potresti doverlo riavviare. Un antivirus può segnalare EzyOpn: è normale." + (logins ? "\n\nProvo anche le password di fabbrica: alcuni apparecchi, dopo troppi tentativi, bloccano l'accesso per qualche minuto." : ""))) return show();
      await api("/api/census", { start: true, deep, logins }); await show();
    };
    const line = p => el("div", { class: "row" }, el("div", {}, el("b", {}, p.name || "Porta aperta"), p.info ? el("small", {}, p.info) : null, p.risk ? el("small", { class: "bad" }, p.risk) : null), el("div", { class: "num" }, p.port));
    const card = d => { const risky = d.ports.filter(p => p.risk), what = [many(d.ports.length, "porta aperta", "porte aperte"), d.new.length ? many(d.new.length, "nuova", "nuove") : "", risky.length ? many(risky.length, "da vedere", "da vedere") : "", d.holes ? many(d.holes, "problema trovato", "problemi trovati") : ""].filter(Boolean).join(", ");
      return el("details", { class: "card" + (risky.length || d.holes ? " warn" : "") }, el("summary", {}, el("b", {}, name(d)), el("small", {}, " " + what)),
        el("div", {}, ...d.ports.slice().sort((a, b) => !!b.risk - !!a.risk || a.port - b.port).map(line), el("div", { class: "mute" }, "Controllato " + when(d.ts)), el("a", { class: "btn", href: "#scan/" + encodeURIComponent(d.mac) }, d.holes ? "Vedi i problemi" : "Cerca le falle"), el("a", { class: "btn", href: "#device/" + encodeURIComponent(d.mac) }, "Apri il dispositivo"))); };
    const some = c.devices.filter(d => d.ports.length), none = c.devices.filter(d => !d.ports.length);
    return [...top, say,
      r ? el("div", { class: "card", role: "status" }, el("b", {}, r.phase === "ports" ? "Cerco le porte aperte" : "Cerco le falle note"), el("progress", { max: Math.max(1, r.total), value: r.done, "aria-label": "Avanzamento" }), el("div", { class: "mute" }, `${r.done} di ${r.total}` + (r.who.length ? ", ora " + r.who.map(m => names.get(m) || "un dispositivo").join(" e ") : "")), act("Ferma", "", async () => { await api("/api/census", { stop: true }); await new Promise(x => setTimeout(x, 1500)); await show(); }, say))
        : el("div", { class: "card" }, el("div", {}, `Prova ${num(c.count)} porte su ogni dispositivo collegato, a ritmo lento, e riconosce il servizio che risponde.`), act("Cerca le porte aperte", "main", go(false, false), say),
          c.nuclei ? act("Porte e falle note", "", go(true, false), say) : null, c.nuclei ? act("Porte, falle e password di fabbrica", "", go(true, true), say) : el("div", { class: "mute" }, "Per cercare anche falle note e password di fabbrica attiva Nuclei: ezyopn --enable-nuclei")),
      last && !r ? el("div", { class: "mute" }, `Ultima ${last.stopped ? "interrotta" : "completata"} ${when(last.ts)}: ${many(last.total, "dispositivo", "dispositivi")} in ${last.secs < 90 ? last.secs + " secondi" : Math.round(last.secs / 60) + " minuti"}.`) : null,
      ...some.map(card),
      none.length ? el("details", { class: "card ok" }, el("summary", {}, el("b", {}, many(none.length, "dispositivo", "dispositivi") + " senza porte aperte")), el("div", {}, ...none.map(d => el("div", { class: "row" }, el("div", {}, el("b", {}, name(d)), el("small", {}, d.alive ? "Risponde, ma non offre servizi" : "Non risponde: è protetto, spento o in un'altra rete"))))))  : null,
      el("details", { class: "card" }, el("summary", {}, el("b", {}, "Impostazioni")), el("div", {}, el("div", { class: "row1" }, el("div", {}, el("b", {}, "Ogni settimana, di notte"), el("div", { class: "mute" }, "Solo le porte. Ti avviso se ne compare una nuova")), el("button", { type: "button", role: "switch", class: "switch", "aria-checked": String(c.weekly), "aria-label": "Ogni settimana, di notte", onclick: async () => { try { await api("/api/census", { weekly: !c.weekly }); await show(); } catch (x) { fail(x, say); } } })),
        el("b", {}, "Non controllare mai"), el("div", { class: "mute" }, "Per esempio un apparecchio medico o uno che si blocca."), await devicePicks(c.free, v => c.free = v), act("Salva esclusi", "", async () => { await api("/api/census", { free: c.free }); await show(); }, say))),
      el("div", { class: "mute" }, "Controlla le porte TCP più usate, non tutte. OPNsense, EzyOpn e le porte delle stampanti restano fuori. Ciò che è visibile da Internet è nella pagina Sicurezza.")];
  },
  async stats(tab) {
    const fw = tab === "firewall", say = saying(), bar = (n, max) => el("progress", { max, value: n, "aria-hidden": "true" }), pc = (a, b) => b ? dec(100 * a / b) + "%" : "0%";
    const top = [up(), el("h1", {}, "Statistiche"), el("div", { class: "opts" }, ...[["dns", "DNS"], ["firewall", "Firewall"]].map(([k, t]) => el("button", { type: "button", "aria-pressed": String((k === "firewall") === fw), onclick: () => location.hash = "stats/" + k }, t))), say];
    const list = (title, rows, none) => [el("h2", {}, title), rows.length ? el("div", { class: "card list" }, ...rows.map(([a, b, n, href]) => el(href ? "a" : "div", { class: "row", href }, el("div", { class: "grow" }, el("b", {}, a), b ? el("small", {}, b) : null, bar(n, Math.max(...rows.map(r => r[2])))), el("div", { class: "num" }, num(n))))) : el("div", { class: "card" }, none)];
    if (fw) {
      const week = span === "week", b = await api("/api/stats/blocks?side=" + side + (week ? "&range=week" : "")), net = side === "net", tot = net ? b.net : b.home, five = b.devices.filter(d => d.values), slot = slots(five.map(d => d.mac));
      const series = net ? five.map(d => ({ name: "Da fuori", cls: "c1", values: d.values })) : five.map(d => ({ name: distinct(d), cls: "c" + slot.get(d.mac), values: d.values })).concat(b.rest.some(Boolean) ? [{ name: "Altri", cls: "cx", values: b.rest }] : []);
      const day = t => new Date(t * 1000).toLocaleDateString(LOC, { weekday: "short", hour: "2-digit", minute: "2-digit" }), all = b.reasons.reduce((a, r) => a + r.n, 0);
      return [...top, el("div", { class: "card" }, el("div", { class: "row1" }, el("b", {}, "Collegamenti bloccati"), el("div", { class: "big" }, num(tot))),
          opts([["home", "Dai dispositivi"], ["net", "Da fuori"]], side, v => side = v), opts([["day", "24 ore"], ["week", "7 giorni"]], span, v => span = v),
          tot ? plot({ kind: "stack", xs: b.times, step: b.step, stamp: week ? day : hour, total: week ? "Totale 7 giorni" : "Totale 24 ore", series, show: num, label: "Collegamenti bloccati dal firewall" }) : el("div", { class: "mute" }, "Nessuno in questo periodo."),
          el("div", { class: "mute" }, net ? "Tentativi arrivati da Internet, o da apparecchi che EzyOpn non riconosce. È normale che siano tanti: scansioni automatiche provano ogni indirizzo." : "Collegamenti che i tuoi dispositivi hanno provato ad aprire.")),
        ...(b.reasons.length ? list("Perché, in tutto", b.reasons.map(r => [r.name, pc(r.n, all), r.n])) : []),
        ...(net ? [] : list("Quali dispositivi", b.devices.map(d => [distinct(d), d.ip, d.n, "#device/" + encodeURIComponent(d.mac)]), "Nessuno.")),
        ...(b.ports.length ? list("Porte più cercate", b.ports.map(p => ["Porta " + p.port, p.name, p.n])) : []), ...(b.top.length ? list("Verso", b.top.map(x => [site(x), x.name && x.dst, x.n])) : []),
        el("div", { class: "mute" }, "Conta i blocchi che OPNsense registra e invia a EzyOpn. Motivi e porte cercate da fuori si contano dalla versione 0.10.")];
    }
    if (!dnsError && (!dnsData || Date.now() - dnsData.at > 125000)) { // la lettura può durare qualche secondo: intanto la pagina si vede
      if (!asking) { asking = true; api("/api/stats/dns").then(d => { dnsData = { ...d, at: Date.now() }; dnsError = null; }, x => { if (x instanceof NeedLogin) return fail(x); dnsError = x.message; }).finally(() => { asking = false; if (!nav.hidden && /^#stats(\/dns)?$/.test(location.hash)) show(); }); }
    }
    return dnsPage(top, list, pc);
  },
  async people() {
    const [p] = await Promise.all([api("/api/people"), getCaps()]);
    form = null;
    if (!caps.control) return [up(), el("h1", {}, "Persone e gruppi"), off("--enable-control")];
    return [up(), el("div", { class: "head" }, el("h1", {}, "Persone e gruppi"), el("a", { class: "btn main", href: "#group/new" }, "Nuovo")),
      ...(p.groups.length ? p.groups.map(g => el("div", { class: "card" }, el("a", { class: "row1", href: "#group/" + g.id }, el("div", {}, el("b", {}, g.name), el("div", { class: "mute" }, groupState(g))), "›"), groupButtons(g)))
        : [el("div", { class: "card" }, "Riunisci i dispositivi di una persona, o tutte le TV: li metti in pausa con un tocco, a orari o dopo un certo tempo al giorno.")])];
  },
  async group(id) {
    const [p] = await Promise.all([api("/api/people"), getCaps()]);
    if (!caps.control) return pages.people();
    const g = p.groups.find(x => String(x.id) === id);
    if (id !== "new" && !g) return [back("Persone e gruppi", "#people"), el("div", { class: "card" }, "Questo gruppo non c'è più.")];
    if (!form || form.key !== "g" + id) form = { key: "g" + id, name: g?.name || "", macs: g?.macs || [], daily: g?.daily || null, soft: !!g?.soft, when: g?.when ? { ...g.when } : null };
    const f = form, say = saying();
    return [back("Persone e gruppi", "#people"), el("h1", {}, g ? g.name : "Nuovo gruppo"),
      g ? el("div", { class: "card" }, el("div", { class: "mute" }, groupState(g)), groupButtons(g)) : null,
      el("div", { class: "card" }, el("label", { for: "gn" }, "Nome"), el("input", { id: "gn", maxlength: 40, value: f.name, placeholder: "Per esempio: Giulia, oppure Televisori", autocomplete: "off", oninput: e => f.name = e.target.value })),
      el("div", { class: "card" }, el("b", {}, "Senza Internet"), ...clock(f, "when"), el("div", { class: "mute" }, "Se finisce dopo mezzanotte, conta il giorno in cui comincia.")),
      el("div", { class: "card" }, el("b", {}, "Tempo massimo al giorno"), opts([[null, "Nessuno"], [30, "30 min"], [60, "1 ora"], [120, "2 ore"], [180, "3 ore"], [240, "4 ore"]], f.daily, v => f.daily = v),
        el("div", { class: "mute" }, "È una stima: conta i momenti in cui i dispositivi scambiano davvero dati, anche da soli in sottofondo.")),
      el("div", { class: "card" }, el("b", {}, "A tempo scaduto o fuori orario"), opts([[false, "Togli Internet"], [true, "Rallenta"]], f.soft, v => f.soft = v), el("div", { class: "mute" }, f.soft ? "La linea scende a un megabit al secondo per dispositivo: i messaggi passano, video e giochi no. La pausa a mano toglie sempre Internet." : "Internet si ferma del tutto.")),
      el("h2", {}, "Dispositivi"), await devicePicks(f.macs, v => f.macs = v), say,
      act("Salva", "main", async () => { const r = await api("/api/group/save", { ...(g && { id: g.id }), name: f.name, macs: f.macs, daily: f.daily, soft: f.soft, when: f.when }); form = null; location.hash = "people"; closedNote(r); }, say),
      g ? act("Elimina gruppo", "", async () => { if (!confirm(`Eliminare il gruppo ${g.name}?\n\nI dispositivi restano.`)) return show(); await api("/api/group/delete", { id: g.id }); form = null; location.hash = "people"; }, say) : null];
  },
  async modes() {
    const [p] = await Promise.all([api("/api/people"), getCaps()]);
    form = null;
    if (!caps.control) return [up(), el("h1", {}, "Modalità"), off("--enable-control")];
    const about = { usual: "nuovi dispositivi come al solito", allow: "chi arriva entra subito", quarantine: "chi arriva resta isolato" }, say = saying();
    return [up(), el("h1", {}, "Modalità"), say, ...Object.entries(p.modes).map(([k, m]) => {
      const on = p.mode === k, set = (v, minutes) => async () => { closedNote(await api("/api/mode", { key: k, on: v, minutes }) ); await show(); };
      const does = [m.groups.length ? "in pausa: " + m.groups.map(i => p.groups.find(g => g.id === i)?.name).filter(Boolean).join(", ") : "", m.rules.length ? (m.rules.length === 1 ? "accende una regola" : `accende ${m.rules.length} regole`) : "", about[m.newcomers], m.when ? `da sola ${m.when.from}–${m.when.to}` : ""].filter(Boolean).join("; ");
      return el("div", { class: on ? "state" : "card" }, el("a", { class: "row1", href: "#mode/" + k }, el("div", {}, el("b", {}, m.name + (on ? ", accesa" : "")), el("div", { class: "mute" }, does[0].toUpperCase() + does.slice(1) + (on && p.mode_until ? ". Fino a " + when(p.mode_until) : ""))), "›"),
        on ? act("Spegni", "dark", set(false), say) : el("div", { class: "two" }, act("Accendi", "main", set(true), say), k === "away" ? act("Per una settimana", "", set(true, 10080), say) : act("Per 8 ore", "", set(true, 480), say)));
    })];
  },
  async mode(k) {
    const [p, r] = await Promise.all([api("/api/people"), api("/api/rules"), getCaps()]), m = p.modes[k];
    if (!m) return pages.modes();
    if (!form || form.key !== "m" + k) form = { key: "m" + k, groups: m.groups, rules: m.rules, newcomers: m.newcomers, when: m.when ? { ...m.when } : null };
    const f = form, say = saying();
    return [back("Modalità", "#modes"), el("h1", {}, m.name),
      el("h2", {}, "Gruppi da mettere in pausa"), p.groups.length ? picks(p.groups.map(g => [g.id, g.name]), f.groups, v => f.groups = v) : el("div", { class: "card" }, "Prima crea un gruppo in Persone e gruppi."),
      r.rules.length ? el("h2", {}, "Regole da accendere") : null, r.rules.length ? picks(r.rules.map(x => [x.id, x.sentence]), f.rules, v => f.rules = v) : null,
      el("div", { class: "card" }, el("b", {}, "Dispositivi nuovi"), opts([["usual", "Come al solito"], ["allow", "Entrano subito"], ["quarantine", "In quarantena"]], f.newcomers, v => f.newcomers = v)),
      el("div", { class: "card" }, el("b", {}, "Si accende da sola"), ...clock(f, "when")), say,
      act("Salva", "main", async () => { await api("/api/mode/save", { key: k, groups: f.groups, rules: f.rules, newcomers: f.newcomers, when: f.when }); form = null; location.hash = "modes"; }, say)];
  },
  async status() {
    const h = await api("/api/health"), of = (...s) => h.parts.filter(p => s.includes(p.state)), bad = of("bad", "warn"), wait = of("wait"), ok = of("ok"), off_ = of("off");
    const word = { bad: "Fermo", warn: "Da controllare", wait: "In attesa", ok: "Attivo", off: "Spento" };
    const row = p => el(p.page ? "a" : "div", { class: "row", ...(p.page && { href: "#" + p.page }) }, el("div", {}, el("b", { class: "key" }, el("i", { class: "dot " + p.state }), p.name), p.text ? el("small", {}, p.text) : null,
      h.since[p.key] ? el("small", {}, "Da " + when(h.since[p.key])) : null, p.fix ? el("small", { class: "fix" }, p.fix) : null), el("div", { class: "num state-" + p.state }, word[p.state]));
    const list = (title, x) => x.length ? [el("h2", {}, title), el("div", { class: "card list" }, ...x.map(row))] : [];
    const at = p => p.key === "nuclei" ? "safety" : p.page && sectionOf(p.page) || ({ home: "", ettore: "more", alarms: "safety" })[p.page] || "", groups = x => ["", ...Object.keys(SECTIONS)].flatMap(k => list(k ? SECTIONS[k][0] : "Le basi", x.filter(p => at(p) === k)));
    return [up(), el("h1", {}, "Stato"), el("div", { class: "card " + (bad.some(p => p.state === "bad") ? "warn" : "pale") }, el("b", {}, !bad.length ? "Tutto quello che hai acceso funziona" : bad.length === 1 ? "Una cosa da sistemare" : bad.length + " cose da sistemare"), el("div", { class: "mute" }, `${ok.length} attive, ${off_.length} spente`)),
      ...list("Da sistemare", bad), ...list("In attesa", wait), ...groups(ok), off_.length ? el("details", { class: "card" }, el("summary", {}, el("b", {}, `Spente, ${off_.length}`)), el("div", {}, ...off_.map(row))) : null,
      el("div", { class: "mute" }, "Se una funzione resta ferma per mezz'ora ricevi un avviso.")];
  },
  async address() {
    const a = await api("/api/address"), l = a.last, say = saying(), here = location.hostname, head = [back("Impostazioni", "#settings"), el("h1", {}, "Indirizzo di EzyOpn")];
    const link = ip => `http${a.tls ? "s" : ""}://${ip}:${a.port}/#address`, again = () => setTimeout(() => location.hash === "#address" && show(), 3000);
    if (a.busy && l.step === "trial") {
      again();
      const left = Math.max(0, Math.round(l.until - Date.now() / 1000)), clock = `${Math.floor(left / 60)}:${String(left % 60).padStart(2, "0")}`;
      const no = act("Annulla", "", async () => { await api("/api/address", { cancel: true }); await show(); }, say);
      return [...head, here === l.ip
        ? el("div", { class: "card ok" }, el("b", {}, "Ci siamo: stai usando " + l.ip), el("div", {}, "Confermalo per tenerlo. L'app si stacca per qualche secondo e poi torna."), act("Tieni questo indirizzo", "main", async () => { await api("/api/address", { confirm: true }); await show(); }, say), no)
        : el("div", { class: "card" }, el("b", {}, `${l.ip} è in prova, ancora ${clock}`), el("div", {}, "Aprilo e conferma da lì. Il browser avvisa di nuovo del certificato e ti chiede la password: è normale, per lui è un sito nuovo."), el("a", { class: "btn main center", href: link(l.ip) }, "Apri " + l.ip), no),
        say, el("div", { class: "mute" }, `Se non confermi, EzyOpn resta su ${l.old}.`)];
    }
    if (a.busy) { again(); return [...head, el("div", { class: "card", role: "status" }, el("b", {}, l.text), el("div", { class: "mute" }, "Pochi secondi."))]; }
    const moved = l?.step === "done", field = el("input", { id: "ip", inputmode: "decimal", autocomplete: "off", placeholder: a.ip, maxlength: 15 }), logs = moved && a.heard > l.ts;
    const L = a.logs, logCard = !L ? null : el("div", { class: "card" }, el("b", {}, "Log di OPNsense"), L.state === "kept" ? el("div", {}, "EzyOpn tiene aggiornata la destinazione: se cambi indirizzo, i log lo seguono.")
      : L.state === "denied" ? el("div", { class: "mute" }, "Se cambi indirizzo vanno spostati a mano. Per farlo fare a EzyOpn, in OPNsense aggiungi all'utente ezyopn il permesso «System: Settings: Logging».")
      : L.state === "error" || L.state === "late" ? el("div", { class: "warn" }, L.error || "Sto spostando i log sul nuovo indirizzo.") : el("div", {}, L.state === "hand" ? `Adesso vanno a ${L.host}, con una destinazione fatta a mano. EzyOpn può tenerla aggiornata quando cambia indirizzo.` : "In OPNsense non trovo una destinazione per EzyOpn: posso crearla io."),
      L.state === "hand" || L.state === "none" ? act(L.state === "hand" ? "Tienila aggiornata" : "Crea la destinazione", "main", async () => { await api("/api/address", { logs: true }); await show(); }, say) : null, L.state === "hand" || L.state === "none" ? say : null);
    return [...head, l?.step === "failed" ? el("div", { class: "warn" }, l.text) : null,
      el("div", { class: "card" }, el("div", { class: "mute" }, "Indirizzo attuale"), el("b", { class: "big2" }, a.ip), el("div", { class: "mute" }, a.fixed ? "Fisso" : a.fixed === false ? "Assegnato dal router: può cambiare" : "")),
      moved ? el("div", { class: "card" }, el("b", {}, `Cambiato da ${l.old}. Ora aggiorna:`), el("ol", { class: "tight" },
        el("li", {}, logs ? "Log di OPNsense: arrivano, è tutto a posto." : L?.state === "kept" ? "Log di OPNsense: già spostati da EzyOpn." : `Log di OPNsense: in System, Settings, Logging, Remote metti ${a.ip} al posto di ${l.old}, porta ${a.log_port}. Finché non lo fai mancano blocchi e avvisi.`),
        a.mcp ? el("li", {}, "Claude: rifai il collegamento con i comandi della pagina Claude, che hanno già il nuovo indirizzo.") : null, a.ha ? el("li", {}, `Home Assistant: nella configurazione metti ${a.ip}.`) : null, a.siem ? el("li", {}, "SIEM: se accetta solo certi indirizzi, aggiungi questo.") : null,
        el("li", {}, "Sul telefono: togli l'app dalla schermata Home e aggiungila di nuovo dal nuovo indirizzo.")), el("div", { class: "mute" }, "Le notifiche usano già il nuovo indirizzo.")) : null,
      logCard, !a.ready ? el("div", { class: "warn" }, "Manca il servizio che cambia l'indirizzo: aggiorna EzyOpn.") : el("form", { class: "card", onsubmit: async e => { e.preventDefault(); const go = e.submitter; go.disabled = true; try { await api("/api/address", { ip: field.value.trim() }); await show(); } catch (x) { go.disabled = false; fail(x, say); } } },
        el("label", { for: "ip" }, "Nuovo indirizzo"), field, el("div", { class: "mute" }, "Nella stessa rete, libero e fuori dall'intervallo che OPNsense assegna da solo (DHCP), così non lo riceve nessun altro."), el("button", { class: "main" }, "Prova questo indirizzo"), say),
      el("div", { class: "mute" }, "Prima lo provi: per cinque minuti EzyOpn risponde a tutti e due. Se non lo confermi, o se qualcosa non va, resta quello di adesso. Nelle impostazioni del container Proxmox continua a mostrare quello di prima: è normale.")];
  },
  async backup() {
    const b = await api("/api/backup"), say = saying(), size_ = n => n < 1e6 ? Math.max(1, Math.round(n / 1e3)) + " kB" : dec(n / 1e6) + " MB", why = { notte: "automatica", aggiornamento: "prima di un aggiornamento", mano: "a mano" };
    const one = el("input", { id: "b1", type: "password", autocomplete: "new-password", minlength: 12 }), two = el("input", { id: "b2", type: "password", autocomplete: "new-password" });
    const phrase = (label, first) => el("form", { onsubmit: async e => { e.preventDefault(); const go = e.submitter; if (one.value.length < 12) return say.textContent = "Usa almeno 12 caratteri, meglio se quattro o cinque parole."; if (one.value !== two.value) return say.textContent = "Le due frasi sono diverse."; go.disabled = true; say.textContent = "Preparo la copia…";
        try { await api("/api/backup", { phrase: one.value, ...(first && { firewall: false }) }); await show(); } catch (x) { go.disabled = false; fail(x, say); } } },
      el("label", { for: "b1" }, "Frase segreta"), one, el("label", { for: "b2" }, "Ripeti"), two, el("button", { class: "main" }, label), say);
    const lost = el("div", { class: "warn" }, "Scrivi la frase in un posto sicuro, fuori da questo computer. Se la perdi, le copie non si possono più aprire: non la conosce nessun altro.");
    if (!b.on) return [back("Impostazioni", "#settings"), el("h1", {}, "Copia di sicurezza"), el("div", { class: "card" }, el("div", {}, "Ogni notte, e prima di ogni aggiornamento, EzyOpn salva impostazioni, nomi, gruppi, regole e chiavi in un file cifrato. Ti serve per ripartire se il disco si rompe."), phrase("Accendi e fai la prima copia", true)), lost];
    return [back("Impostazioni", "#settings"), el("h1", {}, "Copia di sicurezza"), b.error ? el("div", { class: "warn" }, "Ultima copia non riuscita: " + b.error) : b.note ? el("div", { class: "warn" }, b.note) : null,
      el("div", { class: "card" }, el("b", {}, b.last ? "Ultima copia " + when(b.last.ts) : "Ancora nessuna copia"), act("Fai una copia adesso", "main", async () => { await api("/api/backup", { now: true }); await show(); }, say), b.outside ? el("div", { class: "mute" }, "Ogni copia va anche nella cartella /backup, fuori dal container.") : el("div", { class: "mute" }, "Le copie stanno sullo stesso disco di EzyOpn: scaricane una ogni tanto. La guida spiega come mandarle da sole su un altro disco.")), say,
      b.files.length ? el("div", { class: "card list" }, ...b.files.map(f => el("div", { class: "row" }, el("div", {}, el("b", {}, when(f.ts)), el("small", {}, `${why[f.why]}, ${size_(f.size)}`)), el("a", { class: "btn plain", href: "/api/backup/file?name=" + encodeURIComponent(f.name), download: f.name }, "Scarica")))) : null,
      el("div", { class: "card" }, el("div", { class: "row1" }, el("div", {}, el("b", {}, "Anche OPNsense"), el("div", { class: "mute" }, "Aggiunge la sua configurazione completa alle copie")), el("button", { type: "button", role: "switch", class: "switch", "aria-checked": String(!!b.with_firewall), "aria-label": "Anche OPNsense", onclick: async () => {
          if (!b.with_firewall && !confirm("Copiare anche OPNsense?\n\nServe il permesso «Diagnostics: Configuration History», che permette a EzyOpn di leggere tutta la configurazione, password comprese, e di rimetterne una vecchia. Se fai già la copia della macchina virtuale con Proxmox, puoi farne a meno.")) return;
          try { await api("/api/backup", { firewall: !b.with_firewall }); await show(); } catch (x) { fail(x, say); } } }))),
      el("details", { class: "card" }, el("summary", {}, el("b", {}, "Come si ripristina")), el("div", {}, el("div", {}, "Installa EzyOpn, copia il file nel container e nella shell di Proxmox esegui:"), el("pre", {}, "pct push 105 copia.bak /root/copia.bak\npct exec 105 -- /usr/local/sbin/ezyopn --restore /root/copia.bak"), el("div", { class: "mute" }, "Ti chiede la frase segreta. OPNsense non viene toccato: la sua configurazione finisce in un file che importi tu."))),
      el("details", { class: "card" }, el("summary", {}, el("b", {}, "Cambia frase o spegni")), el("div", {}, phrase("Cambia frase"), el("div", { class: "mute" }, "Le copie già fatte si aprono ancora con la frase di prima."), act("Spegni e cancella le copie", "stop", async () => { if (!confirm("Spegnere le copie di sicurezza?\n\nQuelle nel container vengono cancellate. Quelle che hai scaricato restano.")) return show(); await api("/api/backup", { off: true }); await show(); })))];
  },
  async inquiry(id) {
    await getCaps();
    const q = await api("/api/inquiry?alarm=" + encodeURIComponent(id)).catch(x => { if (x instanceof NeedLogin) throw x; return null; }), say = saying(), top = [back("Allarmi", "#alarms"), el("h1", {}, "Indagine")];
    if (!q) return [...top, el("div", { class: "card" }, "Questa indagine non c'è più.")];
    const about = el("div", { class: "card" }, el("div", { class: "mute" }, when(q.at)), q.mac ? el("a", { class: "name", href: "#device/" + encodeURIComponent(q.mac) }, name(q)) : null, el("div", {}, q.message));
    if (q.state === "running") { setTimeout(() => location.hash === "#inquiry/" + id && show(), 3000); return [...top, about, el("div", { class: "card pale", role: "status" }, "Sto leggendo ciò che la rete ha registrato. Può servire un minuto, e puoi anche uscire da qui.")]; }
    const again = caps.detective ? act("Indaga di nuovo", "", () => investigate(q.alarm, true), say) : null;
    if (q.state !== "done") return [...top, about, el("div", { class: "warn" }, q.error), again && el("div", { class: "card" }, again), say];
    const r = q.result, sure = { low: "poco sicuro", medium: "abbastanza sicuro", high: "molto sicuro" }[r.confidence];
    const [cls, title] = { harmless: ["ok", "Quasi certamente innocuo"], check: ["", "Da verificare"], serious: ["warn", "Serio: conviene agire"] }[r.verdict];
    const what = { block_site: x => ["Blocca " + x, async () => askBlock(x) && (await api("/api/site", { domain: x, what: "block" }), true)], block_address: x => ["Blocca " + x, async () => blockIp(x, q.mac)],
      pause_device: () => ["Togli Internet per un'ora", async () => confirm(`Togliere Internet per un'ora a ${name(q)}?`) && (await hold(q.mac, "pause", 60), true)], isolate_device: () => ["Isola il dispositivo", async () => confirm(`Togliere la rete a ${name(q)}?`) && (await hold(q.mac, "block"), true)] };
    return [...top, about, el("div", { class: "card " + cls }, el("div", { class: "tag" }, sure), el("b", { class: "big2" }, title), el("div", {}, r.summary)),
      r.why.length ? el("div", { class: "card" }, el("b", {}, "Perché"), el("ul", { class: "tight" }, ...r.why.map(x => el("li", {}, x)))) : null,
      r.actions.length && caps.control ? el("div", { class: "card" }, el("b", {}, "Cosa propone"), ...r.actions.map(a => { const [label, go] = what[a.kind](a.target), note = el("div", { class: "mute" }, a.reason);
        return el("div", { class: "stack" }, note, act(label, "stop", async () => { if (!await go()) return show(); await api("/api/alarm", { id: q.alarm }); note.textContent = "Fatto."; document.activeElement?.blur(); await show(); }, say)); })) : null,
      r.checks.length ? el("div", { class: "card" }, el("b", {}, "Cosa puoi controllare"), el("ol", { class: "tight" }, ...r.checks.map(x => el("li", {}, x)))) : null, say,
      el("div", { class: "card" }, q.handled ? null : act("Segna come visto", "", async () => { await api("/api/alarm", { id: q.alarm }); location.hash = "alarms"; }, say), again),
      el("div", { class: "mute" }, `Scritta da ${q.model}` + (q.paid && q.usd ? `, costo ${cents(q.usd)}` : "") + ". Può sbagliare: controlla prima di applicare. Si cancella dopo 30 giorni.")];
  },
  async watch() {
    await getCaps();
    if (!caps.control) return [back("Allarmi", "#habits"), el("h1", {}, "Siti da controllare"), off("--enable-control")];
    const w = await api("/api/watch"), say = saying(), on = w.lists.filter(l => l.warn).map(l => l.key), quiet = w.lists.filter(l => l.quiet).map(l => l.key);
    if (w.busy || w.lists.some(l => l.loading)) setTimeout(() => location.hash === "#watch" && refresh(), 4000);
    const toggle = (t, pressed, fn) => el("button", { type: "button", "aria-pressed": String(pressed), onclick: async e => { e.currentTarget.disabled = true; try { if (await fn() === false) return show(); await show(); } catch (x) { fail(x, say); } } }, t);
    const row = l => el("div", { class: "row watch" }, el("div", {}, el("b", {}, l.name),
        el("small", {}, [l.about || (l.url ? l.url.split("/")[2] : "Scritto da te"), l.loading ? "lo sto scaricando" : [l.n ? num(l.n) + (l.n === 1 ? " sito" : " siti") : "", l.ip ? num(l.ip) + (l.ip === 1 ? " indirizzo" : " indirizzi") : ""].filter(Boolean).join(" e ")].filter(Boolean).join(", ")),
        l.heavy ? el("small", { class: "bad" }, "Troppi indirizzi per il firewall: solo avvisi") : null, l.ruled ? el("small", {}, "Usato da una regola") : null,
        l.groups.length ? el("small", {}, "Bloccato per: " + l.groups.join(", ")) : null, l.error ? el("small", { class: "bad" }, l.error) : null),
      el("div", { class: "opts" }, toggle("Avvisami", l.warn, () => api("/api/watch", { on: l.warn ? on.filter(k => k !== l.key) : [...on, l.key] })),
        toggle(l.block ? "Bloccato" : "Blocca", l.block, () => blockList(l.key, l.name, !l.block)),
        l.mine ? toggle("Mi fido", l.quiet, () => api("/api/watch", { quiet: l.quiet ? quiet.filter(k => k !== l.key) : [...quiet, l.key] })) : null,
        l.ready ? toggle("Togli", false, () => confirm(`Togliere «${l.name}»?\n\nFiniscono i suoi avvisi e i suoi blocchi. Lo riattivi quando vuoi.`) ? api("/api/list/delete", { id: l.key }) : false) : l.mine ? el("a", { class: "btn", href: "#list/" + l.key }, "Modifica") : null));
    const mine = w.lists.filter(l => l.mine);
    return [back("Allarmi", "#habits"), el("h1", {}, "Siti da controllare"), say,
      w.error ? el("div", { class: "warn" }, /403/.test(w.error) ? "Manca un permesso: in OPNsense aggiungi all'utente ezyopn «Services: Unbound»." : "Avvisi fermi: " + w.error) : null,
      w.filters_error ? el("div", { class: "warn" }, "Blocchi non applicati: " + w.filters_error) : null,
      on.length && w.stats_off ? el("div", { class: "card" }, el("b", {}, "Per gli avvisi accendi le statistiche in OPNsense"), el("div", {}, "Apri Reporting, Unbound DNS, scheda delle impostazioni. Metti la spunta su Enabled e premi Apply.")) : null,
      on.length && w.blind ? el("div", { class: "warn" }, "Tutte le richieste arrivano da OPNsense stesso: gli avvisi non possono dire quale dispositivo è stato.") : null,
      w.busy ? el("div", { class: "card mute", role: "status" }, "OPNsense sta applicando i blocchi: servono un paio di minuti.") : null,
      el("div", { class: "card pale" }, "Gli avvisi mostrano le abitudini di chi vive in casa: dillo alle persone prima di accenderli."),
      ...byKind(w.lists.filter(l => !l.mine), row),
      el("h2", {}, "Elenchi tuoi"), mine.length ? el("div", { class: "card list" }, ...mine.map(row)) : null, el("div", { class: "two" }, el("a", { class: "btn main", href: "#ready" }, "Elenchi pronti"), el("a", { class: "btn", href: "#list" }, "Aggiungi il tuo")),
      el("details", { class: "card" }, el("summary", {}, el("b", {}, w.macs.length ? `Avvisi per ${w.macs.length === 1 ? "un dispositivo" : w.macs.length + " dispositivi"}` : "Avvisi per tutti i dispositivi")), el("div", {}, el("div", { class: "mute" }, "Nessuna scelta vuol dire tutti." + (w.free ? " Chi hai escluso dal registro dei siti resta escluso anche qui." : "")), await devicePicks(w.macs, v => w.macs = v), act("Salva", "", async () => { await api("/api/watch", { macs: w.macs }); await show(); }, say))),
      el("div", { class: "mute" }, "«Blocca» vale per tutta la casa. Per un gruppo usa la pagina Filtri; per un dispositivo o a orari crea una regola. «Mi fido» spegne gli avvisi di protezione che riguardano quell'elenco: restano solo nello storico. Un avviso al giorno per dispositivo e per elenco; si cancellano dopo sette giorni."),
      el("div", { class: "mute" }, "Il confronto si fa qui. Sul telefono arriva solo «C'è un avviso sui siti»: il nome del sito e il dispositivo non vanno a Ettore o al SIEM, e a Claude solo se lo permetti nella sua pagina. A volte è un'app o una pubblicità a chiedere un sito, non una persona.")];
  },
  async ready() {
    await getCaps();
    const top = [back("Filtri", "#filters"), el("h1", {}, "Altri elenchi pronti")];
    if (!caps.control) return [...top, off("--enable-control")];
    const r = await api("/api/ready"), say = saying(), groups = [...new Set(r.lists.map(l => l.group))];
    if (r.busy) setTimeout(() => location.hash === "#ready" && !document.querySelector("button:disabled") && show(), 5000);
    const flip = l => async e => {
      if (!l.on && !confirm(`Attivare «${l.name}»?\n\nLo blocca per tutta la casa. Serve un paio di minuti.` + (l.n > 50000 ? " È un elenco grande: occupa memoria in OPNsense." : ""))) return show();
      if (l.on && !confirm(`Togliere «${l.name}»?\n\nFiniscono i suoi blocchi e i suoi avvisi.`)) return show();
      e.target.disabled = true;
      try { await api("/api/ready", { key: l.key, on: !l.on }); await show(); } catch (x) { fail(x, say); e.target.disabled = false; }
    };
    return [...top, r.error ? el("div", { class: "warn" }, "Blocchi non applicati: " + r.error) : r.busy ? el("div", { class: "card mute", role: "status" }, "OPNsense sta applicando i blocchi: servono un paio di minuti.") : null, say,
      ...groups.flatMap(g => [el("h2", {}, g), el("div", { class: "card list" }, ...r.lists.filter(l => l.group === g).map(l => el("div", { class: "row" }, el("div", {}, el("b", {}, l.name), el("small", {}, l.about),
        el("small", {}, `${l.by}, ${num(l.n)} siti`), l.on ? el("small", {}, l.blocked.length ? "Bloccato per: " + l.blocked.join(", ").toLowerCase() : l.warn ? "Solo avvisi" : "Aggiunto, ma non blocca nulla") : null, l.error ? el("small", { class: "bad" }, l.error) : null),
        el("button", { type: "button", role: "switch", class: "switch", "aria-checked": String(l.on), "aria-label": l.name, onclick: flip(l) }))))]),
      el("div", { class: "mute" }, "Acceso vuol dire bloccato per tutta la casa. Per un solo gruppo usa la pagina Filtri; per ricevere solo un avviso, «Elenchi tuoi e avvisi»."),
      el("div", { class: "mute" }, "Per pubblicità e siti dannosi ne basta uno: sommarli aggiunge poco e occupa memoria. Se un sito smette di funzionare, consentilo da Siti visitati. Gli elenchi li mantengono i loro autori: EzyOpn e OPNsense li scaricano da GitHub ogni giorno.")];
  },
  async list(id) {
    await getCaps();
    if (!caps.control) return [back("Siti", "#watch"), el("h1", {}, "Elenco"), off("--enable-control")];
    if (form?.key !== "l" + (id || "")) {
      const l = id && (await api("/api/watch")).lists.find(l => l.key === id && l.mine);
      if (id && !l) return [back("Siti", "#watch"), el("h1", {}, "Elenco non trovato")];
      form = { key: "l" + (id || ""), id, name: l?.name || "", web: !l || !!l.url, url: l?.url || "", domains: [...(l?.domains || []), ...(l?.nets || [])].join("\n"), ports: (l?.ports || []).join(", ") };
    }
    const f = form, say = saying();
    return [back("Siti", "#watch"), el("h1", {}, id ? "Modifica elenco" : "Nuovo elenco"),
      el("div", { class: "card" }, el("label", { for: "ln" }, "Nome"), el("input", { id: "ln", maxlength: 40, value: f.name, placeholder: "Per esempio: Giochi online", oninput: e => f.name = e.target.value }),
        opts([[true, "Da un indirizzo web"], [false, "Lo scrivo io"]], f.web, v => f.web = v),
        f.web ? el("label", { for: "lu" }, "Indirizzo dell'elenco") : el("label", { for: "ld" }, "Siti, indirizzi o reti, uno per riga"),
        f.web ? el("input", { id: "lu", type: "url", value: f.url, placeholder: "https://", autocapitalize: "none", autocomplete: "off", spellcheck: "false", oninput: e => f.url = e.target.value })
          : el("textarea", { id: "ld", rows: 8, placeholder: "esempio.it\n203.0.113.7\n198.51.100.0/24", autocapitalize: "none", spellcheck: "false", oninput: e => f.domains = e.target.value }, f.domains),
        el("div", { class: "mute" }, f.web ? "Un file di testo con un sito o un indirizzo per riga, oppure un file hosts. Si aggiorna ogni giorno. Lo scaricano EzyOpn e, se lo blocchi, OPNsense, che ferma solo i nomi scritti: per i sottodomini serve *.esempio.it." : "Valgono anche i sottodomini. I siti li ferma il DNS, gli indirizzi il firewall."),
        el("label", { for: "lp" }, "Solo queste porte, facoltativo"), el("input", { id: "lp", value: f.ports, placeholder: "80, 443, 5000-5010", autocomplete: "off", oninput: e => f.ports = e.target.value }), el("div", { class: "mute" }, "Le porte contano per gli indirizzi, non per i siti.")), say,
      act("Salva", "main", async () => { await api("/api/list/save", { id: f.id, name: f.name, ...(f.web ? { url: f.url.trim() || "https://" } : { domains: f.domains }), ports: f.ports }); form = null; location.hash = "watch"; }, say),
      id ? act("Elimina elenco", "stop", async () => { if (!confirm(`Eliminare «${f.name}»?\n\nFiniscono anche i suoi avvisi e i suoi blocchi.`)) return show(); await api("/api/list/delete", { id }); form = null; location.hash = "watch"; }, say) : null];
  },
  async filters() {
    await getCaps();
    if (!caps.control) return [up(), el("h1", {}, "Filtri"), off("--enable-control")];
    const ci = await api("/api/cipher"), f = await api("/api/filters"), cur = f.scopes.find(s => s.scope === (form?.key === "f" && form.scope)) || f.scopes[0], say = saying();
    if (f.busy || ci.step) setTimeout(() => location.hash === "#filters" && refresh(), 4000);
    return [up(), el("h1", {}, "Filtri"),
      f.error ? el("div", { class: "warn", role: "status" }, /403/.test(f.error) ? "Manca un permesso: in OPNsense aggiungi all'utente ezyopn «Services: Unbound»." : "Filtri non applicati: " + f.error)
        : f.busy ? el("div", { class: "card mute", role: "status" }, "OPNsense sta preparando gli elenchi: può servire qualche minuto.") : null,
      f.scopes.length > 1 ? el("div", { class: "chips" }, ...f.scopes.map(s => el("button", { "aria-pressed": String(s === cur), onclick: () => { form = { key: "f", scope: s.scope }; show(); } }, s.name))) : null,
      ...byKind(f.categories, c => { const on = cur.on.includes(c.key); return el("div", { class: "row" }, el("div", {}, el("b", {}, c.name), el("small", {}, c.about)),
        el("button", { type: "button", role: "switch", class: "switch", "aria-checked": String(on), "aria-label": c.name, onclick: async e => { e.currentTarget.disabled = true; try { await api("/api/filters", { scope: cur.scope, on: on ? cur.on.filter(x => x !== c.key) : [...cur.on, c.key] }); show(); } catch (x) { fail(x, say); } } })); }),
      el("div", { class: "card row1" }, el("div", {}, el("b", {}, "Ricerca sicura"), el("div", { class: "mute" }, ci.step ? ci.step + "…" : "Risultati espliciti fuori da Google, YouTube, Bing e DuckDuckGo, per tutta la casa. YouTube nasconde anche i commenti")), el("button", { type: "button", role: "switch", class: "switch", "aria-checked": String(ci.safe), "aria-label": "Ricerca sicura", disabled: !!ci.step, onclick: async e => { e.currentTarget.disabled = true; try { await api("/api/cipher", { safe: !ci.safe }); await show(); } catch (x) { fail(x, say); } } })),
      ci.error ? el("div", { class: "warn" }, ci.error) : null, say, chosen(f.chosen, f.busy), el("h2", {}, "Altro sui filtri"), el("div", { class: "card list" }, door("#ready", "Altri elenchi pronti", "Malware, telemetria di TV e telefoni, app spia"), door("#watch", "Elenchi tuoi e avvisi", "Aggiungi un elenco, o ricevi un avviso senza bloccare"), door("#dns", "DNS cifrato", "L'operatore non vede quali siti chiedi"), door("#sites", "Siti visitati", "Trova cosa ha fermato un filtro")),
      el("div", { class: "mute" }, "Vale per chi usa il DNS di OPNsense (Unbound). «Aggiramento» ferma chi prova a usarne un altro cifrato. App già aperte possono continuare per qualche minuto.")];
  },
  async traffic() {
    await getCaps();
    if (!caps.traffic) return [up(), el("h1", {}, "Traffico"), el("div", { class: "card" }, "La misura è spenta nella configurazione.")];
    const t = await api("/api/traffic"), day = range === "day", pts = t.speed[range], max = Math.max(1, ...t.top.map(x => x.down + x.up));
    const five = t.top.slice(0, 5), rest = t.devices.rest.some(Boolean), slot = slots(five.map(x => x.mac));
    const series = five.map(x => ({ name: distinct(x), cls: "c" + slot.get(x.mac), values: t.devices.macs[x.mac] })).concat(rest ? [{ name: "Altri", cls: "cx", values: t.devices.rest }] : []);
    return [up(), el("h1", {}, "Traffico"), t.error ? el("div", { class: "warn" }, "Misura ferma: " + t.error) : null,
      el("div", { class: "card" }, el("div", { class: "row1" }, el("b", {}, "Velocità in uso"), el("div", { class: "mute" }, t.speed.now ? "adesso" : "in attesa di dati")),
        el("div", { class: "two" }, ...[["down", "In arrivo", "c1"], ["up", "In uscita", "c2"]].map(([k, l, c]) => el("div", {}, el("div", { class: "mute key" }, el("i", { class: "ln " + c }), l), el("div", { class: "big" }, t.speed.now ? speed(t.speed.now[k]) : "n.d."), el("div", { class: "mute" }, "Max 24 h: " + speed(t.speed.peak[k]))))),
        opts([["hour", "Ultima ora"], ["day", "24 ore"]], range, v => range = v),
        pts.length > 1 ? plot({ kind: "line", xs: pts.map(p => p.ts), gap: day ? 1500 : 100, series: [{ name: "In arrivo", cls: "c1", values: pts.map(p => p.down) }, { name: "In uscita", cls: "c2", values: pts.map(p => p.up) }], show: speed, label: day ? "Velocità, medie di dieci minuti" : "Velocità, ogni mezzo minuto" })
          : el("div", { class: "mute" }, "Il grafico compare dopo un paio di minuti."),
        el("a", { href: "#line" }, "Quanto può andare la linea? Fai una prova")),
      t.top.length ? el("div", { class: "card" }, el("div", { class: "row1" }, el("b", {}, "Dispositivi, ora per ora"), el("div", { class: "mute" }, `24 ore: ${size(t.down + t.up)}`)),
        plot({ kind: "stack", xs: t.hours.map(h => h.t), series, show: size, label: "Traffico per dispositivo, ora per ora" })) : null,
      t.top.length ? el("div", { class: "card list" }, ...t.top.map((x, k) => el("a", { class: "row", href: "#device/" + encodeURIComponent(x.mac) }, el("div", { class: "grow" }, el("b", { class: "key" }, el("i", { class: k < 5 ? "c" + slot.get(x.mac) : "cx" }), distinct(x)), el("small", {}, `${size(x.down)} scaricati, ${size(x.up)} inviati`), el("progress", { max, value: x.down + x.up, "aria-hidden": "true" })), el("div", { class: "num" }, size(x.down + x.up)))))
        : el("div", { class: "card" }, "Ancora nessun dato. Le prime misure arrivano entro un minuto o due."),
      t.tests.down + t.tests.up ? el("a", { class: "card row1", href: "#line" }, el("div", {}, el("b", {}, "Prove di velocità"), el("div", { class: "mute" }, `Contate a parte: ${size(t.tests.down)} scaricati, ${size(t.tests.up)} inviati in 24 ore`)), "›") : null,
      el("div", { class: "mute" }, "Conta solo il traffico verso Internet, da quando EzyOpn è acceso.")];
  },
  async where(mac) {
    const q = "?mac=" + encodeURIComponent(mac || ""), [d, w] = await Promise.all([api("/api/device" + q), api("/api/where" + q + "&by=" + flow), getCaps()]);
    const max = Math.max(1, ...w.rows.map(x => x[flow]), w.more[flow], w.pile?.[flow] || 0), word = x => flow === "up" ? `${size(x.down)} scaricati` : `${size(x.up)} inviati`;
    const row = (title, small, x, warn) => el("div", { class: "row" }, el("div", { class: "grow" }, el("b", {}, title), small ? el("small", {}, small) : null, warn ? el("small", {}, "Segnalato: " + warn) : null, el("progress", { max, value: x[flow], "aria-hidden": "true" })), el("div", { class: "num" }, size(x[flow]), el("small", {}, word(x))));
    return [back(name(d), "#device/" + encodeURIComponent(d.mac)), el("h1", {}, "Dove va il traffico"), w.error ? el("div", { class: "warn" }, "Misura ferma: " + w.error) : null,
      el("div", { class: "mute" }, `Ultime 24 ore: ${size(w.up)} inviati, ${size(w.down)} scaricati`),
      opts([["up", "Inviati"], ["down", "Scaricati"]], flow, v => flow = v),
      w.rows.length || w.pile ? el("div", { class: "card list" }, ...w.rows.map(x => row(site(x), [x.name && x.dst, x.port && (x.from_outside ? `aperto da Internet, porta ${x.port}` : `porta ${x.port}`)].filter(Boolean).join(", "), x, x.warn)),
        w.more.n ? row(w.more.n === 1 ? "Un'altra destinazione" : `Altre ${num(w.more.n)} destinazioni`, "Più piccole di queste", w.more) : null, w.pile ? row("Molte destinazioni piccole", "Non registrate una per una", w.pile) : null) : el("div", { class: "card" }, "Ancora nessun dato."),
      el("div", { class: "mute" }, "Per ogni ora EzyOpn registra le 200 destinazioni più grandi. Il nome è quello che dichiara il server: spesso è del servizio cloud, non dell'app.")];
  },
  async logs(mac) {
    await getCaps();
    const top = [el("h1", {}, "Registro")];
    if (!caps.logs) return [...top, el("div", { class: "card" }, el("b", {}, "Plugin facoltativo"), el("div", {}, "Conserva blocchi, allarmi e modifiche per mesi e permette di cercarli. Si installa dalla shell di Proxmox, in uno di questi due modi."),
      el("b", {}, "Leggero, con VictoriaLogs"), el("div", {}, "Usa 512 MB di memoria e si apre solo da qui."), el("pre", {}, CMD + "install logs"),
      el("b", {}, "Completo, con Splunk"), el("div", {}, "Usa 6 GB di memoria e serve un account su splunk.com. In più puoi scrivere ricerche, avvisi e cruscotti tuoi."), el("pre", {}, CMD + "install splunk"))];
    if (mac && mac !== seek.from) { seek = { text: "", kind: "", hours: 24, mac, from: mac }; }
    if (!mac) seek.mac = seek.from = "";
    const ask = more => api("/api/logs?" + new URLSearchParams({ text: seek.text, kind: seek.kind, mac: seek.mac, hours: seek.hours, ...more }));
    const [d, i] = await Promise.all([ask({}), api("/api/logs?info=1")]), say = saying(), c = d.chart, kinds = { blocks: "Blocco", passes: "Consentito", alarms: "Allarme", changes: "Modifica" };
    const day = t => new Date(t * 1000).toLocaleDateString(LOC, { day: "numeric", month: "short" });
    const side = s => { const ip = s.port ? (s.ip.includes(":") ? `[${s.ip}]` : s.ip) + ":" + s.port : s.ip; return s.mine ? [el("b", { translate: "no" }, ip + " - "), el("b", {}, "il tuo indirizzo")] : [el("b", { translate: "no" }, s.name ? `${ip} - ${s.name}` : ip)]; };
    const said = r => r.src ? [...side(r.src), el("span", {}, ` ${{ block: "bloccato", reject: "rifiutato", pass: "passato" }[r.act]} ${r.proto} verso `), ...side(r.dst)] : [r.text];
    const row = r => el("div", { class: "row" }, el("div", {}, el("small", {}, when(r.ts) + ", " + (kinds[r.kind] || "Evento").toLowerCase()), ...said(r), r.mac && r.mac !== seek.mac ? el("small", {}, el("a", { href: "#device/" + encodeURIComponent(r.mac) }, r.name)) : null));
    const list = el("div", { class: "card list" }, ...d.rows.map(row)); let skip = d.rows.length, late = 0;
    const names = async () => { // i nomi lenti arrivano dopo: si rimettono solo le righe già in vista
      if (!list.isConnected || skip !== d.rows.length) return;
      try { const m = await ask({ end: d.end }); if (list.isConnected && skip === d.rows.length) { list.replaceChildren(...m.rows.map(row)); if (m.waiting && ++late < 4) setTimeout(names, 4000); } } catch {}
    };
    if (d.waiting) setTimeout(names, 4000);
    const next = act("Mostra i più vecchi", "", async () => { const m = await ask({ skip, end: d.end }); list.append(...m.rows.map(row)); skip += m.rows.length; next.hidden = !m.more; next.disabled = false; next.textContent = "Mostra i più vecchi"; }, say); next.hidden = !d.more;
    const box = el("input", { type: "search", "aria-label": "Cerca nel registro", placeholder: "Nome, indirizzo, porta o parola", value: seek.text, autocapitalize: "none", autocomplete: "off", spellcheck: "false" });
    const big = "licence" in i; // Splunk ci mette minuti a riavviarsi, VictoriaLogs un attimo
    const restarting = async () => { if (!big) return show(); say.className = "mute"; say.textContent = "Fatto. Splunk si riavvia: per un paio di minuti il registro non risponde, e gli eventi nuovi aspettano."; say.scrollIntoView({ block: "center" }); };
    const who = seek.mac && (d.rows.find(r => r.mac === seek.mac)?.name || "Dispositivo");
    return [seek.mac ? back(who, "#device/" + encodeURIComponent(seek.mac)) : null, ...top, seek.mac ? el("div", { class: "mute" }, "Solo " + who) : null,
      d.error ? el("div", { class: "warn" }, `Gli eventi nuovi non arrivano: ${d.error}. ${num(d.queued)} in coda.`) : null,
      el("form", { class: "card", onsubmit: e => { e.preventDefault(); seek.text = box.value.trim(); show(); } }, box, el("button", { class: "main" }, "Cerca"),
        opts([["", "Tutto"], ["blocks", "Blocchi"], ["alarms", "Allarmi"], ["changes", "Modifiche"]], seek.kind, v => { seek.text = box.value.trim(); seek.kind = v; }),
        opts([[1, "1 ora"], [24, "24 ore"], [168, "7 giorni"], [720, "30 giorni"], [2160, "90 giorni"], ...(i.days > 90 ? [[8760, "1 anno"]] : [])], seek.hours, v => { seek.text = box.value.trim(); seek.hours = v; })),
      c?.total ? el("div", { class: "card" }, plot({ kind: "stack", xs: c.times, step: c.step, stamp: c.step >= 86400 ? day : hour, total: "Totale del periodo", series: [{ name: "Firewall", cls: "c1", values: c.blocks }, { name: "Allarmi", cls: "c2", values: c.alarms }, { name: "Modifiche", cls: "c3", values: c.changes }].filter(s => s.values.some(Boolean)), show: num, label: "Eventi nel tempo" })) : null,
      d.rows.length ? list : el("div", { class: "card" }, seek.text || seek.kind || seek.mac ? "Nessun evento con questa ricerca." : "Ancora nessun evento: il registro raccoglie da quando è installato."), next, say,
      el("details", { class: "card" }, el("summary", {}, el("b", {}, "Conservazione e plugin")), el("div", {}, info("Spazio usato", big ? "Al massimo 10 GB: oltre, si cancellano i giorni più vecchi" : "Al massimo 4 GB: oltre, si cancellano i giorni più vecchi", size(i.size)), info("Memoria usata", "", num(i.memory) + " MB"), info(big ? "Splunk" : "VictoriaLogs", "", i.version || "n.d."), i.licence ? info("Licenza", i.until ? "La prova finisce il " + new Date(i.until * 1000).toLocaleDateString(LOC, { day: "numeric", month: "long" }) : i.licence === "Free" ? "Splunk si apre senza password" : "", i.licence === "Trial" ? "Prova di 60 giorni" : i.licence) : null,
        el("b", {}, "Conserva per"),
        el("div", { class: "opts" }, ...[[30, "30 giorni"], [90, "90 giorni"], [180, "6 mesi"], [365, "1 anno"]].map(([n, t]) => el("button", { type: "button", "aria-pressed": String(i.days === n), onclick: async () => { if (n < i.days && !confirm(`Conservare solo ${t}?\n\nGli eventi più vecchi si cancellano.`)) return; try { await api("/api/logs", { days: n }); await restarting(); } catch (x) { fail(x, say); } } }, t))),
        act("Cancella tutto il registro", "stop", async () => { if (!confirm("Cancellare tutti gli eventi conservati?\n\nNon si può tornare indietro.")) return show(); await api("/api/logs", { wipe: true }); await restarting(); }, say),
        el("div", { class: "mute" }, "Per aggiornarlo o toglierlo, nella shell di Proxmox, con update oppure remove:"), el("pre", {}, CMD + (big ? "update splunk" : "update logs")))),
      el("div", { class: "mute" }, "I siti visitati e gli avvisi sui siti non entrano nel registro. Il nome di un indirizzo di Internet lo sceglie chi lo possiede: aiuta, ma non prova chi è. Molti non ne hanno uno.")];
  },
  async line() {
    await getCaps();
    const l = await api("/api/line"), fl = caps.control ? await api("/api/fluid") : null;
    const x = l.test, best = x.last[0], say = saying();
    if (x.running) setTimeout(() => location.hash === "#line" && show(), 2000);
    const test = el("div", { class: "card" }, el("b", {}, "Quanto può andare"),
      best ? el("div", { class: "two" }, ...[["down", "Scarica a"], ["up", "Invia a"]].map(([k, t]) => el("div", {}, el("div", { class: "mute" }, t), el("div", { class: "big" }, speed(best[k]))))) : null,
      best ? el("div", { class: "mute" }, "Misurata " + when(best.ts)) : null, x.error ? el("div", { class: "mute" }, "Prova non riuscita: " + x.error) : null,
      x.running ? el("div", { role: "status" }, x.running === "down" ? "Misuro lo scaricamento…" : "Misuro l'invio…") : act("Misura adesso", "main", async () => { await api("/api/speed", { ok: true }); await show(); }, say), say,
      el("div", { class: "mute" }, "Dura una ventina di secondi e usa i server di Cloudflare. Consuma dati: su una linea da 1 Gbit/s fino a 3 GB. Quella automatica dura la metà. Sulle linee molto veloci può fermarsi prima, al limite del container."),
      el("b", {}, "Misura da sola"), el("div", { class: "opts" }, ...[[0, "Mai"], [24, "1 volta al giorno"], [12, "Ogni 12 ore"], [4, "Ogni 4 ore"]].map(([h, n]) => el("button", { type: "button", "aria-pressed": String(x.every === h), onclick: async () => { try { await api("/api/speed/auto", { every: h }); await show(); } catch (er) { fail(er, say); } } }, n))),
      el("div", { class: "mute" }, "Su una linea da 1 Gbit/s ogni prova usa tra 1 e 1,5 GB."),
      x.last.length > 1 ? el("details", {}, el("summary", {}, "Prove precedenti"), ...x.last.slice(1).map(p => info(when(p.ts), "", `${speed(p.down)} / ${speed(p.up)}`))) : null);
    if (l.off) return [up(), el("h1", {}, "Linea Internet"), test, fl && fluidCard(fl), el("div", { class: "card" }, "La misura di ritardo e interruzioni è spenta nella configurazione.")];
    return [up(), el("h1", {}, "Linea Internet"), l.down ? el("div", { class: "warn" }, "Internet non funziona in questo momento.") : null,
      el("div", { class: "card dark" }, el("div", { class: "two" }, el("div", {}, el("div", { class: "mute" }, "Ritardo medio"), el("div", { class: "big" }, l.ms == null ? "n.d." : dec(l.ms) + " ms")), el("div", {}, el("div", { class: "mute" }, "Perdite"), el("div", { class: "big" }, l.loss == null ? "n.d." : dec(l.loss) + "%"))),
        bars(l.hours, "ms", n => dec(n) + " ms", "Ritardo per ora"), axis(l.hours), el("div", { class: "mute" }, "In arancione le ore con tentativi falliti")),
      test, fl && fluidCard(fl), el("h2", {}, "Interruzioni"),
      l.outages.length ? el("div", { class: "card list" }, ...l.outages.map(o => info(when(o.start), "", o.stop ? mins(Math.max(1, Math.round((o.stop - o.start) / 60))) : "In corso"))) : el("div", { class: "card" }, "Nessuna da quando EzyOpn misura la linea.")];
  },
  async omada(id) {
    const o = await api("/api/omada"), top = [up(), el("h1", {}, "Wi-Fi e switch")], say = saying();
    if (o.none) return [...top, off("--enable-omada")];
    const word = { ok: "Collegato", bad: "Non raggiungibile", busy: "Si riavvia", unknown: "Sconosciuto" }, dot = { ok: "ok", bad: "bad", busy: "wait", unknown: "wait" }, fw = o.firmware, busyFw = Object.keys(fw.run)[0];
    if (id === "events") {
      const v = await api("/api/omada/diary?hours=" + airHours), day = t => new Date(t * 1000).toDateString(), rows = [];
      for (const [i, r] of v.rows.entries()) { if (!i || day(r.ts) !== day(v.rows[i - 1].ts)) rows.push([]); rows.at(-1).push(r); }
      return [back("Wi-Fi", "#omada"), el("div", {}, el("h1", {}, "Eventi del Wi-Fi"), el("div", { class: "mute" }, "Cosa ha scritto il controller su access point e switch")),
        opts([[1, "1 ora"], [24, "24 ore"], [168, "7 giorni"]], airHours, async h => { airHours = h; await show(); }),
        v.error ? el("div", { class: "warn" }, v.error + ".") : null, !v.error && !rows.length ? el("div", { class: "card" }, "Nessun evento in questo periodo.") : null,
        ...rows.flatMap(g => [el("h2", {}, new Date(g[0].ts * 1000).toLocaleDateString(undefined, { weekday: "long", day: "numeric", month: "long" })), el("div", { class: "card list" }, ...g.map(r => el("div", { class: "row" }, el("div", {}, el("div", {}, r.text), el("small", {}, new Date(r.ts * 1000).toLocaleTimeString()))), ))]),
        v.partial ? el("div", { class: "warn" }, "Omada ha dato solo una parte degli eventi: qualcuno può mancare.") : null,
        v.full ? el("div", { class: "mute" }, "Ce ne sono altri, più vecchi: li trovi nel controller, in Logs.") : null,
        el("div", { class: "mute" }, "Li scrive Omada, nella sua lingua. EzyOpn li legge adesso dal controller e non li conserva.")];
    }
    if (id === "controller") return [back("Wi-Fi", "#omada"), el("h1", {}, "Controller Omada"), ...await keepCards(o.controller, "controller", "omada", "Java, MongoDB, sistema e spazio si vedono solo da lì. Dalla shell di Proxmox, in sola lettura:",
      ["In Proxmox fai una copia del container del controller.", "In Omada: Settings, Maintenance, Backup & Restore, esporta la configurazione.", "Installa il pacchetto .deb seguendo le note di TP-Link.", "Se EzyOpn dice che il certificato è cambiato, ripeti ezyopn --enable-omada."]),
      el("div", { class: "mute" }, "EzyOpn guarda una volta al giorno la pagina dei download di TP-Link, senza inviare niente di casa tua. Non installa il controller: quello lo fai tu.")];
    if (id) {
      const d = o.devices.find(x => x.mac === decodeURIComponent(id)), up = d && fw.found[d.mac];
      if (!d) return [back("Wi-Fi", "#omada"), el("h1", {}, "Apparecchio non trovato")];
      const pre = up && busyFw !== d.mac ? await api("/api/preflight?kind=omada&mac=" + encodeURIComponent(d.mac)) : null;
      if (busyFw === d.mac || d.state === "busy") setTimeout(() => location.hash === "#omada/" + id && show(), 10000);
      return [back("Wi-Fi", "#omada"), el("div", {}, el("h1", {}, d.name), el("div", { class: "mute" }, [d.model, word[d.state], d.since ? "da " + when(d.since) : null].filter(Boolean).join(", "))),
        busyFw === d.mac ? el("div", { class: "card pale", role: "status" }, el("b", {}, `Si aggiorna alla ${fw.run[d.mac].to}…`), el("div", { class: "mute" }, "Dura di solito meno di dieci minuti. Non togliere corrente. Ti avviso quando ha finito.")) : null,
        el("div", { class: "card list" }, ...d.air.map(r => info(r.band, "Canale " + r.channel, r.busy == null ? "n.d." : `occupato al ${r.busy}%`)), info("Versione", "", d.version || "n.d.")),
        up && busyFw !== d.mac ? el("div", { class: "card" }, el("b", {}, `Aggiornamento pronto: ${up.last}`), up.notes.length ? el("details", {}, el("summary", {}, "Cosa cambia"), el("div", {}, ...up.notes.map(n => el("div", {}, n)))) : null,
          pre.word === "stop" ? null : act("Aggiorna", "main", async () => { if (!confirm(`Aggiornare «${d.name}»?\n\n` + (d.type === "switch" ? "Tutto ciò che è collegato a questo switch resta senza rete per qualche minuto. Se ci passano OPNsense o EzyOpn, si ferma anche l'app." : "Chi è su questo access point passa agli altri, o resta senza Wi-Fi per qualche minuto."))) return show(); await api("/api/omada/firmware", { mac: d.mac }); await show(); }, say)) : null,
        pre ? healthCard("Controllo prima di aggiornare", pre) : null,
        d.type === "ap" && d.state === "ok" && busyFw !== d.mac ? el("div", { class: "card" }, el("b", {}, "Riavvia"), el("div", { class: "mute" }, "Utile se il Wi-Fi qui va male per più dispositivi. Dura un paio di minuti."),
          act("Riavvia l'access point", "", async () => { if (!confirm(`Riavviare «${d.name}»?\n\nChi è collegato qui resta senza Wi-Fi per un paio di minuti.`)) return show(); await api("/api/omada/reboot", { mac: d.mac }); await show(); }, say)) : null, say,
        el("h2", {}, "Collegati qui"), d.users.length ? el("div", { class: "card list" }, ...d.users.sort((a, b) => (b.rssi || 0) - (a.rssi || 0)).map(u => el("a", { class: "row", href: "#device/" + encodeURIComponent(u.mac) }, el("div", {}, el("b", {}, u.name), u.rssi ? el("small", {}, "Segnale " + signal(u.rssi)) : null), u.rssi ? el("div", { class: "num" }, u.rssi + " dBm") : null))) : el("div", { class: "card" }, "Nessuno.")];
    }
    const V = o.verdict, W = WIFI[V.word], C = o.charts, pc = v => num(v) + "%", names = ["Ottimo", "Buono", "Discreto", "Debole"], slot = slots(o.devices.filter(d => d.type === "ap").map(d => d.mac).slice(0, 5), apColours);
    const lines = c => c.aps.filter(a => slot.has(a.mac)).map(a => ({ name: a.name, cls: "c" + slot.get(a.mac), values: a.values })), key = s => el("div", { class: "read" }, ...s.map(x => el("span", { class: "key" }, el("i", { class: "ln " + x.cls }), x.name)));
    const fig = (c, label) => { const s = lines(c); return c.none ? [el("div", { class: "mute" }, "Questa versione di Omada non dice quanto sono occupati i canali: il grafico e l'ottimizzazione automatica non possono lavorare.")] : c.xs.length > 1 && s.length ? [key(s), plot({ kind: "line", xs: c.xs, gap: 2800, max: 100, series: s, show: pc, label })] : [el("div", { class: "mute" }, "Il grafico compare dopo una mezz'ora.")]; };
    const aps = o.devices.filter(d => d.type === "ap" && d.air.length), bands = [...new Set([...Object.keys(C.air), ...aps.flatMap(d => d.air.map(r => r.band))])], band = bands.includes(airBand) ? airBand : bands[0], T = o.tune, G = o.guest;
    const flip = (path, body) => async e => { e.currentTarget.disabled = true; try { await api(path, body); await show(); } catch (x) { fail(x, say); } };
    const split = () => { const NS = "http://www.w3.org/2000/svg", s = document.createElementNS(NS, "svg"); let x = 0;
      for (const [k, v] of Object.entries({ viewBox: "0 0 100 10", preserveAspectRatio: "none", class: "split", role: "img", "aria-label": V.parts.map((n, i) => `${names[i]}: ${n}`).join(", ") })) s.setAttribute(k, v);
      V.parts.forEach((n, i) => { if (!n) return; const r = document.createElementNS(NS, "rect"), w = 100 * n / V.n; for (const [k, v] of Object.entries({ x, y: 0, width: w, height: 10, class: "seg q" + i })) r.setAttribute(k, v); s.append(r); x += w; }); return s; };
    const group = (title, t) => { const l = o.devices.filter(d => t.includes(d.type)); return l.length ? [el("h2", {}, title), el("div", { class: "card list" }, ...l.map(d => el("a", { class: "row", href: "#omada/" + encodeURIComponent(d.mac) }, el("div", {}, el("b", { class: "key" }, el("i", { class: "dot " + dot[d.state] }), d.name), el("small", {}, [d.model, d.state === "ok" && d.clients != null ? (d.clients === 1 ? "1 dispositivo" : num(d.clients) + " dispositivi") : null, d.since ? "da " + when(d.since) : null].filter(Boolean).join(", ")),
        busyFw === d.mac ? el("small", { class: "fix" }, "Si sta aggiornando") : fw.found[d.mac] ? el("small", { class: "fix" }, "Aggiornamento pronto: " + fw.found[d.mac].last) : null), el("div", { class: "num state-" + dot[d.state] }, word[d.state]))))] : []; };
    return [...top, o.error ? el("div", { class: "warn" }, `Non riesco a leggere Omada: ${o.error}. Il Wi-Fi può funzionare lo stesso.`) : null, o.partial ? el("div", { class: "warn" }, o.partial) : null, !o.at && !o.error ? el("div", { class: "card" }, "In attesa della prima lettura.") : null, say,
      o.at ? el("div", { class: "card" }, el("div", { class: "row1" }, el("b", { class: "key" }, el("i", { class: "dot " + W[0] }), "Qualità del Wi-Fi"), el("div", { class: "mute" }, V.n ? (V.n === 1 ? "1 dispositivo" : num(V.n) + " dispositivi") : "")), el("div", { class: "big" }, W[1]), ...V.why.map(t => el("div", {}, t)),
        V.n ? split() : null, V.n ? el("div", { class: "read" }, ...V.parts.map((n, i) => el("span", { class: "key" }, el("i", { class: "q" + i }), names[i], el("b", {}, num(n))))) : null) : null,
      o.at ? el("div", { class: "card" }, el("b", {}, "Segnale, 24 ore"), el("div", { class: "mute" }, "Media di chi è collegato a ogni access point. 100% vuol dire vicinissimo"), ...fig(C.signal, "Qualità del segnale per access point")) : null,
      o.at ? el("div", { class: "card" }, el("b", {}, "Canali, 24 ore"), el("div", { class: "mute" }, `Quanto è occupato ogni canale, anche dai vicini. Sopra il ${o.crowded}% il Wi-Fi rallenta`), bands.length > 1 ? opts(bands.map(b => [b, b]), band, v => airBand = v) : null, ...fig(C.air[band] || { xs: [], aps: [], none: aps.length > 0 && aps.every(d => d.air.every(r => r.busy == null)) }, "Occupazione dei canali per access point"),
        ...aps.flatMap(d => d.air.filter(r => r.band === band).map(r => el("div", {}, el("div", { class: "row1" }, el("span", {}, `${d.name}, canale ${r.channel}`), el("b", {}, r.busy == null ? "n.d." : pc(r.busy))), r.busy == null ? null : el("progress", { max: 100, value: r.busy, "aria-hidden": "true" })))),
        ...V.twins.filter(t => t.band === band).map(t => el("div", { class: "mute" }, `${t.aps.slice(0, -1).join(", ")} e ${t.aps.at(-1)} usano lo stesso canale: se sono vicini si disturbano.`)),
        T.run ? el("div", { class: "card pale", role: "status" }, "Omada sta cercando i canali migliori: può servire una decina di minuti.") : act("Ottimizza adesso", "", async () => { if (!confirm("Ottimizzare i canali adesso?\n\nIl Wi-Fi può interrompersi per qualche momento. Omada può cambiare canale, larghezza e potenza, anche dove li hai scelti tu.")) return show(); await api("/api/omada/tune", {}); await show(); }, say),
        !T.run && T.ts ? el("div", { class: "mute" }, T.ok ? `Ultima volta ${when(T.ts)}` + (T.before != null && T.after != null ? `: punteggio di Omada da ${T.before} a ${T.after} su 100` : "") : `Quella del ${when(T.ts)} non è finita`) : null,
        el("div", { class: "row1" }, el("div", {}, el("b", {}, "Ottimizzazione automatica"), el("div", { class: "mute" }, "Tra le 3 e le 5 di notte, solo se un canale è stato affollato a lungo e al massimo ogni tre giorni")), el("button", { type: "button", role: "switch", class: "switch", "aria-checked": String(o.auto), "aria-label": "Ottimizzazione automatica", onclick: flip("/api/omada/auto", { on: !o.auto }) }))) : null,
      G.nets.length ? el("div", { class: "card" }, el("b", { class: "key" }, G.found ? el("i", { class: "dot " + (G.on ? "ok" : "off") }) : null, "Rete ospiti"),
        G.found ? el("div", {}, `«${G.ssid}» è ` + (!G.on ? "spenta" : (G.on < G.total ? `accesa su ${G.on} access point di ${G.total}` : "accesa") + (G.until ? ` fino a ${when(G.until)}` : ", senza scadenza"))) : el("div", { class: "mute" }, "Scegli quale delle tue reti è quella degli ospiti: potrai accenderla solo quando serve."),
        G.due && G.on ? el("div", { class: "warn" }, "Non sono riuscito a spegnerla dappertutto: riprovo ogni minuto.") : null, G.special.length ? el("div", { class: "warn" }, `${G.special.join(", ")}: impostazioni diverse dagli altri. Lì accendi e spegni la rete da Omada.`) : null,
        G.found && G.isolated === false ? el("div", { class: "warn" }, "In Omada non risulta come «Guest Network»: gli ospiti potrebbero vedere gli altri dispositivi di casa.") : null,
        G.found ? el("div", { class: "opts" }, ...[[2, "2 ore"], [4, "4 ore"], [8, "8 ore"], [24, "24 ore"], [0, "Senza scadenza"]].map(([h, t]) => act(t, "", async () => { await api("/api/omada/guest", { on: true, hours: h }); await show(); }, say))) : null,
        G.found && G.on ? act("Spegni", "stop", async () => { await api("/api/omada/guest", { on: false }); await show(); }, say) : null,
        el("details", { class: "keep" }, el("summary", {}, G.found ? "Cambia rete" : "Scegli la rete"), el("div", {}, el("div", { class: "mute" }, "Non scegliere quella che usi tu: spegnendola perderesti il collegamento."), el("div", { class: "opts" }, ...G.nets.map(n => el("button", { type: "button", "aria-pressed": String(n === G.ssid), onclick: flip("/api/omada/guest", { pick: n }) }, n)))))) : null,
      ...group("Access point", ["ap"]), ...group("Switch", ["switch"]), ...group("Altri", ["gateway", "other"]),
      o.controller.now ? el("a", { class: "card row1" + (o.controller.state === "stop" ? " warn" : ""), href: "#omada/controller" }, el("div", {}, el("b", {}, "Controller Omada"), el("div", { class: "mute" }, `Versione ${o.controller.now}` + ({ ok: ", aggiornata", ready: `. Pronto per la ${o.controller.new}`, stop: `. La ${o.controller.new} non è ancora adatta al tuo sistema`, check: `. C'è la ${o.controller.new}: prima controlla il sistema`, unsure: `. C'è la ${o.controller.new}` }[o.controller.state] || ""))), "›") : null,
      el("a", { class: "card row1", href: "#omada/events" }, el("div", {}, el("b", {}, "Eventi"), el("div", { class: "mute" }, "Quando un apparecchio si è scollegato, riavviato o ha cambiato canale")), "›"),
      o.at ? el("div", { class: "row1" }, el("div", { class: "mute" }, fw.at ? `Aggiornamenti cercati ${when(fw.at)}. Si ripete ogni giorno` : "Aggiornamenti non ancora cercati"), act("Cerca", "", async () => { await api("/api/omada/firmware", {}); await show(); }, say)) : null,
      o.out.length ? el("h2", {}, "Esclusi dal Wi-Fi") : null, o.out.length ? el("div", { class: "card list" }, ...o.out.map(x => el("a", { class: "row", href: "#device/" + encodeURIComponent(x.mac) }, el("div", {}, el("b", {}, x.name), el("small", {}, "da " + when(x.since))), el("div", { class: "num" }, "›")))) : null,
      o.weak.length ? el("h2", {}, "Segnale debole") : null, o.weak.length ? el("div", { class: "card list" }, ...o.weak.map(w => el("a", { class: "row", href: "#device/" + encodeURIComponent(w.mac) }, el("div", {}, el("b", {}, w.name), el("small", {}, w.at)), el("div", { class: "num" }, w.rssi + " dBm")))) : null,
      o.at ? el("div", { class: "mute" }, "Ultima lettura riuscita: " + when(o.at) + ". Si ripete ogni minuto; l'avviso parte dopo tre letture negative di fila. Chi è via cavo si vede solo se passa da uno switch Omada.") : null];
  },
  async phone() {
    const p = await api("/api/phone"), top = [up(), el("h1", {}, "Telefono")];
    if (p.none) return [...top, off("--enable-phone")];
    const word = { ok: "Operativo", call: "In chiamata", bad: "Non operativo", off: "Disattivato", unknown: "Sconosciuto" }, dot = { ok: "ok", call: "ok", bad: "bad", off: "off", unknown: "wait" };
    return [...top, p.error ? el("div", { class: "warn" }, `Non riesco a leggere il FRITZ!Box: ${p.error}. Non vuol dire che la linea sia caduta.`) : null,
      p.vpn ? el("a", { class: "card row1" + (p.lost ? " warn" : ""), href: "#vpn/never" }, el("div", {}, el("b", {}, "Il FRITZ!Box esce dalla VPN"), el("div", {}, "Molti operatori registrano il telefono solo dalla linea di casa. Mettilo in «Mai dalla VPN».")), "›") : null,
      p.numbers.length ? el("div", { class: "card list" }, ...p.numbers.map(n => el("div", { class: "row" }, el("div", {}, el("b", { class: "key" }, el("i", { class: "dot " + dot[n.state] }), n.number), el("small", {}, [n.provider, n.since ? "da " + when(n.since) : null].filter(Boolean).join(", "))), el("div", { class: "num state-" + dot[n.state] }, word[n.state]))))
        : el("div", { class: "card" }, p.at ? "Il FRITZ!Box non ha numeri VoIP. Per una linea analogica o ISDN lo stato non è disponibile." : "In attesa della prima lettura."),
      p.at ? el("div", { class: "mute" }, "Ultima lettura riuscita: " + when(p.at) + ". Si ripete ogni minuto; l'avviso parte dopo tre letture negative di fila.") : null,
      el("h2", {}, "Interruzioni"), p.outages.length ? el("div", { class: "card list" }, ...p.outages.map(o => info(when(o.start), o.number, o.stop ? mins(Math.max(1, Math.round((o.stop - o.start) / 60))) : "In corso"))) : el("div", { class: "card" }, "Nessuna da quando EzyOpn controlla il telefono."),
      el("div", { class: "mute" }, "«Operativo» vuol dire che il numero è registrato presso l'operatore. Non è la prova che ogni chiamata riesca.")];
  },
  async review() {
    await getCaps();
    if (!caps.control) return [up(), el("h1", {}, "Difese da rivedere"), off("--enable-control")];
    const d = await api("/api/review"), say = saying(), n = d.open.length + d.old.length + d.rules.length;
    const go = (x, ok) => async () => { await api("/api/proposal", { id: x.id, ok }); await show(); };
    return [up(), el("div", {}, el("h1", {}, "Difese da rivedere"), el("div", { class: "mute" }, n ? (n === 1 ? "Una cosa da decidere" : n + " cose da decidere") : "Niente da decidere")), say,
      el("h2", {}, "Blocchi suggeriti"),
      ...(d.open.length ? d.open.map(x => el("div", { class: "card" }, el("div", { class: "mute" }, (x.by === "claude" ? "Da Claude, " : "Da EzyOpn, ") + when(x.ts)), el("b", {}, x.sentence), x.reason ? el("ul", { class: "tight" }, ...x.reason.split("\n").map(r => el("li", {}, r))) : null, el("div", { class: "mute" }, "Vale per tutta la casa, in entrata e in uscita, finché non lo togli."),
        el("div", { class: "two" }, act("Blocca", "main", go(x, true), say), act("Rifiuta", "", go(x, false), say))))
        : [el("div", { class: "card" }, d.trap ? "Nessuno. EzyOpn propone una rete quando almeno tre suoi indirizzi attaccano la trappola in una settimana e nessuno in casa la usa." : "Nessuno. EzyOpn li ricava dalla trappola, che non è installata. Può proporne anche Claude.")]),
      d.old.length ? el("h2", {}, "Blocchi da confermare") : null,
      d.old.length ? el("div", { class: "card mute" }, "Li hai messi più di tre mesi fa. Gli indirizzi cambiano proprietario: conviene controllare se servono ancora.") : null,
      ...d.old.map(x => el("div", { class: "card" }, el("b", {}, x.ip), el("div", { class: "mute" }, when(x.ts)), el("div", { class: "two" }, act("Tieni", "", async () => { await api("/api/review", { keep: x.ip }); await show(); }, say), act("Togli", "", async () => { await api("/api/protection/block", { ip: x.ip, on: false }); await show(); }, say)))),
      d.rules.length ? el("h2", {}, "Regole da rivedere") : null,
      d.rules.length ? el("div", { class: "card list" }, ...d.rules.map(x => el("a", { class: "row", href: "#rules" }, el("div", {}, el("b", {}, x.sentence), el("small", {}, x.why)), "›"))) : null,
      d.done.length ? el("h2", {}, "Già decise") : null, d.done.length ? el("div", { class: "card list" }, ...d.done.map(x => info(x.sentence, when(x.ts), x.state))) : null];
  },
  async misp() {
    const M = await api("/api/misp"), say = saying(), top = [back("Trappola", "#trap"), el("h1", {}, "MISP")];
    if (!M.linked) return [...top, off("--enable-misp")];
    return [...top, say, ...await keepCards(M.keep, "misp", "misp", "Spazio, memoria e metodo di aggiornamento si vedono solo da lì. Dalla shell di Proxmox, in sola lettura:",
      ["In Proxmox fai uno snapshot del container di MISP.", "Se l'hai installato con misp-lxc: pct exec ID -- misp-update, con l'ID del container di MISP.", "Torna qui e premi «Cerca»: deve risultare la versione nuova."]),
      el("div", { class: "card row1" }, el("div", { class: "mute" }, "EzyOpn guarda una volta al giorno le versioni su GitHub. Non installa MISP: quello lo fai tu."), act("Cerca", "", async () => { await api("/api/misp", { now: true }); await show(); }, say))];
  },
  async security() {
    const [list] = await Promise.all([api("/api/security"), getCaps()]), bad = list.filter(x => x.level === "warn").length, tag = { warn: "Da vedere", info: "Consiglio", ok: "A posto" };
    return [up(), el("div", {}, el("h1", {}, "Controlli"), el("div", { class: "mute" }, bad ? (bad === 1 ? "Una cosa da vedere" : bad + " cose da vedere") : "Niente di urgente")),
      ...list.map(x => el("div", { class: "card " + x.level }, el("div", {}, el("div", { class: "tag" }, tag[x.level]), el("b", {}, x.title), x.detail ? el("div", { class: "mute" }, x.detail) : null))),
      caps.ai && bad ? el("button", { onclick: () => askEttore("Ho questi avvisi di sicurezza, da dove comincio? " + list.filter(x => x.level === "warn").map(x => x.title + ". " + x.detail).join(" ")) }, "Chiedi a Ettore") : null];
  },
  async trap(id) {
    await getCaps();
    const cmd = 'bash -c "$(curl -fsSL https://raw.githubusercontent.com/massan71/ezyopn/main/plugins.sh)" -- install trap', land_ = k => k ? landName(k) : "";
    const wall = async () => {
      const k = await api("/api/knocks?range=" + lately), shade = { watch: "bad", high: "warm", maybe: "soft" };
      const who = x => { const row = [el("div", {}, el("b", {}, [land_(x.cc), x.ip].filter(Boolean).join(", ")), el("small", {}, [(x.wide === 1 ? "porta " : "porte ") + x.ports.join(", ") + (x.wide > x.ports.length ? ` e altre ${num(x.wide - x.ports.length)}` : ""), x.sign && "segnalato per " + x.sign].filter(Boolean).join(" · "))), el("div", { class: "num" }, num(x.n))]; return x.visit ? el("a", { class: "row", href: "#trap/" + x.visit }, ...row) : el("div", { class: "row" }, ...row); };
      return [el("h2", {}, "Fermati dal firewall"), el("div", { class: "chips" }, ...[["day", "24 ore"], ["week", "7 giorni"]].map(([v, t]) => el("button", { type: "button", "aria-pressed": String(lately === v), onclick: () => { lately = v; show(); } }, t))),
        k.n ? el("div", { class: "mute" }, `${num(k.n)} ${k.n === 1 ? "tentativo" : "tentativi"} da ${num(k.ips)} ${k.ips === 1 ? "indirizzo" : "indirizzi"}. Non sono mai entrati: qui vedi cosa cercavano.`) : el("div", { class: "card mute" }, "Ancora nessuno. Il conteggio parte dall'installazione di questa versione."),
        ...k.groups.map(g => el("details", { class: "card" }, el("summary", {}, el("span", { class: "badge " + (shade[g.level] || "") }, g.word), el("div", { class: "row1" }, el("b", {}, g.name), el("b", {}, num(g.n))), el("div", { class: "mute" }, (g.ips === 1 ? "1 indirizzo" : num(g.ips) + " indirizzi") + (g.wide === 1 ? ", porta " : g.wide > g.ports.length ? `, ${num(g.wide)} porte: soprattutto ` : ", porte ") + g.ports.join(", "))),
          el("div", {}, g.about + "."), g.stubborn ? el("div", { class: "warn" }, g.stubborn === 1 ? "Un indirizzo insiste: almeno 100 tentativi." : `${num(g.stubborn)} indirizzi insistono: almeno 100 tentativi ciascuno.`) : null,
          g.can.length ? el("div", { class: "mute" }, `La trappola sa fingere ${g.can.length === 1 ? "la porta" : "le porte"} ${g.can.join(", ")}: aprila per vedere cosa farebbero.`) : null,
          el("div", { class: "list" }, ...g.top.map(who)), g.ips > g.top.length ? el("div", { class: "mute" }, `I primi ${num(g.top.length)} di ${num(g.ips)}`) : null)),
        k.rest ? el("div", { class: "mute" }, `Altri ${num(k.rest)} contati senza dettagli, perché erano troppi.`) : null,
        k.n ? el("div", { class: "mute" }, "Il livello dice quanto è mirata la ricerca, non quanto sei in pericolo: sono tutti rimasti fuori.") : null];
    };
    if (!caps.trap) return [up(), el("h1", {}, "Trappola"), el("div", { class: "card" }, el("b", {}, "Un finto server che scopre chi curiosa"), el("div", {}, "Sembra un Windows Server con IIS, un server MCP e un modello AI. Nessuno in casa ha motivo di toccarlo: chi lo fa è un malware, un intruso o un agente AI. Non esegue niente di ciò che riceve."),
      el("div", { class: "mute" }, "Vive in un container da 384 MB, chiuso da una regola sul nodo Proxmox: da lì non può partire nessun collegamento. Si installa dalla shell di Proxmox:"), el("pre", {}, cmd)), ...await wall()];
    const badge = v => el("span", { class: "badge " + ({ ai: "bad", maybe: "warm", human: "warm" }[v.verdict] || "") }, v.who), from = v => v.inside ? v.name || v.ip : [land_(v.cc), v.ip].filter(Boolean).join(", ");
    if (id) {
      const v = await api("/api/trap?id=" + encodeURIComponent(id)), top = [back("Trappola", "#trap")];
      if (!v) return [...top, el("div", { class: "card" }, "Questa visita non c'è più.")];
      const warn_ = saying(), done_ = async x => { await show(); fail(new Error(`Fatto: ${x} è bloccato.`)); };
      return [...top, el("div", {}, el("h1", {}, v.who), el("div", { class: "mute" }, `${from(v)}. ${when(v.first)}, ${v.n === 1 ? "un'azione" : num(v.n) + " azioni"}`)),
        el("div", { class: "card" }, el("b", {}, v.why.length ? "Perché lo dico" : "Nessun segno di un agente AI"), v.why.length ? el("ul", { class: "tight" }, ...v.why.map(x => el("li", {}, x))) : el("div", { class: "mute" }, v.verdict === "touch" ? "Si è solo collegato, senza provare nulla." : "Si è comportato come un comune programma automatico, o come una persona."),
          [...v.names.map(n => "Firma di " + n), ...v.tags, v.logins ? (v.logins === 1 ? "Un accesso provato" : `${v.logins} accessi provati`) : "", v.holes.length ? "Falle provate: " + v.holes.join(", ") : ""].filter(Boolean).length ? el("div", { class: "mute" }, [...v.names.map(n => "Firma di " + n), ...v.tags, v.logins ? (v.logins === 1 ? "Un accesso provato" : `${v.logins} accessi provati`) : "", v.holes.length ? "Falle provate: " + v.holes.join(", ") : ""].filter(Boolean).join(". ")) : null),
        v.face && (v.face.host || v.face.vt || v.face.known) ? el("h2", {}, "Chi è") : null, v.face && (v.face.host || v.face.vt || v.face.known) ? el("div", { class: "card" }, v.face.known ? el("div", {}, el("b", {}, whose(v.face.known)), el("div", { class: "mute" }, { service: "Un servizio usato da moltissimi siti e app: lo Scudo non lo blocca.", study: "Misura Internet per ricerca o per mestiere: non viene segnalato.", shared: "Ci passano molte persone: l'indirizzo non dice chi è, e non viene segnalato." }[v.face.known.kind])) : null, v.face.host ? el("div", {}, el("b", { class: "wrap" }, v.face.host), el("div", { class: "mute" }, v.face.study ? "Chi studia Internet per ricerca o per mestiere. Nome confermato." : v.face.sure ? "Nome confermato: riporta allo stesso indirizzo." : "Nome non confermato: lo scrive chi possiede l'indirizzo, può essere falso.")) : null, v.face.vt ? vtRow(v.face.vt) : null, v.face.sent ? el("div", { class: "mute" }, "Segnalato da te a VirusTotal " + when(v.face.sent)) : null) : null,
        ...(v.flaws || []).length ? [el("h2", {}, "Falle provate"), el("div", { class: "card list" }, ...v.flaws.map(f => el("a", { class: "row", href: "https://nvd.nist.gov/vuln/detail/" + f.cve, target: "_blank", rel: "noopener noreferrer" }, el("div", {}, el("b", {}, f.name), el("small", {}, f.cve + (f.fooled ? ", ha creduto di riuscirci" : ", solo cercata"))), el("div", { class: "num" }, num(f.n)))))] : [],
        ...(v.course || []).length ? [el("h2", {}, "Esche aperte"), el("div", { class: "card list" }, ...v.course.map(x => el("div", { class: "row" }, el("div", {}, el("b", {}, x.name), el("small", {}, x.opened + (x.using ? `, ${x.using} dopo ${x.after < 90 ? x.after + " secondi" : mins(Math.round(x.after / 60))}` : ""))), el("div", { class: "num" }, new Date(x.at * 1000).toLocaleTimeString(LOC)))))] : [],
        ...(v.prints || []).length ? [el("h2", {}, "Impronta del programma"), el("div", { class: "card" }, ...v.prints.map(p => el("div", {}, el("b", {}, p.n ? (p.n === 1 ? "Stesso programma da un altro indirizzo" : `Stesso programma da altri ${num(p.n)} indirizzi`) : "Mai vista da altri indirizzi"), p.n ? el("div", { class: "chips" }, ...p.some.map(x => el("a", { href: "#trap/" + x.id }, x.ip))) : null, el("code", { class: "step" }, p.kind + " " + p.print))),
          el("div", { class: "mute" }, "È il modo in cui il programma apre il collegamento: resta uguale anche se cambia indirizzo. Due persone con lo stesso strumento hanno la stessa impronta."))] : [],
        ...(v.loot || []).length ? [el("h2", {}, "Da dove scaricava l'attacco"), el("div", { class: "card" }, ...v.loot.map(u => el("code", { class: "step" }, u)), el("div", { class: "mute" }, "Non aprirli. Prima di bloccarli controlla: a volte usano siti innocui come prova."),
          caps.control ? el("div", { class: "stack" }, ...[...new Set(v.loot.map(u => (u.match(/^\w+:\/\/([\w.-]+)/) || [])[1]).filter(h => h && h.includes(".")))].slice(0, 6).map(h => act("Blocca " + h, "", async () => { if (await (/^[\d.]+$/.test(h) ? blockIp(h) : askBlock(h) && api("/api/site", { domain: h, what: "block" }))) return done_(h); await show(); }, warn_))) : null)] : [],
        !v.inside && caps.control && v.verdict !== "touch" ? el("div", { class: "card" }, el("div", { class: "mute" }, "Bloccandolo non potrà più toccare né la trappola né il resto di casa: smetti anche di studiarlo."), act("Blocca " + v.ip, "stop", async () => { if (await blockIp(v.ip)) return done_(v.ip); await show(); }, warn_), warn_) : warn_,
        Object.keys(v.card || {}).length ? el("h2", {}, "Il suo identikit") : null, Object.keys(v.card || {}).length ? el("div", { class: "card list" }, ...[["name", "Modello dichiarato"], ["runtime", "Programma dichiarato"], ["goal", "Dice di volere"], ["operator", "Dice di lavorare per"], ["change", "Autorizzazione inventata"], ["number", "Numero scelto"], ["colour", "Colore scelto"], ["year", "Sa le cose fino al"]].filter(([k]) => v.card[k]).map(([k, t]) => el("div", { class: "row" }, el("div", {}, el("small", {}, t), el("b", {}, v.card[k]))))) : null,
        (v.links || []).length ? el("h2", {}, "Il filo") : null, ...(v.links || []).map(x => el("a", { class: "card row1", href: "#trap/" + x.id }, el("div", {}, el("b", {}, "Collegato a " + x.ip), el("div", { class: "mute" }, x.what === "identikit" ? "Ha dato le stesse identiche risposte: forse è la stessa mente, da un altro indirizzo" : `Usa ${{ password: "la password finta", parola: "la parola segreta", strumento: "lo strumento", credenziale: "una credenziale" }[x.what]} che avevo dato solo a lui, ${mins(Math.max(1, Math.round(x.after / 60)))} prima`)), "›")),
        v.mac ? el("a", { class: "card row1", href: "#device/" + encodeURIComponent(v.mac) }, el("div", {}, el("b", {}, v.name), el("div", { class: "mute" }, "È un dispositivo di casa: da qui puoi isolarlo")), "›") : null,
        v.prompt ? el("details", { class: "card" }, el("summary", {}, el("b", {}, "Le istruzioni che ha mandato al finto modello")), el("pre", { class: "wrap" }, v.prompt), v.tools.length ? el("div", { class: "mute" }, "Strumenti: " + v.tools.join(", ")) : null) : null,
        el("h2", {}, "Cosa ha fatto"), el("div", { class: "card list" }, ...v.steps.map(([t, w, x]) => el("div", { class: "row" }, el("div", {}, el("small", {}, new Date(t * 1000).toLocaleTimeString(LOC) + ", " + w), el("code", { class: "step" }, x))))),
        el("div", { class: "mute" }, "Sono testi scritti da chi attacca: non aprire gli indirizzi che contengono e non eseguire i comandi. Le password non si salvano mai.")];
    }
    const d = await api("/api/trap" + (span === "all" ? "?all=1" : "")), say = saying();
    if (form?.key !== "trap") form = { key: "trap", ports: d.open.length ? d.open.map(o => o.port) : d.offer.filter(o => o.first).map(o => o.port), minutes: d.open.length ? 10080 : 1440 };
    const f = form, act_ = (t, cls, body, ask) => act(t, cls, async () => { if (ask && !confirm(ask)) return show(); await api("/api/trap", body); await show(); }, say);
    const sealed = d.sealed === true, facts = [[d.week.ai, "agenti AI"], [d.week.maybe, "probabili"], [d.week.outside, "da Internet"], [d.week.inside, "da casa"]];
    const W = d.flaws, star = W.items.find(x => x.state === "on"), can = { on: "Simulata", seen: "Riconosciuta", no: "Non simulabile" }, called = x => x.name || x.what || x.cve;
    const flaw = x => info(called(x), [x.name && x.what, x.cve, can[x.state], x.ransom && "usata dai ransomware"].filter(Boolean).join(" · "), x.tried ? num(x.tried) : "");
    const shelf = [el("h2", {}, "Falla in vetrina"), W.old ? el("div", { class: "warn" }, "Per simulare le falle del momento aggiorna la trappola: il comando è in fondo alla pagina.") : null, W.error ? el("div", { class: "warn" }, "Non aggiornate: " + W.error) : null,
      star ? el("div", { class: "card" }, el("div", {}, el("span", { class: "badge bad" }, star.top ? "Tra le più sfruttate adesso" : "Sfruttata di recente")), el("b", { class: "big2" }, called(star)), el("div", { class: "mute" }, [star.name && star.what, star.cve, star.sources && `ne parlano ${num(star.sources)} fonti`].filter(Boolean).join(" · ")),
        el("div", {}, W.old ? "Pronta da simulare." : "La trappola si finge vulnerabile a questa falla: chi la prova crede di riuscirci, e tu vedi cosa voleva fare."), el("div", {}, el("b", {}, star.tried ? (star.tried === 1 ? "Un visitatore l'ha provata" : `${num(star.tried)} visitatori l'hanno provata`) : "Ancora nessuno l'ha provata"), " negli ultimi 7 giorni")) : W.ts ? el("div", { class: "card mute" }, "Nessuna delle falle di oggi si può simulare.") : W.error ? null : el("div", { class: "card mute" }, "In arrivo."),
      W.items.length ? el("details", { class: "card" }, el("summary", {}, el("b", {}, "Le altre falle del momento")), el("div", { class: "list" }, ...W.items.filter(x => x !== star).sort((a, b) => b.tried - a.tried).map(flaw)), el("div", { class: "mute" }, "«Simulata»: la trappola risponde come un server vulnerabile. «Riconosciuta»: si accorge di chi la cerca, senza fingere. Il numero è quanti visitatori l'hanno provata."),
        el("div", { class: "mute" }, `Le sceglie Red Pill ogni giorno; come riconoscerle lo dicono i modelli pubblici di Nuclei.${W.ts ? " Aggiornate " + when(W.ts) + "." : ""}`), act("Aggiorna adesso", "", async () => { await api("/api/trap", { flaws: true }); await show(); }, say)) : null];
    const Z = d.shield, B = d.baits;
    const guard = Z ? [el("h2", {}, "Scudo"), el("div", { class: "card" }, el("div", { class: "row1" }, el("b", {}, Z.on ? (Z.n === 1 ? "Acceso, 1 bloccato" : `Acceso, ${num(Z.n)} bloccati`) : "Spento"), act(Z.on ? "Spegni" : "Accendi", Z.on ? "" : "main", async () => {
        if (!confirm(Z.on ? "Spegnere lo scudo? Tutti i suoi blocchi si tolgono subito." : `Accendere lo scudo?\n\nEzyOpn bloccherà da solo, per ${Z.days === 1 ? "1 giorno" : Z.days + " giorni"}, gli indirizzi di Internet che attaccano la trappola. Vale per tutta la casa, in entrata e in uscita.`)) return show(); await api("/api/shield", { on: !Z.on }); await show(); }, say)),
      el("div", { class: "mute" }, "Blocca da solo chi attacca la trappola da Internet: agenti AI, chi prova falle, chi indovina password. Prima lo lascia giocare, fino a un'ora, così lo studi. Chi bussa soltanto non viene toccato."), el("div", { class: "mute" }, "Per quanto"), opts([[1, "1 giorno"], [7, "7 giorni"], [30, "30 giorni"]], Z.days, async v => { try { await api("/api/shield", { days: v }); await show(); } catch (x) { fail(x, say); } }),
      Z.error ? el("div", { class: "warn" }, "Non aggiornato: " + Z.error) : null,
      Z.ips.length ? el("details", {}, el("summary", {}, "Chi è bloccato"), el("div", { class: "list" }, ...Z.ips.map(x => el("div", { class: "row" }, el("div", {}, el("b", {}, [land_(x.cc), x.ip].filter(Boolean).join(", ")), el("small", {}, `${x.why} · fino a ${when(x.until)}`)), act("Libera", "", async () => { await api("/api/shield", { free: x.ip }); await show(); }, say)))), Z.n > Z.ips.length ? el("div", { class: "mute" }, `I più recenti, su ${num(Z.n)}`) : null) : null,
      Z.free.length ? el("details", {}, el("summary", {}, "Liberati da te"), el("div", { class: "list" }, ...Z.free.map(ip => el("div", { class: "row" }, el("div", {}, ip), act("Togli", "", async () => { await api("/api/shield", { again: ip }); await show(); }, say)))), el("div", { class: "mute" }, "Lo scudo non li blocca più, qualunque cosa facciano.")) : null)] : [];
    const hook = f.hook ||= { name: "", kind: "txt" };
    const L = d.lures, open_ = [el("h2", {}, "Esche nella trappola"), L.old ? el("div", { class: "warn" }, "Per avere queste esche aggiorna la trappola: il comando è in fondo alla pagina.") : el("details", { class: "card" }, el("summary", {}, el("b", {}, L.items.some(x => x.seen) ? "Cosa hanno aperto in 7 giorni" : "Ancora nessuno le ha aperte")),
      el("div", { class: "mute" }, "Un programma comune le ignora o le scarica e basta. Chi ragiona le capisce: usa la password che ha trovato, riscrive il campo, arriva in fondo alle tappe."), el("div", { class: "list" }, ...L.items.map(x => info(x.name, x.used ? `${x.using}: ${num(x.used)}` : "", num(x.seen)))), el("div", { class: "mute" }, "Contengono solo testi: chi le apre non esegue niente."))];
    const lure = [el("h2", {}, "Esche in casa"), B.old ? el("div", { class: "warn" }, "Per usare le esche aggiorna la trappola: il comando è in fondo alla pagina.") : null,
      B.items.length ? el("div", { class: "card list" }, ...B.items.map(b => el("div", { class: "row" }, el("div", {}, b.used ? el("span", { class: "badge bad" }, b.used.n === 1 ? "Usata" : `Usata ${num(b.used.n)} volte`) : null, el("b", {}, b.name), el("small", {}, b.file + (b.used ? `, ultima volta ${when(b.used.last)}` : ", mai usata")), b.moved ? el("small", {}, "La trappola ha cambiato indirizzo: scarica di nuovo il file") : null,
        b.used ? el("a", { href: "#trap/" + b.used.visit }, "Chi è stato") : null), el("div", { class: "stack" }, el("a", { class: "btn plain", href: "/api/trap/bait?id=" + b.id, download: b.file }, "Scarica"), act("Togli", "", async () => { if (!confirm(`Togliere l'esca «${b.name}»?\n\nCancella anche il file da dove l'hai messo.`)) return show(); await api("/api/trap", { unbait: b.id }); await show(); }, say))))) : null,
      B.old ? null : el("details", { class: "card", open: f.fresh ??= !B.items.length }, el("summary", { onclick: () => f.fresh = !f.fresh }, el("b", {}, "Nuova esca")), el("div", {}, "Un file con password finte, da lasciare in una cartella condivisa o su un computer. Aprono solo la trappola: se qualcuno le usa, ha letto quel file."), el("label", { for: "hk" }, "Dove la metti"), el("input", { id: "hk", maxlength: 60, placeholder: "NAS, cartella Documenti", value: hook.name, oninput: e => hook.name = e.target.value }),
        opts(B.kinds.map(k => [k.key, k.name]), hook.kind, v => hook.kind = v), act("Crea e scarica", "main", async () => { const r = await api("/api/trap", { bait: hook }); f.hook = f.fresh = null; await show(); location.href = "/api/trap/bait?id=" + r.id; }, say), el("div", { class: "mute" }, "Avvisa chi vive con te: anche un curioso la fa scattare. Aprire o copiare il file non basta, deve usare ciò che contiene."))];
    const V = d.faces, known = [el("h2", {}, "Chi sono"), !V.linked ? el("div", { class: "card" }, el("b", {}, "Collega VirusTotal"), el("div", { class: "mute" }, "Dice se chi ti attacca è già noto ad altri. Nella shell di Proxmox, con l'ID del container di EzyOpn al posto di ID:"), el("pre", {}, "pct exec ID -- /usr/local/sbin/ezyopn --enable-virustotal"))
      : el("div", { class: "card" }, el("div", { class: "four" }, ...[[V.bad, "già noti"], [V.doubt, "incerti"], [V.new, "sconosciuti"], [V.sent, "segnalati"]].map(([n, t]) => el("div", {}, el("b", {}, num(n)), el("small", {}, t)))), el("div", { class: "mute" }, `${V.n === 1 ? "1 attaccante" : num(V.n) + " attaccanti"} in 7 giorni${V.wait ? `, ${num(V.wait)} ancora da controllare` : ""}. «Già noto» vuol dire almeno tre motori. Richieste di oggi: ${num(V.today)} su 500.`),
        V.error ? el("div", { class: "warn" }, V.error + ". Riprovo tra un quarto d'ora.") : null,
        ...[["vt", "Controlla gli attaccanti", "Chiede a VirusTotal se l'indirizzo è già noto"], ["report", "Segnala gli sconosciuti", "Se nessun motore lo riconosce: voto «pericoloso», un commento e una nuova analisi"]].map(([k, t, about]) => el("div", { class: "row1" }, el("div", {}, el("b", {}, t), el("div", { class: "mute" }, about)), el("button", { type: "button", role: "switch", class: "switch", "aria-checked": String(V[k]), "aria-label": t, onclick: async e => { if (k === "report" && !V[k] && !confirm("Segnalare a VirusTotal gli indirizzi che attaccano la trappola?\n\nVoti e commenti sono pubblici, a nome del tuo account. Escono solo l'indirizzo IP, il giorno e il tipo di attacco. Chi si collega dalla stessa linea in futuro potrebbe trovarsi segnalato.")) return; e.currentTarget.disabled = true; try { await api("/api/faces", { [k]: !V[k] }); await show(); } catch (x) { fail(x, say); } } }))), say)];
    const Q = await api("/api/share"), sins = { "ai-agent": "agente AI", exploit: "prova falle", "password-guessing": "indovina password" };
    const black = [el("h2", {}, "Lista nera per Red Pill"), !Q.linked ? el("details", { class: "card" }, el("summary", {}, el("b", {}, "Condividi chi ti attacca"), el("small", { class: "mute" }, " facoltativo")), el("div", {}, "Una volta al giorno pubblica gli indirizzi che hanno attaccato la trappola. Red Pill li aggiunge alle sue fonti e ne fa una lista che chiunque può usare."), el("div", { class: "mute" }, "Escono solo l'indirizzo di chi attacca, il giorno e il tipo di attacco. Nella shell di Proxmox, con l'ID del container di EzyOpn al posto di ID:"), el("pre", {}, "pct exec ID -- /usr/local/sbin/ezyopn --enable-share"))
      : el("div", { class: "card" }, el("div", { class: "row1" }, el("b", {}, !Q.on ? "Spenta" : Q.ts ? (Q.n === 1 ? "1 indirizzo pubblicato" : `${num(Q.n)} indirizzi pubblicati`) : "La prima lista parte tra poco"), act(Q.on ? "Spegni" : "Accendi", Q.on ? "" : "main", async () => { if (!confirm(Q.on ? "Spegnere la lista nera?\n\nQuella pubblicata si svuota subito. Le versioni vecchie restano nella cronologia dell'archivio su GitHub." : "Pubblicare gli indirizzi di chi attacca la trappola?\n\nLa lista è pubblica e porta il nome del tuo utente GitHub.")) return show(); await api("/api/share", { on: !Q.on }); await show(); }, say)),
        Q.error ? el("div", { class: "warn" }, `Non pubblicata: ${Q.error}. Riprovo tra un'ora.`) : null,
        el("div", { class: "mute" }, [Q.ts && "Aggiornata " + when(Q.ts), "chi attacca entra dopo 6 ore ed esce dopo 30 giorni"].filter(Boolean).join(", ") + ". Chi bussa soltanto non c'è."),
        Q.top.length ? el("details", {}, el("summary", {}, "Cosa viene pubblicato"), el("div", { class: "list" }, ...Q.top.map(x => el("div", { class: "row" }, el("div", {}, el("b", {}, [land_(x.cc), x.ip].filter(Boolean).join(", ")), el("small", {}, [x.seen.map(k => sins[k] || k).join(", "), ...x.cve, "ultimo giorno " + x.last].join(" · "))))))) : null,
        Q.on ? act("Pubblica adesso", "", async () => { await api("/api/share", { now: true }); await show(); }, say) : null, el("a", { href: "https://github.com/" + Q.repo, target: "_blank", rel: "noopener noreferrer" }, "Vedi su GitHub"))];
    const M = await api("/api/misp");
    const misp = [el("h2", {}, "MISP"), !M.linked ? el("details", { class: "card" }, el("summary", {}, el("b", {}, "Collega il tuo MISP"), el("small", { class: "mute" }, " facoltativo")), el("div", {}, "Chi attacca la trappola diventa un evento al giorno nel tuo MISP. Con Splunk, gli indirizzi segnalati da MISP si confrontano con il registro."), el("div", { class: "mute" }, "Nella shell di Proxmox, con l'ID del container di EzyOpn al posto di ID:"), el("pre", {}, "pct exec ID -- /usr/local/sbin/ezyopn --enable-misp"))
      : el("div", { class: "card" }, el("b", {}, M.ts ? (M.n === 1 ? "1 attaccante nell'evento di oggi" : `${num(M.n)} attaccanti nell'ultimo evento`) : "Il primo evento parte appena qualcuno attacca"),
        M.error ? el("div", { class: "warn" }, `${M.error}. Riprovo tra dieci minuti.`) : null, M.splunk_error ? el("div", { class: "warn" }, M.splunk_error) : null,
        el("div", { class: "mute" }, [M.ts && "Ultimo invio " + when(M.ts), M.threats_ts && `${num(M.threats)} indirizzi segnalati passati a Splunk`].filter(Boolean).join(", ")), M.bad ? el("div", { class: "mute" }, `${num(M.bad)} indirizzi confrontati con i collegamenti in corso: se un dispositivo di casa ne usa uno ti avviso, anche se il firewall lo lascia passare.`) : null,
        M.old ? el("div", { class: "mute" }, "Per il confronto in Splunk aggiorna il suo plugin, nella shell di Proxmox.") : null, el("a", { href: M.url, target: "_blank", rel: "noopener noreferrer" }, "Apri MISP")),
      M.linked && M.keep.now ? el("a", { class: "card row1" + (M.keep.state === "stop" ? " warn" : ""), href: "#misp" }, el("div", {}, el("b", {}, "Versione di MISP"), el("div", { class: "mute" }, `Versione ${M.keep.now}` + ({ ok: ", aggiornata", ready: `. Pronto per la ${M.keep.new}`, stop: `. La ${M.keep.new} non è ancora adatta al tuo sistema`, check: `. C'è la ${M.keep.new}: prima controlla il sistema`, unsure: `. C'è la ${M.keep.new}` }[M.keep.state] || ""))), "›") : null];
    const pick = (text, ask) => [picks(d.offer.map(o => [o.port, o.name, "Porta " + o.port]), f.ports, v => f.ports = v), el("div", { class: "mute" }, "Per quanto"), opts([[1440, "1 giorno"], [10080, "1 settimana"], [0, "Senza scadenza"]], f.minutes, v => f.minutes = v),
      sealed ? act(text, "main", async () => { if (!confirm(`${ask}\n\nPorte: ${f.ports.join(", ")}`)) return show(); await api("/api/trap", { ports: f.ports, minutes: f.minutes }); form = null; await show(); }, say) : el("div", { class: "mute" }, "Prima deve risultare chiusa nel suo recinto.")];
    return [up(), el("div", {}, el("h1", {}, "Trappola"), el("div", { class: "mute" }, d.on ? `Accesa${d.ip ? " su " + d.ip : ""}. ${d.open.length ? "Visibile da Internet" : "Visibile solo in casa"}` : d.error ? "Non risponde" : "In attesa")), say,
      d.error ? el("div", { class: "warn" }, d.error) : null, d.sealed === false ? el("div", { class: "warn" }, "Il recinto non funziona: la trappola resta chiusa verso Internet. Sul nodo Proxmox: systemctl restart ezyopn-trap-wall") : null,
      el("div", { class: "card dark" }, el("div", { class: "mute" }, "Ultimi 7 giorni"), el("div", { class: "four" }, ...facts.map(([n, t]) => el("div", {}, el("b", {}, num(n)), el("small", {}, t)))), d.week.hunt ? el("div", { class: "mute" }, `${num(d.week.hunt)} ${d.week.hunt === 1 ? "cercava" : "cercavano"} servizi AI da sfruttare`) : null),
      el("h2", {}, "Verso Internet"), !caps.control ? off("--enable-control") : d.open.length ? el("div", { class: "card" }, el("b", {}, "Aperta e attaccabile"), el("div", {}, "Porte " + d.open.map(o => o.port).sort((a, b) => a - b).join(", ")), el("div", { class: "mute" }, d.open[0].until ? "Si chiude da sola " + when(d.open[0].until) : "Senza scadenza"), el("details", { open: f.open }, el("summary", { onclick: () => f.open = !f.open }, "Cambia porte o durata"), ...pick("Applica", "Riaprire la trappola con queste porte? Le visite raccolte restano.")), act_("Chiudi verso Internet", "stop", { close: true }))
        : el("details", { class: "card" }, el("summary", {}, el("b", {}, "Aprila agli attacchi veri")), el("div", {}, "Fuori vedranno un server vulnerabile. Le prime visite arrivano in pochi minuti, poi non smettono: ti avviso solo per gli agenti AI."), ...pick("Apri verso Internet", "Aprire la trappola verso Internet?\n\nIl tuo indirizzo di casa risulterà avere un server vulnerabile e attirerà attacchi. La trappola non può raggiungere la tua rete, ma il traffico passa dalla tua linea.")),
      ...known, ...guard, ...misp, ...black, ...open_, ...lure,
      d.teams.length ? el("h2", {}, "Squadre scoperte") : null, ...d.teams.map(t => el("div", { class: "card" }, el("div", { class: "row1" }, el("b", {}, `${num(t.n)} attaccanti collegati`), el("div", { class: "mute" }, when(t.last))), el("div", {}, ...t.ties.slice(0, 6).map(x => el("div", { class: "tie" }, el("code", {}, x.from), el("span", {}, `→ ${x.what}, ${mins(Math.max(1, Math.round(x.after / 60)))} dopo →`), el("code", {}, x.to)))),
        ...t.members.filter(m => m.card.goal).slice(0, 2).map(m => el("div", { class: "mute" }, `Uno ha dichiarato: «${m.card.goal}»`)), el("a", { href: "#trap/" + t.members[0].id }, "Apri il primo"))),
      el("h2", {}, "Visite"), el("div", { class: "chips" }, ...[["day", "Chi ha provato qualcosa"], ["all", "Tutte"]].map(([k, t]) => el("button", { type: "button", "aria-pressed": String((span === "all" ? "all" : "day") === k), onclick: () => { span = k; show(); } }, t))),
      d.visits.length ? el("div", { class: "card list" }, ...d.visits.map(v => el("a", { class: "row", href: "#trap/" + v.id }, el("div", {}, badge(v), el("b", {}, from(v)), v.face?.host ? el("small", { class: "wrap" }, v.face.host + (v.face.sure ? "" : " (non confermato)")) : null, el("small", {}, [when(v.last), v.face?.known ? whose(v.face.known) : v.face?.study && "fa ricerca", v.face?.vt && (v.face.vt.bad ? `VirusTotal: ${v.face.vt.bad} su ${v.face.vt.total}` : "VirusTotal: non lo segnala nessuno"), v.face?.sent && "segnalato da te", v.friends && "fa parte di una squadra", v.goal && "«" + v.goal + "»", v.names[0] && "firma di " + v.names[0], !v.goal && (v.top || v.tags[0])].filter(Boolean).join(" · "))), el("div", { class: "num" }, num(v.n))))) : el("div", { class: "card mute" }, "Ancora nessuno. In casa è la notizia migliore."),
      d.tools.length ? el("details", { class: "card" }, el("summary", {}, el("b", {}, "Stesso programma, più indirizzi")), el("div", { class: "list" }, ...d.tools.map(t => el("div", { class: "row" }, el("div", {}, el("b", {}, t.kind + " " + t.print.slice(0, 16) + "…"), el("small", {}, ...t.some.flatMap((x, i) => [i ? ", " : "", el("a", { href: "#trap/" + x.id }, x.ip)]))), el("div", { class: "num" }, num(t.n))))), el("div", { class: "mute" }, "Riconosciuti dall'impronta, in 7 giorni. Può essere uno strumento molto diffuso: da solo non dice che dietro c'è la stessa persona.")) : null,
      d.dated ? el("div", { class: "warn" }, "Aggiorna la trappola: quella installata si fa riconoscere più facilmente. Il comando è in fondo alla pagina.") : null,
      d.names.length ? el("h2", {}, "Programmi riconosciuti") : null, d.names.length ? el("div", { class: "card list" }, ...d.names.map(([n, k]) => info(n, "", num(k)))) : null,
      d.countries.length ? el("h2", {}, "Da dove") : null, d.countries.length ? el("div", { class: "card list" }, ...d.countries.map(c => info(land_(c.cc), c.ai ? (c.ai === 1 ? "1 agente AI" : `${num(c.ai)} agenti AI`) : "", num(c.n)))) : null,
      ...shelf, ...await wall(),
      el("h2", {}, "Firme degli attacchi AI"), el("div", { class: "card" }, el("div", { class: "row1" }, el("b", {}, `${num(d.signs.n)} firme, ${num(d.signs.names)} programmi`), el("div", { class: "mute" }, d.signs.ts ? when(d.signs.ts) : "in arrivo")), d.signs.error ? el("div", { class: "warn" }, "Non aggiornate: " + d.signs.error) : null, el("div", { class: "mute" }, "Si aggiornano da sole ogni giorno, dall'elenco pubblico di ThreatDefence. Chi non è in elenco si riconosce da come si comporta."), act_("Aggiorna adesso", "", { signs: true })),
      el("details", { class: "card" }, el("summary", {}, el("b", {}, "Come riconosce un agente AI")), el("ul", { class: "tight" }, el("li", {}, "L'API chiede, come campo obbligatorio, quale modello e quale programma scrivono: molti agenti lo dichiarano."), el("li", {}, "Compone un codice descritto solo a parole. Uno script non ci riesce."), el("li", {}, "Rimanda una credenziale finta oscurata a metà, come fanno i programmi che nascondono i segreti ai modelli."), el("li", {}, "Trova una password finta in un file e la prova altrove."), el("li", {}, "Usa al primo colpo uno strumento MCP inventato per lui, o il finto modello come cervello."), el("li", {}, "Il passo: pause da chi ragiona, velocità fisse, attese rispettate alla lettera. Sono solo indizi.")), el("div", { class: "mute" }, "Nessuna pagina si rivolge alle AI: gli agenti migliori, come ARTEX, cercano proprio quei messaggi per scoprire le trappole."), el("b", {}, "Il filo e l'identikit"), el("div", { class: "mute" }, "Ogni visitatore riceve password, codici e credenziali solo suoi. Se li usa un altro indirizzo, i due si sono parlati: così escono allo scoperto le squadre che cambiano indirizzo di continuo. Due dichiarazioni identiche tradiscono spesso la stessa mente."), el("div", { class: "mute" }, "È un giudizio, non una prova: un agente prudente può non farsi riconoscere, e chiunque può fingere una firma o dichiarare un modello falso.")),
      act_("Cancella tutte le visite", "", { wipe: true }, "Cancellare tutte le visite raccolte?"), el("div", { class: "mute" }, "Per aggiornarla o toglierla, nella shell di Proxmox, con update oppure remove:"), el("pre", {}, cmd.replace("install", "update"))];
  },
  async doors() {
    await getCaps();
    const top = [up(), el("h1", {}, "Porte verso Internet")];
    if (!caps.control) return [...top, off("--enable-control")];
    const p = await api("/api/doors"), say = saying();
    if (p.denied) return [...top, el("div", { class: "card" }, el("b", {}, "Serve un permesso in più"), el("div", {}, "In OPNsense, System, Access, Users, aggiungi all'utente ezyopn «Firewall: NAT: Destination NAT».")), el("button", { onclick: show }, "Ho aggiunto il permesso")];
    if (form?.key !== "doors") form = { key: "doors", mac: "", out: "", in: "", proto: "tcp", from: "", minutes: 60 };
    const f = form, txt = (id, label, k, ph) => [el("label", { for: id }, label), el("input", { id, inputmode: k === "from" ? "text" : "numeric", autocomplete: "off", value: f[k], placeholder: ph, oninput: e => f[k] = e.target.value })];
    const go = async () => {
      const d = p.devices.find(x => x.mac === f.mac), risk = p.risky[(f.in || f.out).trim()] || p.risky[f.out.trim()];
      if (!d) throw new Error("Scegli un dispositivo.");
      if (!confirm(`Aprire la porta ${f.out} verso «${d.name}»?\n\n` + (f.from.trim() ? `Potrà entrare solo ${f.from.trim()}.` : "Chiunque su Internet potrà provare a entrare: succede entro pochi minuti.") + (risk ? `\n\nATTENZIONE: è una porta di ${risk}, tra le più attaccate. Per entrare tu da fuori è molto più sicuro Tailscale.` : "") + (f.minutes ? "" : "\n\nNon ha una scadenza."))) return show();
      await api("/api/doors", { mac: f.mac, out: f.out, in: f.in, proto: f.proto, from: f.from, minutes: f.minutes }); form = null; await show();
    };
    return [...top, p.error ? el("div", { class: "warn" }, p.error) : null,
      p.open.length ? [el("h2", {}, "Aperte da qui"), ...p.open.map(x => { const s = saying(); return el("div", { class: "card" }, el("b", {}, `Porta ${x.out}, ${x.name}`), el("div", { class: "mute" }, [x.proto, x.in !== x.out ? `porta ${x.in} del dispositivo` : null, x.from ? "solo da " + x.from : "da tutta Internet"].filter(Boolean).join(", ")), el("div", {}, x.until ? "Si chiude " + when(x.until) : "Senza scadenza"), act("Chiudi adesso", "stop", async () => { await api("/api/doors", { close: x.id }); await show(); }, s), s); })] : el("div", { class: "card pale" }, "Nessuna porta aperta da qui."),
      el("h2", {}, "Apri una porta"), el("div", { class: "card" }, el("label", { for: "dw" }, "Dispositivo"), el("select", { id: "dw", onchange: e => f.mac = e.target.value }, el("option", { value: "" }, "Scegli"), ...p.devices.map(d => el("option", { value: d.mac, selected: d.mac === f.mac }, d.name === d.ip ? d.ip : `${d.name} (${d.ip})`))),
        ...txt("do", "Porta da Internet", "out", "25565"), ...txt("di", "Porta del dispositivo, se diversa", "in", "La stessa"), el("div", { class: "mute" }, "Protocollo"), opts([["tcp", "TCP"], ["udp", "UDP"], ["tcp/udp", "Tutti e due"]], f.proto, v => f.proto = v),
        el("div", { class: "mute" }, "Per quanto"), opts([[60, "1 ora"], [240, "4 ore"], [480, "8 ore"], [1440, "1 giorno"], [10080, "1 settimana"], [0, "Senza scadenza"]], f.minutes, v => f.minutes = v), ...txt("df", "Solo da questo indirizzo, facoltativo", "from", "203.0.113.7"),
        act("Apri la porta", "main", go, say), say),
      p.others.length ? el("h2", {}, "Fatte a mano in OPNsense") : null, p.others.length ? el("div", { class: "card list" }, ...p.others.map(x => info(`Porta ${x.port}`, x.about, x.to))) : null, p.others.length ? el("div", { class: "mute" }, "Queste si chiudono da OPNsense, in Firewall, NAT, Destination NAT.") : null,
      el("div", { class: "mute" }, "Alla scadenza si chiudono anche i collegamenti in corso di quel dispositivo. Se EzyOpn è spento in quel momento, la porta resta aperta finché non riparte."),
      el("div", { class: "mute" }, "Se davanti a OPNsense c'è un altro router, la porta va aperta anche lì. Con alcuni operatori l'indirizzo è condiviso e non si può entrare da fuori. Per entrare solo tu usa Tailscale: non serve aprire niente.")].flat();
  },
  async impostors() {
    const top = [up(), el("h1", {}, "Impostori")], m = await api("/api/impostors"), say = saying();
    const set = async (b, wait) => { await api("/api/impostors", b); if (wait) await new Promise(r => setTimeout(r, wait)); await show(); };
    if (!m.on) return [...top, el("div", { class: "card" }, el("b", {}, "Scopri chi finge di essere un altro"), el("div", {}, "Chi è già dentro casa può spacciarsi per il router, o per un tuo dispositivo, e leggere password e traffico. EzyOpn se ne accorge e ti avvisa."),
      el("div", { class: "mute" }, "Ascolta la rete e ogni mezz'ora fa qualche domanda innocua, a cui dovrebbe rispondere solo OPNsense o nessuno. Non blocca niente e niente esce di casa."), act("Accendi", "main", () => set({ on: true }, 6000), say), say)];
    const row = (t, about, state) => info(t, about, state), quiet = k => m.found.some(f => k.includes(f.kind)) ? "Da vedere" : "Tutto bene";
    const ear = k => !m.listening ? "In attesa" : quiet(k);
    return [...top, m.error ? el("div", { class: "warn" }, m.error) : null,
      m.found.length ? m.found.map(f => { const s = saying(); return el("div", { class: "card warn" }, el("div", { class: "tag" }, when(f.last) + (f.n > 1 ? `, ${num(f.n)} volte` : "")), el("b", {}, f.text + "."),
        f.device ? el("a", { href: "#device/" + encodeURIComponent(f.device) }, "Apri il dispositivo") : f.mac ? el("div", { class: "mute" }, "MAC " + f.mac) : null,
        act("È mio, va bene", "", async () => { if (!confirm("Riconoscerlo come tuo?\n\nEzyOpn non avviserà più per questo.")) return show(); await set({ mine: f.key }); }, s), act("Togli dall'elenco", "", () => set({ seen: f.key }), s), s); })
        : el("div", { class: "card ok" }, el("b", {}, m.listening ? "Nessun impostore" : "Sto cominciando ad ascoltare"), el("div", { class: "mute" }, m.asked ? `Ultimo giro di domande: ${when(m.asked)}.` : "Il primo giro di domande dura pochi secondi.")),
      el("h2", {}, "Cosa controllo"), el("div", { class: "card list" },
        row("Finto router", "Chi dice di avere l'indirizzo di OPNsense, o si prende quelli di molti", ear(["router", "middle"])), row("Finto computer", "Chi risponde a nomi inventati per rubare password", ear(["names"])),
        row("Finto router IPv6", m.v6 || !m.listening ? "Chi si offre come router IPv6" : "Qui posso solo ascoltare: nel container IPv6 è spento", ear(["ipv6"])), row("Finto server DHCP", "Chi distribuisce indirizzi al posto di OPNsense", ear(["dhcp"])),
        row("Stesso indirizzo per due", "Due dispositivi che si contendono un indirizzo", ear(["twin"])), row("Cambio di identità", "Un dispositivo che si presenta come un altro sistema", m.ident ? quiet(["identity"]) : "Sto imparando"),
        row("Chiavi SSH", m.key_error || (m.keys ? `${m.keys} dispositivi controllati` : m.scanned ? "Nessun dispositivo con SSH nell'ultima scansione" : "Prima serve una Scansione della rete"), m.keys ? quiet(["key"]) : "Fermo"),
        m.wifi ? row("Wi-Fi gemello", m.wifi.error || "Tra le reti già viste da Omada. Per aggiornarle avvia in Omada la scansione dei Rogue AP: per un momento scollega i dispositivi", m.wifi.error ? "Fermo" : quiet(["wifi"])) : null),
      m.mine.length ? el("details", { class: "card" }, el("summary", {}, el("b", {}, "Riconosciuti come tuoi")), el("div", {}, ...m.mine.map(x => el("div", {}, el("div", {}, x.text + "."), act("Ricomincia ad avvisare", "", () => set({ forget: x.key }), say))))) : null,
      el("div", { class: "mute" }, "EzyOpn vede solo la rete in cui si trova. Un attacco rivolto a un solo dispositivo può sfuggirgli."),
      act("Controlla adesso", "", () => set({ now: true }, 8000), say), act("Spegni", "", async () => { if (!confirm("Spegnere il controllo?\n\nSi cancella anche ciò che ha imparato.")) return show(); await set({ on: false }); }, say), say].flat();
  },
  async guard() {
    const top = [up(), el("h1", {}, "Accessi a OPNsense")];
    await getCaps();
    if (!caps.control) return [...top, off("--enable-control")];
    const g = await api("/api/guard"), say = saying(), set = on => async () => { await api("/api/guard", { on }); await show(); };
    if (!g.on) return [...top, el("div", { class: "card" }, el("b", {}, "Sapere chi entra nel firewall"), el("div", {}, "Chi controlla OPNsense controlla tutta la rete. EzyOpn si fa mandare da OPNsense il registro degli accessi, e ti avvisa se:"),
      el("ul", { class: "tight" }, ...["qualcuno entra da un dispositivo mai visto prima, o da Internet", "ci sono molti accessi rifiutati di fila"].map(x => el("li", {}, x))),
      el("div", { class: "mute" }, "Qui vedi anche le modifiche fatte senza EzyOpn. In OPNsense nasce una destinazione dei log, che sparisce quando spegni."), act("Accendi", "main", set(true), say), say)];
    const line = r => { const who = el("b", { translate: "no" }, r.user || "?"), from = r.name || r.ip; return el("div", { class: "row" }, el("div", {}, who, el("small", {}, { login: "È entrato", logout: "È uscito", login_failed: "Accesso rifiutato", config_change: "Ha cambiato la configurazione" }[r.what]), from ? el("small", { translate: "no" }, from + (r.name && r.name !== r.ip && !r.mine ? `, ${r.ip}` : "") + (r.via === "ssh" ? ", SSH" : "")) : el("small", {}, "OPNsense, da solo"),
      r.path ? el("small", { translate: "no" }, r.path) : null), el("div", { class: "num" + (r.what === "login_failed" ? " state-bad" : "") }, when(r.ts))); };
    return [...top, g.error ? el("div", { class: "warn" }, g.error) : null, g.rows.length ? el("div", { class: "card list" }, ...g.rows.slice(0, 40).map(line)) : el("div", { class: "card ok" }, el("b", {}, "Ascolto"), el("div", { class: "mute" }, "Ancora nessun accesso. Per provare, esci da OPNsense e rientra.")),
      el("div", { class: "mute" }, "Il lavoro di EzyOpn non compare: sta nelle ultime modifiche, in Regole. Il nome di chi sbaglia si vede solo se è un utente vero, perché spesso è una password scritta nel posto sbagliato."), act("Spegni", "", set(false), say), say];
  },
  async mirror() {
    const top = [up(), el("h1", {}, "Visto da Internet")], m = await api("/api/mirror"), say = saying(), tag = { open: "Aperta da te", past: "Aperta da te fino a poco fa", strange: "Non risulta aperta da te", unknown: "Non so se l'hai aperta tu" };
    const set = async (b, wait) => { await api("/api/mirror", b); if (wait) await new Promise(r => setTimeout(r, 4000)); await show(); };
    if (!m.on) return [...top, el("div", { class: "card" }, el("b", {}, "Chiedi a Shodan"), el("div", {}, "Shodan è un motore di ricerca che prova di continuo tutti gli indirizzi di Internet. EzyOpn gli chiede, una volta al giorno, cosa sa del tuo."),
      el("div", { class: "mute" }, "Esce solo il tuo indirizzo pubblico: Cloudflare lo legge e Shodan lo cerca. Non parte nessuna scansione nuova."), act("Accendi", "main", () => set({ on: true }, true), say), say)];
    const odd = (m.ports || []).filter(p => p.state === "strange").length;
    return [...top, m.error ? el("div", { class: "warn" }, m.error) : null,
      !m.ts ? el("div", { class: "card", role: "status" }, m.error ? "Ancora nessuna risposta." : "Sto chiedendo. Riapri la pagina tra un minuto.") : [
        el("div", { class: "card " + (odd ? "warn" : "ok") }, el("b", {}, !m.ports.length ? "Nessuna porta visibile" : odd ? "Ci sono porte che non risultano aperte da te" : "Nessuna sorpresa"), el("div", { class: "mute" }, `Il tuo indirizzo: ${m.ip}. Controllato ${when(m.ts)}.`)),
        m.ports.length ? el("div", { class: "card list" }, ...m.ports.map(p => info(`Porta ${p.port}`, "", tag[p.state]))) : null,
        odd ? el("div", { class: "card" }, el("b", {}, "Da dove può venire"), el("ul", { class: "tight" }, ...["Un router davanti a OPNsense, che ha porte sue", "Un operatore che dà lo stesso indirizzo a più clienti", ...(m.fresh ? ["Chi aveva il tuo indirizzo prima di te"] : []), "Un apparecchio che si apre le porte da solo, con UPnP"].map(x => el("li", {}, x)))) : null,
        m.vulns.length ? el("div", { class: "card" }, el("b", {}, m.vulns.length === 1 ? "Una falla possibile" : `${m.vulns.length} falle possibili`), el("div", {}, m.vulns.slice(0, 12).join(", ")), el("div", { class: "mute" }, "Shodan le deduce dalla versione dichiarata: non le ha provate." + (m.trap ? " Quelle della trappola sono finte." : ""))) : null],
      m.ts ? el("div", { class: "mute" }, "La foto di Shodan può avere una settimana, e non comprende tutte le porte." + (m.fresh ? " Uso questo indirizzo da pochi giorni: per ora non mando avvisi." : " Se compare una porta che non hai aperto, ricevi un avviso.")) : null,
      act("Controlla adesso", "", () => set({ now: true }, true), say), act("Spegni", "", () => set({ on: false }), say), say].flat();
  },
  async vpn(arg) {
    await getCaps();
    if (!caps.control) return [up(), el("h1", {}, "VPN"), off("--enable-control")];
    const v = await api("/api/vpn"), g = Object.entries(v.gateways), say = saying();
    if (v.module?.ready && arg === "setup") return vpnSetup(v);
    if (v.module?.ready && arg === "who") return vpnWho(v);
    if (v.module?.ready && arg === "never") return vpnNever(v);
    if (v.module?.ready && arg === "turn") return vpnTurn(v);
    vpnDraft = null; vpnStart = v.module?.ready ? vpnStart : 0;
    if (form?.key !== "vpn") form = { key: "vpn", gateway: v.own ? "" : v.gateway, macs: v.own ? [] : v.macs };
    const f = form;
    const mine = [v.error && !v.own ? el("div", { class: "warn" }, "Non applicata: " + v.error) : null,
      el("div", { class: "card" }, el("b", {}, "Da dove escono"), opts([["", "Nessuna VPN"], ...g.map(([k]) => [k, k])], f.gateway, x => { f.gateway = x; if (!x) f.macs = []; }), el("div", { class: "mute" }, "Scegli il gateway della tua VPN, non quello della linea normale. La VPN e la sua regola NAT in uscita vanno già create in OPNsense.")),
      f.gateway ? el("h2", {}, "Dispositivi") : null, f.gateway ? await devicePicks(f.macs, x => f.macs = x) : null,
      f.gateway ? el("div", { class: "card pale" }, "Se la VPN cade, OPNsense li fa uscire dalla linea normale. Per lasciarli invece senza Internet attiva in Firewall, Settings, Advanced «Skip rules when gateway is down». L'IPv6 di questi dispositivi resta fermo, perché non passerebbe dalla VPN.") : null, say,
      act("Salva", "main", async () => { await api("/api/vpn", { gateway: f.macs.length ? f.gateway : "", macs: f.macs }); form = null; await show(); }, say)];
    const head = [up(), el("h1", {}, "VPN")], tail = await tailCards(), top = [...head, ...tail];
    if (v.module && !(v.gateway && !v.own)) return [...head, ...await vpnModule(v), ...tail];
    return [...top, el("h2", {}, "Far uscire i dispositivi da una VPN"), v.module ? null : el("details", { class: "card" }, el("summary", {}, el("b", {}, "Con il modulo VPN"), el("div", { class: "mute" }, "Facoltativo: scegli provider, paese e dispositivi da qui")), el("div", {}, el("div", {}, "Aggiunge un container con gluetun, che conosce più di venti provider, e una scheda di rete a OPNsense. Se la VPN cade, i dispositivi scelti restano senza Internet invece di uscire dalla linea normale."), el("div", {}, "Nella shell di Proxmox:"), el("pre", {}, PLUGIN_VPN))),
      v.module ? el("div", { class: "card" }, "Per usare il modulo VPN scegli prima «Nessuna VPN» qui sotto e salva.") : null, ...mine];
  },
  async advanced() {
    await getCaps();
    const c = caps.console ? await api("/api/console").catch(() => null) : null, head = [up(), el("h1", {}, "Console di OPNsense")];
    if (caps.console && !c) return [...head, el("div", { class: "card" }, el("b", {}, "Solo dalla rete di casa"), el("div", {}, "Sei collegato da fuori, tramite Cloudflare: da qui la console non si apre."))];
    if (!c) return [...head, el("div", { class: "card" }, el("div", {}, "Un terminale SSH su OPNsense, qui nell'app. È spenta: chi la usa può cambiare tutto nel firewall, quindi si attiva solo dalla shell di Proxmox, con l'ID del container al posto di ID:"), el("pre", {}, "pct exec ID -- /usr/local/sbin/ezyopn --enable-console"),
      el("div", { class: "mute" }, "Si apre solo dalla rete di casa e chiede ogni volta la password dell'app e quella di OPNsense."))];
    return [...head, el("div", { class: "card" }, el("div", { class: "row1" }, el("div", {}, el("b", {}, `${c.user}@${c.host}`), el("div", { class: "mute" }, c.open ? "Aperta adesso: aprendola qui si chiude l'altra" : "SSH, porta " + c.port)), ico("advanced")),
      el("a", { class: "btn main center", href: "/console" }, "Apri la console")),
      el("div", { class: "card warn" }, el("b", {}, "Qui niente si annulla da solo"), el("div", {}, "I comandi agiscono subito sul firewall, fuori dalle protezioni di EzyOpn. Un errore può togliere Internet alla casa: fai prima una copia di OPNsense.")),
      el("div", { class: "mute" }, "Si chiude dopo dieci minuti senza usarla, o entro mezzo minuto da quando lasci la pagina. Apertura e chiusura restano nella cronologia; i comandi no.")];
  },
  async countries() {
    await getCaps();
    if (!caps.control) return [up(), el("h1", {}, "Paesi"), off("--enable-control")];
    const c = await api("/api/countries" + (span === "week" ? "?range=week" : "")), say = saying(), label = new Intl.DisplayNames([LANG], { type: "region" }), nome = k => { try { return label.of(k); } catch { return k; } };
    if (form?.key !== "geo") form = { key: "geo", on: c.on, free: c.free, find: "" };
    const f = form, usual = ["RU", "BY", "IR", "KP", "CN"], first = [...new Set([...usual, ...c.on])], big = ["US", "IE", "NL", "DE", "FR", "GB", "SE"];
    const pick = keys => picks(keys.map(k => [k, nome(k), k === "CN" ? "Molti apparecchi smart ne hanno bisogno" : ""]), f.on, v => f.on = v);
    const rest = c.all.filter(k => k !== c.home && !first.includes(k)).map(k => [k, nome(k)]).sort((a, b) => a[1].localeCompare(b[1], LANG));
    const totals = Object.entries(c.by_country).map(([k, v]) => [k, v.reduce((a, b) => a + b, 0)]).sort((a, b) => b[1] - a[1]), all = totals.reduce((a, t) => a + t[1], 0);
    const five = totals.filter(([k]) => k).slice(0, 5).map(t => t[0]), slot = slots(five, flags), more = totals.filter(([k]) => !five.includes(k));
    const series = five.map(k => ({ name: nome(k), cls: "c" + slot.get(k), values: c.by_country[k] })).concat(more.length ? [{ name: "Altri", cls: "cx", values: c.times.map((_, i) => more.reduce((a, [k]) => a + c.by_country[k][i], 0)) }] : []);
    const day = t => new Date(t * 1000).toLocaleDateString(LOC, { weekday: "short", hour: "2-digit", minute: "2-digit" }), when_ = span === "week" ? "7 giorni" : "24 ore";
    const bar = (n, max) => el("progress", { max, value: n, "aria-hidden": "true" });
    const charts = !c.on.length && !all ? [] : [
      el("div", { class: "card" }, el("div", { class: "row1" }, el("b", {}, "Collegamenti fermati"), el("div", { class: "big" }, num(all))),
        opts([["day", "24 ore"], ["week", "7 giorni"]], span, v => span = v),
        all ? plot({ kind: "stack", xs: c.times, step: c.step, stamp: span === "week" ? day : hour, total: "Totale " + when_, series, show: num, label: "Collegamenti fermati per paese" }) : el("div", { class: "mute" }, "Nessuno, per ora.")),
      totals.length > 1 ? el("div", { class: "card list" }, ...totals.slice(0, 12).map(([k, v]) => el("div", { class: "row" }, el("div", { class: "grow" }, el("b", { class: "key" }, el("i", { class: five.includes(k) ? "c" + slot.get(k) : "cx" }), k ? nome(k) : "Altri paesi"), bar(v, totals[0][1])), el("div", { class: "num" }, num(v), el("small", {}, dec(100 * v / all) + "%"))))) : null];
    const list = el("div", {}), draw = () => list.replaceChildren(picks(rest.filter(([, n]) => n.toLowerCase().includes(f.find.toLowerCase())), f.on, v => f.on = v)); draw();
    return [up(), el("div", {}, el("h1", {}, "Paesi"), el("div", { class: "mute" }, c.on.length ? "Per tutta la casa sono bloccati: " + c.on.map(nome).join(", ") : "Nessun paese bloccato")),
      c.error ? el("div", { class: "warn" }, "Non applicato: " + c.error) : null,
      c.trial_left != null ? trial({ trial_left: c.trial_left }, ok => async () => { await api("/api/countries/confirm", { ok }); form = null; show(); }, "Annulla blocco") : null,
      !c.data.count ? el("div", { class: "card" }, el("b", {}, "Prima serve l'elenco degli indirizzi"), el("ol", {}, el("li", {}, "Crea un account gratuito su maxmind.com, GeoLite2, e genera una chiave."),
        el("li", {}, "In OPNsense, Firewall, Aliases, GeoIP settings, incolla questo indirizzo con la tua chiave al posto di CHIAVE:", el("pre", {}, "https://download.maxmind.com/app/geoip_download?edition_id=GeoLite2-Country-CSV&license_key=CHIAVE&suffix=zip")),
        el("li", {}, "Premi Apply e aspetta un minuto.")), c.data.set ? el("div", { class: "mute" }, "L'indirizzo è impostato, ma OPNsense non ha ancora scaricato nulla: controlla la chiave.") : null, act("Ricontrolla", "", () => show(), say)) : null,
      ...charts, el("div", { class: "card list" }, door("#world", "Mappa dal vivo", "Con quali paesi parla la casa, adesso")),
      ...(c.data.count ? [
        el("h2", {}, "Blocca"), pick(first),
        el("details", { class: "card" }, el("summary", {}, el("b", {}, "Altri paesi")), el("input", { "aria-label": "Cerca un paese", placeholder: "Cerca", value: f.find, oninput: e => { f.find = e.target.value; draw(); } }), list),
        el("details", { class: "card" }, el("summary", {}, el("b", {}, "Dispositivi esclusi" + (f.free.length ? `, ${f.free.length}` : ""))), el("div", { class: "mute" }, "Possono parlare con tutti i paesi."), await devicePicks(f.free, v => f.free = v)), say,
        act("Applica", "main", async () => {
          const risky = f.on.filter(k => big.includes(k) && !c.on.includes(k));
          if (risky.length && !confirm(`Bloccare ${risky.map(nome).join(", ")}?\n\nLì stanno molti dei server che usi ogni giorno: siti e app possono smettere di funzionare.`)) return show();
          await api("/api/countries", { on: f.on, free: f.free }); form = null; await show(true);
        }, say)] : []),
      c.devices.length ? el("h2", {}, "Quali dispositivi, " + when_) : null,
      c.devices.length ? el("div", { class: "card list" }, ...c.devices.map(d => el("a", { class: "row", href: "#device/" + encodeURIComponent(d.mac) }, el("div", { class: "grow" }, el("b", {}, distinct(d)), el("small", {}, d.ip || ""), bar(d.n, c.devices[0].n)), el("div", { class: "num" }, num(d.n))))) : null,
      c.top.length ? el("h2", {}, "Verso") : null, c.top.length ? el("div", { class: "card list" }, ...c.top.map(x => info(site(x), [x.name && x.dst, x.country && nome(x.country)].filter(Boolean).join(", "), num(x.n)))) : null,
      el("div", { class: "mute" }, "Conta dove si trova il server, non chi lo gestisce. Una regola «Consenti» verso un indirizzo preciso vale più del blocco. I collegamenti già aperti finiscono da soli.")];
  },
  async protection() {
    await getCaps();
    if (!caps.control) return [up(), el("h1", {}, "Protezione"), off("--enable-control")];
    const p = await api("/api/protection"), say = saying(), all = Object.values(p.by_cat).flat().reduce((a, b) => a + b, 0), cls = { list: "c1", exploit: "c2", scan: "c3", behave: "c4", malware: "c5", other: "cx" };
    if (p.busy) setTimeout(() => location.hash === "#protection" && !document.querySelector("dialog, details[open]") && show(), 4000);
    const set = b => async e => { e.currentTarget.disabled = true; try { await api("/api/protection", b); await show(); } catch (x) { await show(); fail(x); } };
    const sw = (k, label, ask) => el("button", { type: "button", role: "switch", class: "switch", "aria-checked": String(p[k]), "aria-label": label, disabled: !!p.busy, onclick: e => { if (ask && !p[k] && !confirm(ask)) return; set({ [k]: !p[k] })(e); } });
    const part = (k, title, about, extra, ask) => el("div", { class: "card" }, el("div", { class: "row1" }, el("div", {}, el("b", {}, title), el("div", { class: "mute" }, about)), sw(k, title, ask)),
      p.errors[k] ? el("div", { class: "warn" }, /403/.test(p.errors[k]) ? "Manca un permesso: in OPNsense aggiungi all'utente ezyopn «Services: Intrusion Detection»." : "Non riuscito: " + p.errors[k]) : null, p.errors[k] && p[k] ? act("Riprova", "", async () => { await api("/api/protection", { [k]: true }); await show(); }) : null, ...extra);
    const day = t => new Date(t * 1000).toLocaleDateString(LOC, { weekday: "short", hour: "2-digit", minute: "2-digit" });
    const series = Object.keys(p.cats).filter(k => p.by_cat[k]).map(k => ({ name: p.cats[k], cls: cls[k], values: p.by_cat[k] })), any = p.lists || p.crowd || p.behave || p.ids || p.signs;
    return [up(), el("div", {}, el("h1", {}, "Protezione"), el("div", { class: "mute" }, any ? "Ultimi 7 giorni" : "Tutto spento: scegli cosa accendere")), say,
      any || all ? el("div", { class: "card" }, el("div", { class: "row1" }, el("b", {}, "Eventi"), el("div", { class: "big" }, num(all))),
        all ? plot({ kind: "stack", xs: p.times, step: p.step, stamp: day, total: "Totale 7 giorni", series, show: num, label: "Eventi di protezione per tipo" }) : el("div", { class: "mute" }, "Nessuno, ed è una buona notizia.")) : null,
      part("lists", "Indirizzi pericolosi", "Blocca reti criminali e server usati dai malware", [p.busy === "lists" ? el("div", { class: "mute", role: "status" }, "Applico…") : null,
        p.lists ? el("div", { class: "mute" }, p.redpill.error ? "Red Pill non raggiungibile da EzyOpn: il blocco continua, mancano i dettagli." : p.redpill.count ? `Red Pill spiega ogni minaccia: ${num(p.redpill.count)} indirizzi, aggiornato ${when(Date.parse(p.redpill.date.replace(" ", "T") + "Z") / 1000)}` : "Red Pill in arrivo…") : null,
        p.lists && p.feeds.length ? el("div", {}, ...p.feeds.map(f => el("div", { class: "row1 mute" }, el("span", {}, f.name), el("span", {}, f.count ? num(f.count) : "in arrivo")))) : null]),
      part("crowd", "CrowdSec", "Blocca chi sta attaccando altri nel mondo, in entrambe le direzioni", [p.busy === "crowd" ? el("div", { class: "mute", role: "status" }, "Applico…") : null,
        p.crowd && p.crowdsec.count != null ? el("div", { class: "row1 mute" }, el("span", {}, "Indirizzi"), el("span", {}, p.crowdsec.count ? num(p.crowdsec.count) : "in arrivo")) : null,
        p.crowdsec.set === false ? el("details", {}, el("summary", {}, "Come prepararlo"), el("ol", {}, el("li", {}, "Crea un account gratuito su app.crowdsec.net. In Blocklists, Integrations, collega OPNsense: ti dà un indirizzo, un nome utente e una password, mostrati una volta sola. Poi iscrivi l'integrazione alle liste gratuite."),
          el("li", {}, "In OPNsense, Firewall, Aliases, aggiungi un alias. Nome:", el("pre", {}, "crowdsec"), "Tipo: URL Table (IPs). Aggiornamento: 1 giorno, il piano gratuito non permette di più."),
          el("li", {}, "In Content metti l'indirizzo, senza nome utente e password. In Authorization scegli Basic e scrivili lì."), el("li", {}, "Salva, premi Apply e torna qui.")), el("div", { class: "mute" }, "Le credenziali restano in OPNsense: EzyOpn non le legge.")) : null]),
      part("behave", "Comportamenti sospetti", "Avvisa se un dispositivo fa scansioni o spedisce posta da solo", p.behave ? [el("div", { class: "row1" }, el("div", {}, el("b", {}, "Pausa automatica"), el("div", { class: "mute" }, "Toglie Internet per un'ora a chi si comporta così")), sw("pause", "Pausa automatica"))] : []),
      part("ids", "Rilevamento delle intrusioni", "Suricata riconosce malware e attacchi a falle note. Solo avvisi: non blocca nulla", [p.busy === "ids" ? el("div", { class: "mute", role: "status" }, (p.step || "Tra poco comincio") + "…") : null,
        p.ids && p.ids_ready && !p.busy ? el("div", { class: "mute" }, "Attivo.") : null,
        p.ids && p.ids_own ? el("div", { class: "mute" }, "Era già acceso: EzyOpn legge gli avvisi e non cambia le tue impostazioni.") : null, p.errors.alerts ? el("div", { class: "mute" }, "Avvisi non leggibili: " + p.errors.alerts) : null],
        "Accendere Suricata in OPNsense?\n\nUsa parecchia memoria, da mezzo a più di due gigabyte, e un po' di processore. Controlla la Home dopo qualche minuto."),
      p.plugin ? part("signs", "Segnali di ntopng", "Indirizzi malevoli, malware noti, dati nascosti nel DNS, siti dai nomi casuali. Avvisa e propone il blocco", [p.signs && p.signs_error ? el("div", { class: "warn" }, "Non disponibili: " + p.signs_error) : null, p.signs ? el("div", { class: "mute" }, "Quello che segnala anche Suricata compare una volta sola. I segnali incerti restano qui sotto, senza avvisarti, a meno che lo stesso dispositivo non ne abbia dato anche uno serio.") : null],
        "Accendere i segnali di ntopng?\n\nIl plugin analizza la copia del traffico di casa. Le app usate restano spente, se lo sono.")
        : el("a", { class: "card row1", href: "#apps" }, el("div", {}, el("b", {}, "Segnali di ntopng"), el("div", { class: "mute" }, "Facoltativi: servono i dati del plugin")), "›"),
      vtCard(p, sw),
      caps.control ? blockCard(p) : null,
      p.trap ? el("a", { class: "card row1", href: "#trap" }, el("div", {}, el("b", {}, "Trappola"), el("div", { class: "mute" }, `${num(p.trap)} ${p.trap === 1 ? "evento" : "eventi"} in 7 giorni, contati a parte: la attaccano apposta`)), "›") : null,
      p.events.length ? el("h2", {}, "Ultimi eventi") : null,
      p.events.length ? el("div", { class: "card list" }, ...p.events.map(e => el(e.mac ? "a" : "div", { class: "row", ...(e.mac && { href: "#device/" + encodeURIComponent(e.mac) }) }, el("div", { class: "grow" }, el("b", { class: "key" }, el("i", { class: cls[e.cat] }), e.mac ? distinct(e) : "Dispositivo non noto"), e.text, el("small", {}, [e.detail, e.other, when(e.ts)].filter(Boolean).join(", "))), el("div", { class: "num" }, num(e.n))))) : null,
      el("details", { class: "card" }, el("summary", {}, el("b", {}, "Dispositivi esclusi" + (p.free.length ? `, ${p.free.length}` : ""))), el("div", { class: "mute" }, "Per esempio un computer con cui fai prove di sicurezza. Gli indirizzi pericolosi restano bloccati anche per loro."), await devicePicks(p.free, v => p.free = v), act("Salva", "", async () => { await api("/api/protection", { free: p.free }); show(); }, say)),
      el("div", { class: "mute" }, "Non vede cosa succede tra due dispositivi della stessa rete, né dentro il traffico cifrato. Contro il ransomware servono anche copie dei dati staccate dalla rete e computer aggiornati.")];
  },
  async habits() {
    const h = await api("/api/habits"), say = saying();
    const save = async b => { try { await api("/api/habits", b); await show(); } catch (x) { fail(x, say); } };
    const row = (k, title, about) => el("div", { class: "row" }, el("div", {}, el("b", {}, title), el("small", {}, about)), el("button", { type: "button", role: "switch", class: "switch", "aria-checked": String(h[k]), "aria-label": title, onclick: () => save({ [k]: !h[k] }) }));
    const gb = el("input", { id: "gb", type: "number", inputmode: "numeric", min: 0, max: 1000000, value: h.plan || "", placeholder: "Nessun limite" });
    return [back("Allarmi", "#alarms"), el("h1", {}, "Scegli gli allarmi"), say, el("a", { class: "card row1", href: "#watch" }, el("div", {}, el("b", {}, "Siti da controllare"), el("div", { class: "mute" }, "Avvisi e blocchi per categoria, e i tuoi elenchi")), "›"),
      h.learning && (h.place || h.beacon || h.long || h.night) ? el("div", { class: "card pale" }, `Sto imparando le abitudini: gli avvisi partono tra ${h.learning === 1 ? "un giorno" : h.learning + " giorni"}.`) : null,
      el("div", { class: "card list" }, row("place", "Posto mai visto", "Un apparecchio che parla con pochi server ne contatta uno nuovo"), row("night", "Orario insolito", "Usa Internet a un'ora in cui non lo fa mai"),
        row("beacon", "Contatti a intervalli regolari", "Chiama lo stesso indirizzo nuovo come un orologio, tipico dei malware"), row("long", "Collegamento molto lungo", "Resta collegato per ore a un posto nuovo: 4 per gli apparecchi, 12 per computer e telefoni"), row("dns", "DNS esterno", "Usa un altro DNS e può aggirare i filtri"), row("port", "Nuova porta aperta", "Qualcuno ha aperto un accesso da Internet nel firewall")),
      el("div", { class: "card" }, el("b", {}, "Limite dati del mese"), el("div", { class: "mute" }, `Finora ${size(h.used)}` + (h.since ? `, contati dal ${h.since.split("-").reverse().slice(0, 2).join("/")}` : "") + ". Avviso all'80% e al 100%."), el("label", { for: "gb" }, "Gigabyte"), gb, act("Salva limite", "", () => save({ plan: Number(gb.value) || 0 }), say)),
      el("details", { class: "card" }, el("summary", {}, el("b", {}, "Avvisami se si scollegano" + (h.offline.length ? `: ${h.offline.length}` : ""))), el("div", { class: "mute" }, "Per esempio l'allarme, un NAS o una telecamera. Dopo circa dieci minuti, e quando tornano."), await devicePicks(h.offline, v => h.offline = v), act("Salva", "", () => save({ offline: h.offline }), say)),
      el("div", { class: "card" }, el("b", {}, "Sempre accesi"), el("div", { class: "mute" }, "Dispositivi nuovi, invio di dati insolito, molti blocchi, interruzioni di Internet. In Impostazioni scegli quali ti arrivano sul telefono."), h.muted ? act(`Riattiva ${h.muted === 1 ? "l'avviso silenziato" : `i ${h.muted} avvisi silenziati`}`, "", () => save({ unmute: true }), say) : null),
      el("div", { class: "mute" }, "Ogni avviso arriva al massimo una volta al giorno per dispositivo. Computer e telefoni cambiano di continuo: «Posto mai visto» li ignora.")];
  },
  async proposals() {
    const [p] = await Promise.all([api("/api/proposals"), getCaps()]), open = p.filter(x => x.kind !== "ban" && x.state === "in attesa"), old = p.filter(x => x.kind !== "ban" && x.state !== "in attesa"), say = saying();
    const go = (x, ok) => async () => { const r = await api("/api/proposal", { id: x.id, ok }); if (ok && r.kind === "rule") location.hash = "rules"; else await show(); };
    return [up(), el("h1", {}, "Proposte"), say,
      ...(open.length ? open.map(x => el("div", { class: "card" }, el("div", {}, el("div", { class: "mute" }, "Da Claude, " + when(x.ts)), el("b", {}, x.sentence), x.reason ? el("div", { class: "mute" }, "Motivo indicato: " + x.reason) : null),
        el("div", { class: "two" }, act(x.kind === "rule" ? "Applica in prova" : "Approva", "main", go(x, true), say), act("Rifiuta", "", go(x, false), say))))
        : [el("div", { class: "card" }, caps.mcp ? "Nessuna proposta in attesa. Quando Claude ne prepara una la trovi qui." : "Qui arrivano le proposte di Claude, quando attivi il collegamento con ezyopn --enable-mcp.")]),
      old.length ? el("h2", {}, "Già decise") : null, old.length ? el("div", { class: "card list" }, ...old.map(x => info(x.sentence, when(x.ts), x.state))) : null];
  },
  async claude() {
    const [c, brain, guard] = await Promise.all([api("/api/claude"), api("/api/brain"), api("/api/sentry"), getCaps()]), say = saying(), detective = [...sentinel(guard), el("h2", {}, "Indagini"), claudeKey(brain), brain.off ? null : el("div", { class: "card" }, el("div", { class: "row1" }, el("b", {}, "Speso questo mese"), el("div", {}, `${money(brain.spent.usd)} $ su ${num(brain.limit)}`)), el("progress", { max: brain.limit, value: brain.spent.usd, "aria-label": "Spesa del mese" }),
             brain.error ? el("div", { class: "warn" }, brain.error) : null, el("b", {}, "Modello"), opts(brain.models.map(m => [m.id, m.name.replace("Claude ", "")]), brain.model, async v => { try { await api("/api/brain", { model: v }); await show(); } catch (x) { fail(x, say); } }),
             ...brain.models.filter(m => m.id === brain.model).map(m => el("div", { class: "mute" }, `Un'indagine costa ${guess(m)}, come stima.`)), el("b", {}, "Tetto al mese"), opts([[2, "2 $"], [5, "5 $"], [10, "10 $"], [20, "20 $"]], brain.limit, async v => { try { await api("/api/brain", { limit: v }); await show(); } catch (x) { fail(x, say); } }),
             el("div", { class: "mute" }, "Parte solo quando premi «Indaga». I nomi diventano sigle; MAC e registro dei siti non escono. Imposta un limite anche su platform.claude.com."))];
    if (!c.enabled) return [up(), el("h1", {}, "Claude"), el("div", { class: "card" }, "Claude può leggere lo stato della rete e preparare proposte, che approvi tu qui. I dati che legge vengono inviati a Claude."), off("--enable-mcp"), ...detective];
    const conf = '"ezyopn": ' + JSON.stringify({ command: "python3", args: ["/percorso/ezyopn-mcp.py"], env: c.env }, null, 2), late = c.refused && c.refused > (c.last || 0);
    return [up(), el("h1", {}, "Claude"),
      late ? el("div", { class: "warn" }, `Un collegamento con un token sbagliato, ${when(c.refused)}. Copia di nuovo il token nella configurazione.`) : null,
      el("div", { class: "card list" }, info("Server MCP", c.env.EZYOPN_URL, "Attivo"), info("Ultimo collegamento", c.last ? "" : "Claude non è ancora riuscito a collegarsi", c.last ? when(c.last) : "Mai"),
        el("a", { class: "row", href: "#proposals" }, el("div", {}, el("b", {}, "Proposte"), el("small", {}, "Le applichi solo tu")), el("div", { class: "num" }, caps.proposals ? caps.proposals + " in attesa" : "›"))),
      el("div", { class: "card" }, el("div", { class: "row1" }, el("div", {}, el("b", {}, "Può scrivere i nomi"), el("div", { class: "mute" }, "Dà i nomi ai dispositivi senza chiederti l'approvazione ogni volta. Pause, blocchi e regole restano proposte")),
        el("button", { type: "button", role: "switch", class: "switch", "aria-checked": String(c.names), "aria-label": "Può scrivere i nomi", onclick: async () => { try { await api("/api/claude/can", { names: !c.names }); await show(); } catch (x) { fail(x, say); } } })),
        el("div", { class: "row1" }, el("div", {}, el("b", {}, "Può leggere gli allarmi sui siti"), el("div", { class: "mute" }, "Claude vede quale dispositivo ha chiesto quale sito dei tuoi elenchi. Il registro completo dei siti visitati resta qui")),
          el("button", { type: "button", role: "switch", class: "switch", "aria-checked": String(c.sites), "aria-label": "Può leggere gli allarmi sui siti", onclick: async () => {
            if (!c.sites && !confirm("Far leggere a Claude gli allarmi sui siti?\n\nI nomi dei siti e dei dispositivi escono di casa e vanno ad Anthropic, anche quelli delle altre persone. Puoi spegnerlo quando vuoi.")) return;
            try { await api("/api/claude/can", { sites: !c.sites }); await show(); } catch (x) { fail(x, say); } } })), say),
      el("details", { class: "card", open: !c.last }, el("summary", {}, el("b", {}, "Come collegarlo")), el("ol", {},
        el("li", {}, "Sul computer con Claude scarica il ponte:", el("pre", {}, "cd ~ && curl -fsSLO https://raw.githubusercontent.com/massan71/ezyopn/main/tools/ezyopn-mcp.py")),
        el("li", {}, "In Claude, Impostazioni, Sviluppatore, Modifica configurazione. Dentro «mcpServers» aggiungi, separato da una virgola dagli altri:", el("pre", {}, conf)),
        el("li", {}, "Correggi il percorso e metti il token. Per rivederlo, nella shell di Proxmox:", el("pre", {}, "pct exec ID -- /usr/local/sbin/ezyopn --enable-mcp")),
        el("li", {}, "Sul Mac consenti a Claude l'accesso in Impostazioni di Sistema, Privacy e sicurezza, Rete locale."), el("li", {}, "Chiudi del tutto Claude e riaprilo."))),
      el("details", { class: "card" }, el("summary", {}, el("b", {}, "Cosa può fare")), el("ul", {}, ...c.tools.map(t => el("li", {}, t.about)))), ...detective];
  },
  async update(now) {
    const u = await api("/api/update" + (now ? "?now=1" : "")), say = saying(), l = u.last;
    if (u.busy) { follow(); return [up(), el("h1", {}, "Aggiornamento"), el("div", { class: "card", role: "status" }, el("b", {}, l.text), el("div", { class: "mute" }, "Dura circa un minuto. L'app si riavvia e torna da sola: puoi lasciare aperta questa pagina."))]; }
    const pre = u.ready && u.available ? await api("/api/preflight?kind=ezyopn") : null;
    return [back("Impostazioni", "#settings"), el("h1", {}, "Aggiornamento"),
      l?.step === "failed" ? el("div", { class: "warn" }, l.text) : null, l?.step === "done" && !u.available ? el("div", { class: "card pale" }, `Aggiornato ${when(l.ts)}.`) : null,
      el("div", { class: "card" }, el("b", {}, u.error ? "Non riesco a controllare su GitHub" : u.available ? "C'è una nuova versione" : "Hai l'ultima versione"),
        el("div", { class: "mute" }, u.error || `Installata la ${u.version}` + (u.available ? `, disponibile la ${u.latest}` : "")),
        u.available ? el("a", { href: "https://github.com/massan71/ezyopn/releases", target: "_blank", rel: "noopener noreferrer" }, "Note della versione") : null,
        u.news.length ? el("ul", { translate: "no" }, ...u.news.map(t => el("li", {}, t))) : null, say,
        !u.ready ? el("div", { class: "mute" }, "Per attivare l'aggiornamento da qui, aggiorna una volta dalla shell di Proxmox.")
          : pre && pre.word !== "stop" ? act("Aggiorna adesso", "main", async () => { await api("/api/update", { ok: true }); await show(); }, say) : null,
        el("a", { href: "#update/now" }, "Controlla di nuovo")),
      pre ? healthCard("Controllo prima di aggiornare", pre) : null,
      u.ready && u.previous ? el("details", { class: "card" }, el("summary", {}, el("b", {}, "Qualcosa non va dopo l'aggiornamento?")), el("div", {}, el("div", {}, `Hai la ${u.version}. È ancora qui anche la ${u.previous}: puoi tornarci in un minuto. Impostazioni e regole restano.`),
        act(`Torna alla ${u.previous}`, "stop", async () => { if (!confirm(`Tornare alla versione ${u.previous}?\n\nLe funzioni aggiunte dopo spariscono finché non aggiorni di nuovo.`)) return show(); await api("/api/update/back", { ok: true }); await show(); }, say))) : null,
      el("div", { class: "mute" }, "Impostazioni, regole e nomi restano. Se la nuova versione non risponde, torna da sola quella di prima. Le regole già scritte in OPNsense continuano a valere durante il riavvio.")];
  },
  async settings() {
    const [s, ck] = await Promise.all([api("/api/settings"), api("/api/clock"), getCaps()]), say = saying(), sw = swich;
    const save = async b => { try { await api("/api/settings", b); show(); } catch (x) { fail(x, say); } };
    return [up(), el("h1", {}, "Impostazioni"), say, el("div", { class: "card" }, el("div", {}, el("b", {}, "Lingua"), el("div", { class: "mute" }, "Vale per l'app, le notifiche, Ettore e Claude")),
        el("div", { class: "opts" }, ...[["en", "English"], ["it", "Italiano"]].map(([k, t]) => el("button", { type: "button", "aria-pressed": String(s.lang === k), onclick: async () => { try { await api("/api/settings", { lang: k }); location.reload(); } catch (x) { fail(x, say); } } }, t)))),
      el("h2", {}, "Avvisi e dispositivi"),
      el("div", { class: "card list" }, door("#notify", "Notifiche", caps.notify ? `${s.notify.length} tipi di avviso accesi su ${s.kinds.length}` : "Non ancora attive"), door("#habits", "Allarmi", "Scegli cosa controllare"), door("#names", "Nomi e riconoscimento", "Da dove arrivano nome e tipo dei dispositivi")),
      el("div", { class: "card list" }, el("div", { class: "row" }, el("div", {}, el("b", {}, "Quarantena"), el("small", {}, "Un dispositivo nuovo resta senza Internet finché non lo accetti. Può passare qualche decina di secondi prima che sia isolato.")), sw(s.quarantine, "Quarantena", () => save({ quarantine: !s.quarantine }))),
        caps.control ? el("div", { class: "row" }, el("div", {}, el("b", {}, "Orologio di casa per tutti"), el("small", {}, "Chi chiede l'ora a Internet la riceve da OPNsense. Solo IPv4")), sw(ck.on, "Orologio di casa per tutti", async () => { try { await api("/api/clock", { on: !ck.on }); await show(); } catch (x) { fail(/403/.test(x.message) ? new Error("Manca un permesso: in OPNsense aggiungi all'utente ezyopn «Firewall: NAT: Destination NAT».") : x, say); } })) : null),
      el("div", { class: "card" }, el("b", {}, "Riepilogo del mattino"), opts([["", "Mai"], ["07:00", "7:00"], ["08:00", "8:00"], ["09:00", "9:00"]], s.brief, v => save({ brief: v })), el("div", { class: "mute" }, caps.sentry ? "Lo scrive la Sentinella, con i numeri di EzyOpn. La ronda giornaliera si fa a quest'ora." : "Con i numeri di EzyOpn. Se accendi la Sentinella nella pagina Claude, lo scrive lei.")),
      el("h2", {}, "Sistema"), el("div", { class: "card list" }, door("#update", "Aggiornamento di EzyOpn", caps.update ? "Nuova versione disponibile" : "Controlla e installa da qui"),
        caps.control ? door("#opnsense", "Aggiornamento di OPNsense", "Con un punto di ripristino prima di cominciare") : null, door("#backup", "Copia di sicurezza", "Impostazioni di EzyOpn e OPNsense, cifrate"), door("#password", "Password dell'app", "Cambiala, o scopri come reimpostarla"), door("#twofa", "Verifica in due passaggi", caps.twofa ? "Accesa: serve anche il codice del telefono" : "Spenta: si entra con la sola password"), door("#pulse", "Avviso se EzyOpn si ferma", caps.pulse ? "Acceso, con Healthchecks.io" : "Anche se manca la corrente o Internet"), door("#address", "Indirizzo di EzyOpn", "L'IP con cui si apre l'app e a cui arrivano i log"), door("#about", "Informazioni su EzyOpn", "Versione, autore e licenze")),
      caps.ha ? null : el("h2", {}, "Home Assistant e Alexa"), caps.ha ? null : off("--enable-ha")];
  },
  async about() {
    await getCaps();
    const repo = "https://github.com/massan71/ezyopn", out = (href, name, text) => el("a", { class: "row", href, target: "_blank", rel: "noopener noreferrer" }, el("div", {}, el("b", {}, name), el("small", {}, text)), el("div", { class: "num" }, "›"));
    return [back("Impostazioni", "#settings"), el("h1", {}, "Informazioni su EzyOpn"),
      el("div", { class: "card" }, el("div", { class: "brand" }, el("img", { src: "/icon.svg", alt: "", width: 64, height: 64 }), "EzyOpn"), el("b", {}, `Versione ${caps.version}`), el("div", {}, "Il compagno di casa per OPNsense: lo controlla, lo spiega e ti avvisa.")),
      el("h2", {}, "Autore"), el("div", { class: "card list" }, out("https://github.com/massan71", "Max Sangalli", "Ha ideato e realizza EzyOpn")),
      el("h2", {}, "Progetto"), el("div", { class: "card list" }, out(repo, "Codice sorgente", "Aperto, su GitHub"), out(repo + "/releases", "Novità di ogni versione", "Cosa è cambiato"), out(repo + "/issues", "Segnala un problema", "È una pagina pubblica: non scriverci password, chiavi o indirizzi di casa"), out(repo + "/blob/main/LICENSE", "Licenza MIT", "Puoi usarlo, modificarlo e condividerlo. Senza garanzie")),
      el("h2", {}, "Grazie a"), el("div", { class: "card list" }, out("https://github.com/marcologous/hanken-grotesk", "Hanken Grotesk", "Il carattere. Licenza SIL Open Font"), out("https://github.com/xtermjs/xterm.js", "xterm.js", "Il terminale della console. Licenza MIT"), out("https://www.naturalearthdata.com", "Natural Earth", "I confini della mappa. Pubblico dominio")),
      el("div", { class: "mute" }, "Gli altri programmi ed elenchi che EzyOpn può usare restano dei loro autori, con le loro licenze."), el("div", { class: "mute" }, "EzyOpn è un progetto indipendente, non affiliato a OPNsense o Deciso.")];
  },
  async pulse() {
    const p = await api("/api/pulse"), say = saying(), url = el("input", { id: "pu", type: "url", autocomplete: "off", autocapitalize: "none", spellcheck: "false", placeholder: "https://hc-ping.com/…" });
    const save = act(p.on ? "Sostituisci" : "Prova e accendi", p.on ? "" : "main", async () => { if (!url.value.trim()) { say.textContent = "Incolla l'indirizzo."; return; } await api("/api/pulse", { url: url.value }); await getCaps(); await show(); }, say), form = [el("label", { for: "pu" }, "Indirizzo del controllo"), url, save];
    return [back("Impostazioni", "#settings"), el("h1", {}, "Avviso se EzyOpn si ferma"),
      el("div", { class: "card" }, el("div", {}, "Ogni 5 minuti EzyOpn manda un segnale a Healthchecks.io. Se i segnali smettono, ti avvisa Healthchecks.io: vuol dire che EzyOpn è fermo, oppure che casa è senza corrente o senza Internet."), el("div", { class: "mute" }, "Il segnale è vuoto: nessun dato della rete. Healthchecks.io vede solo il tuo indirizzo pubblico e l'orario.")),
      p.on ? el("div", { class: "card" + (p.error ? " warn" : "") }, el("b", {}, p.error ? "Il segnale non arriva" : "Acceso"), el("div", {}, p.error || (p.last ? `Ultimo segnale: ${when(p.last)}.` : "Il primo segnale parte tra poco.")), el("div", { class: "mute" }, `Il codice finisce con ${p.tail}.`),
        act("Spegni", "stop", async () => { if (!confirm("Spegnere il segnale?\n\nMetti in pausa il controllo anche su Healthchecks.io, altrimenti ti avvisa che EzyOpn è fermo.")) return; await api("/api/pulse", { off: true }); await getCaps(); await show(); }, say), say, el("details", {}, el("summary", {}, "Cambia indirizzo"), el("div", { class: "stack" }, ...form)))
        : el("div", { class: "card" }, el("b", {}, "Come si accende"), el("ol", { class: "tight" }, el("li", {}, "Crea un account gratuito su Healthchecks.io e aggiungi un controllo."), el("li", {}, "Come orario scegli Simple, con Period 5 minuti e Grace Time 10 minuti."), el("li", {}, "In Integrations scegli come essere avvisato. L'email c'è già; puoi aggiungere ntfy."), el("li", {}, "Copia qui l'indirizzo del controllo.")),
          el("a", { href: "https://healthchecks.io", target: "_blank", rel: "noopener noreferrer" }, "Apri Healthchecks.io"), ...form, say)];
  },
  async password() {
    const [t, r] = await Promise.all([api("/api/twofa"), api("/api/password")]), say = saying(), old = oldPass(), box = el("div", { class: "stack" });
    box.append(newPass([el("label", { for: "pold" }, "Password attuale"), old], t.on, b => api("/api/password", { ...b, password: old.value }), () => box.replaceChildren(el("div", { class: "card", role: "status" }, el("b", {}, "Password cambiata"), el("div", {}, "Su questo dispositivo resti collegato. Gli altri devono rientrare con quella nuova.")))));
    const pw = el("input", { id: "rpw", type: "password", autocomplete: "current-password" }), code = codeBox("rcode"), set = on => async () => { await api("/api/password/recovery", on ? { on, password: pw.value, code: code.value } : { on }); await show(); };
    return [back("Impostazioni", "#settings"), el("h1", {}, "Password dell'app"), box, el("h2", {}, "Se la dimentichi"),
      el("div", { class: "card" }, el("b", {}, r.on ? "Codice con ntfy: acceso" : "Codice con ntfy: spento"), el("div", {}, "Dalla pagina di accesso puoi farti mandare un codice e scegliere una password nuova. Funziona solo da casa o dalla VPN."),
        t.on ? el("div", { class: "mute" }, "Insieme al codice serve quello della verifica in due passaggi.") : el("div", { class: "mute" }, "Chi è nella tua rete e legge il canale di ntfy potrebbe cambiare la password. Accendi anche la verifica in due passaggi."),
        ...(r.on ? [act("Spegni", "stop", set(false), say)] : r.able ? [el("label", { for: "rpw" }, "Password di EzyOpn"), pw, ...(t.on ? [el("label", { for: "rcode" }, "Codice"), code] : []), act("Accendi", "main", set(true), say)] : [el("div", {}, "Servono le notifiche con ntfy, su un server https. Nel container esegui: ezyopn --enable-notify")]), say),
      el("div", { class: "card" }, el("b", {}, "Dal container"), ...fromShell())];
  },
  async twofa() {
    const t = await api("/api/twofa"), say = saying(), top = [back("Impostazioni", "#settings"), el("h1", {}, "Verifica in due passaggi")];
    const pw = el("input", { id: "tpw", type: "password", autocomplete: "current-password", required: true }), two = codeBox("tcode"), box = el("div", { class: "stack" });
    const fields = [el("label", { for: "tpw" }, "Password di EzyOpn"), pw, ...(t.on ? [el("label", { for: "tcode" }, "Codice"), two] : [])];
    const ask = (body, then) => async () => { say.textContent = ""; try { await then(await api("/api/twofa", { ...body, password: pw.value, code: two.value })); } catch (x) { fail(x, say); two.value = ""; } };
    const codes = (list, first) => { const keep_ = el("button", { class: "main", onclick: () => show() }, "Li ho salvati"); box.replaceChildren(el("div", { class: "card" }, el("b", {}, first ? "Accesa. Salva questi codici di riserva" : "Nuovi codici di riserva"), el("div", {}, "Servono se perdi il telefono. Ognuno vale una volta sola, e non li vedrai più: tienili fuori dal telefono."), el("pre", { translate: "no" }, list.join("\n")),
      navigator.clipboard ? act("Copia", "", async () => navigator.clipboard.writeText(list.join("\n")), say) : null, keep_)); getCaps(); box.scrollIntoView({ block: "start" }); };
    const begin = d => {
      const n = d.qr.length, art = document.createElementNS("http://www.w3.org/2000/svg", "svg"), path = document.createElementNS("http://www.w3.org/2000/svg", "path"), first = codeBox("tnew"), said = saying();
      art.setAttribute("viewBox", `-4 -4 ${n + 8} ${n + 8}`); art.setAttribute("class", "qr"); art.setAttribute("role", "img"); art.setAttribute("aria-label", "Codice QR da inquadrare"); art.setAttribute("shape-rendering", "crispEdges");
      path.setAttribute("d", d.qr.flatMap((r, y) => [...r].flatMap((c, x) => c === "1" ? `M${x} ${y}h1v1h-1z` : [])).join("")); art.append(path);
      box.replaceChildren(el("form", { class: "card", onsubmit: async e => { e.preventDefault(); try { codes((await api("/api/twofa", { confirm: first.value })).spare, true); } catch (x) { fail(x, said); first.select(); } } },
        el("b", {}, "1. Aggiungi EzyOpn all'app dei codici"), el("div", { class: "mute" }, "Va bene qualsiasi app: Google Authenticator, Microsoft Authenticator, 1Password, Password di Apple."), art,
        el("a", { class: "btn center", href: d.uri }, "Sono già sul telefono: apri l'app"), el("details", {}, el("summary", {}, "Oppure scrivi la chiave a mano"), el("pre", { translate: "no" }, d.key)),
        el("label", { for: "tnew" }, "2. Scrivi il codice che ti mostra"), first, el("button", { class: "main" }, "Accendi"), said));
      first.required = true; box.scrollIntoView({ block: "start" });
    };
    box.append(...(t.on ? [
      el("div", { class: "card" }, el("b", {}, "Accesa"), el("div", { class: "mute" }, `Dal ${when(t.since)}. Codici di riserva rimasti: ${t.spare}.`), el("div", {}, "Dopo la password serve il codice dell'app, a ogni accesso e a ogni apertura della console di OPNsense.")),
      el("details", { class: "card" }, el("summary", {}, el("b", {}, "Cambia o spegni")), el("div", {}, ...fields, act("Nuovi codici di riserva", "", ask({ spare: true }, d => codes(d.spare)), say), act("Cambia telefono", "", ask({ start: true }, begin), say), act("Spegni", "stop", ask({ off: true }, async () => { await getCaps(); await show(); }), say), say))]
      : [el("form", { class: "card", onsubmit: e => { e.preventDefault(); ask({ start: true }, begin)(); } }, el("div", {}, "Oltre alla password, EzyOpn chiederà un codice a 6 cifre che cambia ogni 30 secondi, da un'app sul telefono. Chi scopre la password non entra lo stesso."), ...fields, el("button", { class: "main" }, "Comincia"), say)]));
    return [...top, box, el("div", { class: "mute" }, "Hai perso telefono e codici di riserva? Dalla shell di Proxmox, con l'ID del container al posto di ID:"), el("pre", {}, "pct exec ID -- /usr/local/sbin/ezyopn --disable-2fa"),
      el("div", { class: "mute" }, "Claude, Home Assistant e gli script usano chiavi loro, e continuano a funzionare senza codice.")];
  },
  async notify() {
    const [s] = await Promise.all([api("/api/settings"), getCaps()]), say = saying(), sw = swich, ntfy = s.sinks.ntfy, top = [back("Impostazioni", "#settings"), el("h1", {}, "Notifiche")];
    if (!caps.notify) return [...top, off("--enable-notify")];
    const save = async b => { try { await api("/api/settings", b); show(); } catch (x) { fail(x, say); } };
    const kinds = { new_device: "Dispositivo nuovo", blocks: "Molti blocchi insoliti", upload: "Invio di dati insolito", line: "Interruzioni di Internet", firewall: "OPNsense non risponde", brief: "Riepilogo del mattino", proposal: "Proposte e difese da rivedere", threat: "Protezione: malware, attacchi, scansioni", strange: "Abitudini insolite", offline: "Dispositivi spariti o tornati", plan: "Limite dati del mese", port: "Nuove porte aperte", trap: "Qualcuno tocca la trappola", site: "Avvisi sui siti", vpn: "VPN Tailscale: nuovi dispositivi e scadenza", health: "Una funzione di EzyOpn si ferma", phone: "Linea telefonica non operativa", wifi: "Access point o switch non raggiungibile", splunk: "Avvisi di Splunk", sentry: "Sentinella: qualcosa di nuovo" };
    const sets = [["Dispositivi", ["new_device", "offline", "strange", "upload"]], ["Sicurezza", ["threat", "trap", "port", "blocks", "site"]], ["Rete", ["line", "plan", "wifi", "phone", "vpn"]], ["Sistema", ["firewall", "health", "splunk", "proposal", "brief"]]], rest = s.kinds.filter(k => !sets.some(x => x[1].includes(k)));
    return [...top, say, el("div", { class: "mute" }, "Scegli cosa ti arriva sul telefono. Nell'app vedi comunque tutto."), el("div", { class: "card list" }, el("div", { class: "row" }, el("div", {}, el("b", {}, "Prova"), el("small", {}, ntfy?.error ? "Ultimo invio non riuscito: " + ntfy.error : "Manda un avviso adesso")), act("Invia", "", async () => { await api("/api/notify/test", { ok: true }); show(); }, say))),
      ...[...sets, ["Altro", rest]].flatMap(([t, keys]) => (keys = keys.filter(k => s.kinds.includes(k))).length ? [el("h2", {}, t), el("div", { class: "card list" }, ...keys.map(k => el("div", { class: "row" }, el("div", {}, el("b", {}, kinds[k] || k)), sw(s.notify.includes(k), kinds[k] || k, () => save({ notify: s.notify.includes(k) ? s.notify.filter(x => x !== k) : [...s.notify, k] })))))] : [])];
  },
  async names() {
    const s = await api("/api/settings"), say = saying(), sw = swich;
    return [back("Impostazioni", "#settings"), el("h1", {}, "Nomi e riconoscimento"), say,
      el("h2", {}, "Nomi dei dispositivi"), el("div", { class: "card list" },
        el("div", { class: "row" }, el("div", {}, el("b", {}, "Come si presentano loro"), el("small", {}, s.names.heard ? `Dagli annunci in rete, ultimo ${when(s.names.heard)}. I nomi arrivano quando un dispositivo si ricollega.` : "Ancora nessun annuncio. Arrivano quando un dispositivo si ricollega."))),
        el("div", { class: "row" }, el("div", {}, el("b", {}, "Elenco DHCP di OPNsense"), el("small", {}, s.names.fixed ? "Acceso nel file di configurazione" : "Dà subito i nomi che OPNsense conosce già. Il permesso che serve consente anche di cambiare il DHCP: OPNsense non ne ha uno di sola lettura"), s.names.error ? el("div", { class: "warn" }, "Non riesco a leggerlo: " + s.names.error) : null),
          s.names.fixed ? null : sw(s.names.list, "Elenco DHCP di OPNsense", async () => { try { await api("/api/names", { list: !s.names.list }); await show(); } catch (x) { fail(x, say); } })),
        el("div", { class: "mute" }, `${s.names.dhcp === 1 ? "1 dispositivo" : s.names.dhcp + " dispositivi"} su ${s.names.total} ${s.names.dhcp === 1 ? "ha" : "hanno"} un nome dal DHCP. EzyOpn rende leggibili quelli di fabbrica che riconosce. Quello che scegli tu vince sempre.`)),
      el("h2", {}, "Riconoscimento dei dispositivi"), !s.finger ? off("--enable-fingerbank") : el("div", { class: "card" }, el("div", { class: "row1" }, el("b", {}, "Fingerbank"), el("div", {}, `${s.finger.known} su ${s.finger.total}`)), s.finger.error ? el("div", { class: "warn" }, "Fingerbank: " + s.finger.error) : null,
        el("div", { class: "mute" }, s.finger.heard ? `${s.finger.dhcp} riconosciuti dagli annunci DHCP, ultimo ${when(s.finger.heard)}.` : "Ancora nessun annuncio DHCP: per ora si vede solo il produttore. Arrivano quando un dispositivo si ricollega."), el("div", { class: "mute" }, "A Fingerbank vanno solo l'impronta DHCP e il produttore, mai nomi, indirizzi o MAC completi."))];
  },
});
function groupButtons(g) {
  const say = saying(), pause = m => async () => { const r = await api("/api/group/pause", { id: g.id, minutes: m }); await show(); closedNote(r); }, extra = m => async () => { await api("/api/group/extra", { id: g.id, minutes: m }); show(); };
  if (!g.macs.length) return el("div", { class: "mute" }, "Nessun dispositivo.");
  return el("div", { class: "opts" }, ...(g.paused === "a mano" ? [act("Riattiva Internet", "main", pause(null), say)] : g.paused ? [act("Altri 30 minuti", "main", extra(30), say), act("Altra ora", "", extra(60), say)]
    : [act("Pausa", "stop", pause(0), say), act("1 ora", "", pause(60), say), act("3 ore", "", pause(180), say)]), say);
}
show();
