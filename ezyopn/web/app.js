"use strict";
// Nomi e testi arrivano dalla rete: si inseriscono sempre come testo, mai come HTML.
const view = document.getElementById("view"), nav = document.getElementById("nav");
let filter = "Tutti", find = "", run = 0;

function el(tag, props = {}, ...kids) {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (k.startsWith("on")) n.addEventListener(k.slice(2), v);
    else if (v !== false && v != null) n.setAttribute(k, v === true ? "" : v);
  }
  n.append(...kids.filter(k => k != null && k !== false));
  return n;
}
const num = n => Number(n || 0).toLocaleString(LOC, { useGrouping: "always" });
const name = d => d.custom_name || d.name || d.vendor || d.ip || d.mac || "Dispositivo rimosso";
const dec = n => Number(n).toLocaleString(LOC, { maximumFractionDigits: 1 });
const size = n => n >= 1e12 ? dec(n / 1e12) + " TB" : n >= 1e9 ? dec(n / 1e9) + " GB" : n >= 1e6 ? dec(n / 1e6) + " MB" : dec(Math.round(n / 1e3)) + " kB";
const hour = t => new Date(t * 1000).toLocaleTimeString(LOC, { hour: "2-digit", minute: "2-digit" });
function when(t) {
  const d = new Date(t * 1000);
  return d.toDateString() === new Date().toDateString() ? "oggi, " + hour(t) : d.toLocaleDateString(LOC, { day: "numeric", month: "short" }) + ", " + hour(t);
}

class NeedLogin extends Error { constructor(set, recover) { super("login"); this.set = set; this.recover = recover; } }
async function api(path, body) {
  let r;
  try {
    r = await fetch(path, { redirect: "manual", ...(body && { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) }) });
  } catch { throw new Error("EzyOpn non risponde. Controlla la connessione."); }
  if (r.type === "opaqueredirect") { location.reload(); return new Promise(() => {}); } // sessione di Access scaduta
  const j = await r.json().catch(() => ({}));
  if (r.status === 403 && j.reauth && path !== "/api/reauth") { await reauth(path === "/api/brain/key"); return api(path, body); } // modifica da fuori casa, o una chiave
  if (r.status === 401 && path !== "/api/login") throw new NeedLogin(j.password_set !== false, j.recover);
  if (!r.ok) throw Object.assign(new Error(j.error || "Errore " + r.status), { code: j.code, wrong: j.wrong });
  return j;
}

// Chiede di nuovo la password prima di una modifica fatta da fuori casa, o di toccare una chiave.
function reauth(key) {
  return new Promise((ok, no) => {
    const pw = el("input", { type: "password", id: "again", autocomplete: "current-password", required: true }), say = el("div", { class: "mute", role: "alert" });
    const d = el("dialog", { "aria-labelledby": "again-l" }, el("form", { onsubmit: async e => {
      e.preventDefault();
      try { await api("/api/reauth", { password: pw.value }); d.returnValue = "ok"; d.close("ok"); } catch (x) { say.textContent = x.message; pw.select(); }
    } }, el("label", { for: "again", id: "again-l" }, key ? "Per cambiare la chiave, conferma con la password" : "Sei fuori casa: conferma con la password"), pw, say,
      el("div", { class: "two" }, el("button", { type: "button", onclick: () => d.close("") }, "Annulla"), el("button", { class: "main" }, "Conferma"))));
    d.addEventListener("close", () => { d.remove(); d.returnValue === "ok" ? ok() : no(new Error("Modifica annullata.")); });
    document.body.append(d); d.showModal();
  });
}
let caps = null;
const getCaps = async () => { caps = await api("/api/caps"); keep.clear(); for (const n of caps.names || []) keep.add(n); return caps; };
// Pulsante che esegue un'azione, mostra l'attesa e poi ridisegna.
function act(label, cls, fn, where) {
  return el("button", { type: "button", class: cls, onclick: async e => {
    const b = e.currentTarget, t = b.textContent; b.disabled = true; b.textContent = "Attendi…";
    try { await fn(); } catch (x) { b.disabled = false; b.textContent = t; fail(x, where); }
  } }, label);
}
// OPNsense scrive «3 days, 04:12:10».
const since = t => { const m = /^(?:(\d+) days?,\s*)?(\d+):(\d+)/.exec(t || ""); return !m ? t || "n.d." : m[1] ? (m[1] === "1" ? "1 giorno" : m[1] + " giorni") + ", " + +m[2] + " h" : +m[2] ? +m[2] + " h " + +m[3] + " min" : +m[3] + " min"; };
const hold = (mac, mode, minutes) => api("/api/hold", { mac, mode, minutes });
const off = cmd => el("div", { class: "card" }, el("div", {}, "Non è ancora attivo. Nella shell di Proxmox, con l'ID del container al posto di ID:"), el("code", {}, `pct exec ID -- /usr/local/sbin/ezyopn ${cmd}`));

function chart(hours, what = "Blocchi", show = num) {
  const NS = "http://www.w3.org/2000/svg", s = document.createElementNS(NS, "svg"), max = Math.max(1, ...hours.map(h => h.n));
  const top = hours.reduce((a, b) => b.n > a.n ? b : a);
  s.setAttribute("viewBox", "0 0 240 76"); s.setAttribute("preserveAspectRatio", "none"); s.setAttribute("class", "chart"); s.setAttribute("role", "img");
  s.setAttribute("aria-label", top.n ? `${what} per ora, massimo ${show(top.n)} alle ${hour(top.t)}` : "Nessun dato");
  hours.forEach((h, i) => {
    const r = document.createElementNS(NS, "rect"), H = h.n ? Math.max(3, 76 * h.n / max) : 2;
    for (const [k, v] of Object.entries({ x: i * 10 + 1, y: 76 - H, width: 8, height: H, rx: 1.5, fill: h.n && h === top ? "#FF9A5C" : "#6FA8FF" })) r.setAttribute(k, v);
    s.append(r);
  });
  return s;
}

// Icone: quelle del menu, più poche altre.
const PATHS = { review: "M8 5H5.5v15h13V5H16M8.5 3.5h7v3.500h-7zM8.500 13.500l2.500 2.500 4.500-5", guard: "M7.5 11V8a4.5 4.5 0 0 1 9 0v3M5 11h14v9H5zM12 14.5v2.5", impostors: "M3 7c3-1.5 6-1.5 9 0 3-1.5 6-1.5 9 0 0 6-1.5 9-4.5 9-2 0-3-1.5-4.5-1.5S9.5 16 7.5 16C4.5 16 3 13 3 7zM6.5 10.5h3M14.5 10.5h3", mirror: "M2.5 12S6 5.5 12 5.5 21.5 12 21.5 12 18 18.5 12 18.5 2.5 12 2.5 12zM12 9a3 3 0 100 6 3 3 0 000-6z", full: "M4 9V4h5M15 4h5v5M20 15v5h-5M9 20H4v-5", down: "M12 4v15M6 13l6 6 6-6", up: "M12 20V5M6 11l6-6 6 6", memory: "M7 7h10v10H7zM10 3v4M14 3v4M10 17v4M14 17v4M3 10h4M3 14h4M17 10h4M17 14h4", clock: "M12 3a9 9 0 100 18 9 9 0 000-18zM12 7.5V12l3 2", send: "M4 15v5h16v-5M12 4v11M8 8l4-4 4 4", note: "M6 3h9l4 4v14H6zM9.5 11h6M9.5 15h6", stop: "M12 3a9 9 0 100 18 9 9 0 000-18zM5.7 5.7l12.6 12.6", update: "M20 11a8 8 0 00-14.5-4M4 4v4h4M4 13a8 8 0 0014.5 4M20 20v-4h-4" };
function ico(k, cls = "") {
  let s = document.querySelector(`nav a[href="#${k}"] svg`)?.cloneNode(true);
  if (!s) {
    const NS = "http://www.w3.org/2000/svg", p = document.createElementNS(NS, "path");
    s = document.createElementNS(NS, "svg"); s.setAttribute("viewBox", "0 0 24 24"); s.setAttribute("aria-hidden", "true"); p.setAttribute("d", PATHS[k]); s.append(p);
  }
  return el("span", { class: ("ico " + cls).trim() }, s);
}
const strip = (icon, text, href, cls) => el("a", { class: cls + " strip", href }, ico(icon, cls.includes("warn") ? "bad" : "solid"), el("b", {}, text), "›");
const fact = (icon, a, b, x, more) => el("div", { class: "row" }, ico(icon, "off"), el("div", { class: "grow" }, el("b", {}, a), b ? el("small", {}, b) : null, more), el("div", { class: "num" }, x));
// Riquadro di stato: icona, nome, parola che dice com'è, e i dettagli.
const lamp = (href, icon, cls, title, state, lines) => el("a", { class: "lamp " + cls, href }, el("div", { class: "row1" }, ico(icon, cls), el("i", { class: "led" })), el("div", { class: "mute" }, title), el("b", {}, state), ...lines.filter(Boolean).map(x => el("small", {}, x)));

const deviceRow = d => el("a", { class: "row", href: "#device/" + encodeURIComponent(d.mac) },
  el("div", {}, el("b", {}, name(d)), el("small", {}, [d.guess, d.interface, name(d) !== d.ip && d.ip, d.safe && "intoccabile"].filter(Boolean).join(", "))),
  el("div", { class: "num" }, d.quarantine ? "Quarantena" : d.hold === "pause" ? "In pausa" : d.hold === "slow" ? "Rallentato" : d.hold ? "Bloccato" : d.online ? "Collegato" : "Assente", el("small", {}, d.blocked ? num(d.blocked) + " bloccati" : "")));

const pages = {
  async home() {
    const [h] = await Promise.all([api("/api/home"), getCaps()]), f = h.status.firewall, s = h.status.siem, t = h.traffic, tot = h.hours.reduce((a, x) => a + x.n, 0);
    const siem = !s.enabled ? "Non configurato" : s.error ? "Non raggiungibile" : s.last_ok ? "Collegato" : "In attesa del primo evento", l = h.line;
    const hours = t ? t.hours.map(x => ({ t: x.t, n: x.down + x.up })) : h.hours;
    return [
      el("div", { class: "head" }, el("div", {}, el("h1", {}, f.name),
        el("div", { class: "mute" }, f.connected ? "OPNsense, collegato" : "OPNsense, non collegato")),
        el("button", { onclick: logout }, "Esci")),
      !f.connected && el("div", { class: "warn", role: "status" }, f.last_sync ? `OPNsense non risponde. Dati fermi a ${when(f.last_sync)}.` : "OPNsense non ha ancora risposto. Controlla indirizzo, impronta e chiave."),
      l?.down ? strip("line", "Internet non funziona. Vedi da quando", "#line", "warn") : null,
      caps.proposals ? strip("claude", caps.proposals === 1 ? "Una proposta di Claude da approvare" : `${caps.proposals} proposte di Claude da approvare`, "#proposals", "pale") : null,
      caps.review ? strip("review", caps.review === 1 ? "Una difesa da rivedere" : `${caps.review} difese da rivedere`, "#review", "pale") : null,
      h.broken.length ? strip("status", h.broken.length === 1 ? h.broken[0] + ": non funziona. Vedi perché" : `${h.broken.length} funzioni si sono fermate. Vedi quali`, "#status", "warn") : null,
      caps.update ? strip("update", "È pronta una nuova versione di EzyOpn", "#update", "pale") : null,
      h.brief ? el("div", { class: "card" }, el("details", {}, el("summary", { class: "brief" }, ico("note", "solid"), el("b", {}, "Riepilogo di oggi"), h.brief.text ? el("div", { class: "says" }, h.brief.text) : null), h.brief.text && caps.sentry ? el("a", { class: "mute", href: "#claude" }, "Scritto dalla Sentinella. Vedi il rapporto") : null, el("ul", {}, ...JSON.parse(h.brief.facts).map(x => el("li", {}, x)))),
        el("label", { class: "pick" }, el("input", { type: "checkbox", onchange: async e => { e.target.disabled = true; try { await api("/api/brief/read", { day: h.brief.day }); await show(); } catch (x) { e.target.checked = e.target.disabled = false; e.target.setCustomValidity(x.message); e.target.reportValidity(); } } }), el("span", {}, "Letto, cancellalo"))) : null,
      el("div", { class: h.vpn || h.phone || h.wifi ? "two" : "stackless" }, lineLamp(h), h.vpn ? vpnLamp(h.vpn) : null, h.phone ? phoneLamp(h.phone) : null, h.wifi ? wifiLamp(h.wifi) : null),
      el("a", { class: "card dark", href: t ? "#traffic" : "#stats/firewall" }, el("div", { class: "two" },
        el("div", {}, el("div", { class: "mute key" }, ico(t ? "down" : "stop", "bare"), t ? "Scaricati, 24 ore" : "Collegamenti bloccati, 24 ore"), el("div", { class: "big" }, t ? size(t.down) : num(tot))),
        t ? el("div", {}, el("div", { class: "mute key" }, ico("up", "bare"), "Inviati"), el("div", { class: "big" }, size(t.up))) : null),
        chart(hours, t ? "Traffico" : "Blocchi", t ? size : num), el("div", { class: "axis" }, ...[0, 6, 12, 18].map(i => el("span", {}, hour(hours[i].t))), el("span", {}, "adesso")),
        t?.error ? el("div", { class: "mute" }, "Misura ferma: " + t.error) : null),
      el("div", { class: "tiles" },
        el("a", { class: "tile", href: "#devices" }, ico("devices"), el("strong", {}, num(h.devices.online)), "collegati"),
        el("a", { class: "tile", href: "#stats/firewall" }, ico("stop"), el("strong", {}, num(tot)), "blocchi"),
        el("a", { class: "tile" + (h.alarms ? " warm" : ""), href: "#alarms" }, ico("alarms", h.alarms ? "bad" : ""), el("strong", {}, num(h.alarms)), "da vedere")),
      el("div", { class: "card list" },
        fact("send", s.plugin ? "Registro degli eventi" : "SIEM", !s.enabled ? "Facoltativo" : s.queued || s.dropped ? `${num(s.queued)} in coda, ${num(s.dropped)} persi` : `${num(s.sent)} eventi inviati dall'avvio`, siem),
        fact("memory", "Memoria del firewall", f.loadavg ? "Carico " + f.loadavg.split(/,\s*/).map(x => Number(x).toLocaleString(LOC, { minimumFractionDigits: 2 })).join(" · ") : "", f.mem_usage == null ? "n.d." : num(f.mem_usage) + "%", f.mem_usage == null ? null : el("progress", { max: 100, value: f.mem_usage, "aria-hidden": "true" })),
        fact("clock", "Acceso da", "", since(f.uptime)))];
  },
  async devices() {
    const all = await api("/api/devices"), groups = ["Tutti", "Collegati", ...new Set(all.map(d => d.interface).filter(Boolean))];
    if (!groups.includes(filter)) filter = "Tutti";
    const list = all.filter(d => filter === "Tutti" || (filter === "Collegati" ? d.online : d.interface === filter));
    const rows = new Map(), sift = () => { const w = find.toLowerCase().split(/\s+/).filter(Boolean); let n = 0; for (const [d, r] of rows) { const t = [name(d), d.name, d.vendor, d.guess, d.interface, d.ip, d.mac].join(" ").toLowerCase(); r.hidden = !w.every(x => t.includes(x)); n += !r.hidden; } none.hidden = n > 0; }, none = el("div", { class: "mute", hidden: true }, "Nessun dispositivo con questo testo.");
    const seek = el("input", { type: "search", class: "find", value: find, placeholder: "Cerca per nome, marca o indirizzo", "aria-label": "Cerca un dispositivo", autocomplete: "off", oninput: e => { find = e.target.value; sift(); } });
    for (const d of list) rows.set(d, deviceRow(d));
    sift();
    return [el("h1", {}, "Dispositivi"), all.length > 8 ? seek : null,
      el("div", { class: "chips" }, ...groups.map(g => el("button", { "aria-pressed": String(g === filter), onclick: () => { filter = g; show(); } }, g))),
      list.length ? el("div", { class: "card list" }, ...rows.values(), none)
        : el("div", { class: "card" }, "Nessun dispositivo qui.")];
  },
  async device(mac) {
    const [d, , t, ppl] = await Promise.all([api("/api/device?mac=" + encodeURIComponent(mac)), getCaps(), api("/api/traffic?mac=" + encodeURIComponent(mac)).catch(() => null), api("/api/people")]);
    const fx = caps.control ? await api("/api/fixed?mac=" + encodeURIComponent(mac)).catch(() => null) : null;
    const mine = ppl.groups.filter(g => g.macs.includes(mac));
    const input = el("input", { id: "nm", maxlength: 40, value: d.custom_name || "", placeholder: d.name || "Per esempio: TV soggiorno", autocomplete: "off" });
    const say = el("div", { class: "mute", role: "status" });
    return [el("a", { class: "back", href: "#devices" }, "Tutti i dispositivi"),
      el("div", { class: "head" }, el("div", {}, el("h1", {}, name(d)), el("div", { class: "mute" }, d.online ? "Collegato" : "Assente, visto " + when(d.last_seen)))),
      ...(d.emergency ? [] : holdCard(d)), rescueCard(d),
      ...mine.map(g => el("a", { class: "card row1", href: "#group/" + g.id }, el("div", {}, el("b", {}, g.name), el("div", { class: "mute" }, groupState(g))), "›")),
      el("form", { class: "card", onsubmit: async e => {
        e.preventDefault();
        try { await api("/api/device", { mac: d.mac, name: input.value }); input.blur(); show(); } catch (x) { fail(x, say); }
      } }, el("label", { for: "nm" }, "Nome"), input, d.custom_name && d.name ? el("div", { class: "mute" }, "Lascia vuoto per usare «" + d.name + "»") : null, el("button", { class: "main" }, "Salva nome"), say),
      spotCard(d), wifiHelp(d), banCard(d), traitCard(d), fx ? fixedCard(d, fx) : null, noteCard(d), !d.online ? wakeCard(d) : null,
      el("div", { class: "card list" }, info("Indirizzo", d.mac, d.ip || "n.d."), info("Rete", "", d.interface || "n.d."), d.name && d.name_from ? info(d.name_from === "dns" ? "Nome nel DNS" : "Nome nel DHCP", { list: "dall'elenco di OPNsense", said: "come si presenta lui", dns: "da OPNsense" }[d.name_from], d.called || d.name) : null, info("Produttore", "", d.random_mac ? "MAC casuale" : d.vendor || "Sconosciuto"), d.guess ? info(d.guess_score > 75 ? "Quasi certamente è" : d.guess_score > 50 ? "Probabilmente è" : "Forse è", [d.guess_kind !== d.guess && d.guess_kind, d.guess_from === "mac" ? "dedotto solo dal produttore" : "da come si presenta in rete"].filter(Boolean).join(", "), d.guess) : null, info("Prima volta", "", when(d.first_seen))),
      ...lifeCards(d.life),
      t ? el("h2", {}, `Traffico, 24 ore: ${size(t.down)} scaricati, ${size(t.up)} inviati`) : null,
      t?.top.length ? el("div", { class: "card list" }, ...t.top.map(x => info(site(x), x.name && x.dst, size(x.down + x.up)))) : null,
      t?.top.length ? el("a", { class: "card row1", href: "#where/" + encodeURIComponent(d.mac) }, el("div", {}, el("b", {}, "Dove va il traffico"), el("div", { class: "mute" }, "Tutte le destinazioni, anche solo quelle in uscita")), "›") : null,
      caps.logs ? el("a", { class: "card row1", href: "#logs/" + encodeURIComponent(d.mac) }, el("div", {}, el("b", {}, "Registro"), el("div", { class: "mute" }, "Tutti i suoi blocchi e allarmi")), "›") : null,
      caps.apps ? el("a", { class: "card row1", href: "#apps/" + encodeURIComponent(d.mac) }, el("b", {}, "App usate"), "›") : null,
      el("a", { class: "card row1", href: "#scan/" + encodeURIComponent(d.mac) }, el("div", {}, el("b", {}, "Controllo di sicurezza"), el("div", { class: "mute" }, "Cerca falle note e password di fabbrica")), "›"),
      caps.control ? el("a", { class: "card row1", href: "#sites/" + encodeURIComponent(d.mac) }, el("b", {}, "Siti visitati"), "›") : null,
      el("h2", {}, "Bloccati nelle ultime 24 ore"),
      d.destinations.length ? el("div", { class: "card list" }, ...d.destinations.map(x => info(x.dst || "Altre destinazioni", x.port ? "Porta " + x.port : "", num(x.n))))
        : el("div", { class: "card" }, "Nessun collegamento bloccato.")];
  },
  async alarms() {
    const [a] = await Promise.all([api("/api/alarms"), getCaps()]), open = a.filter(x => !x.handled).length;
    return [el("div", { class: "head" }, el("div", {}, el("h1", {}, "Allarmi"), el("div", { class: "mute" }, open ? open + " da vedere" : "Tutto visto")), el("a", { class: "btn main", href: "#habits" }, "Scegli")),
      ...(a.length ? a.map(x => el("div", { class: "card" + (x.handled ? " done" : "") },
        el("div", {}, el("div", { class: "mute" }, when(x.ts)), x.mac ? el("a", { class: "name", href: "#device/" + encodeURIComponent(x.mac) }, name(x)) : null,
          el("div", { class: x.mac ? "mute" : "name" }, x.kind === "new_device" ? (x.quarantine ? "Nuovo dispositivo, in quarantena" : "Nuovo dispositivo in rete") + (x.ip ? ", " + x.ip : "") + (x.random_mac ? ", MAC casuale" : "") + (x.guess ? ". Sembra: " + x.guess : "") + (x.same ? `. Ne hai già ${x.same} della stessa marca` : "") : x.message),
          x.before.length ? el("details", { open: true }, el("summary", {}, "Nella mezz'ora prima"), ...x.before.map(b => el("div", { class: "row" }, el("div", {}, el("small", {}, when(b.ts)), b.text)))) : null),
        x.handled ? null : x.kind === "site" ? siteAlarm(x) : x.kind === "threat" && x.about && caps.control ? threatAlarm(x) : x.quarantine ? el("div", { class: "two" }, act("Accetta", "main", async () => { await api("/api/accept", { mac: x.mac }); show(); }), act("Lascia isolato", "", async () => { await api("/api/alarm", { id: x.id }); show(); }))
          : !x.mac ? act("Segna come visto", "", async () => { await api("/api/alarm", { id: x.id }); show(); }) : el("div", { class: caps.control && !x.hold && !x.safe ? "two" : "" },
          caps.control && !x.hold && !x.safe ? act("Blocca", "stop", async () => { await hold(x.mac, "block"); await api("/api/alarm", { id: x.id }); show(); }) : null,
          act(caps.control && !x.hold && !x.safe ? "Ignora allarme" : "Segna come visto", "", async () => { await api("/api/alarm", { id: x.id }); show(); })),
        verified(x), x.kind !== "vpn" && x.about && caps.control && !x.handled ? keepIn(x.about.site || x.about.ip) : null,
        x.mute && !x.handled ? act(x.mac ? "Ignora sempre su questo dispositivo" : "Ignora sempre", "", async () => { await api("/api/mute", { id: x.id }); show(); }) : null,
        investigateButton(x)))
        : [el("div", { class: "card" }, "Nessun allarme. Ti avviso qui di dispositivi nuovi, comportamenti insoliti e interruzioni.")])];
  },
  async rules() {
    await getCaps();
    if (!caps.control) return [el("h1", {}, "Regole"), off("--enable-control")];
    const { rules, history, cleanup } = await api("/api/rules");
    return [el("div", { class: "head" }, el("h1", {}, "Regole"), el("button", { class: "main", onclick: () => { draft = blank(); location.hash = "rule"; } }, "Nuova")),
      caps.control_error && el("div", { class: "warn", role: "status" }, "Modifiche non disponibili: " + caps.control_error),
      cleanup.length ? el("details", { class: "card pale" }, el("summary", {}, el("b", {}, cleanup.length === 1 ? "Una regola da rivedere" : cleanup.length + " regole da rivedere")),
        ...cleanup.map(c => el("div", {}, el("b", {}, c.sentence), el("div", { class: "mute" }, c.why), act("Elimina", "", async () => { if (!confirm("Eliminare questa regola?\n\n" + c.sentence)) return show(); await api("/api/rule/delete", { id: c.id }); show(); })))) : null,
      ...(rules.length ? rules.map(r => el("div", { class: "card" + (r.active ? "" : " done") },
        el("div", {}, el("b", {}, r.sentence), el("div", { class: "mute" }, r.missing ? "Eliminata da OPNsense: toglila anche qui" : r.trial_left != null ? "In prova" : r.by_mode ? "Accesa dalla modalità" : !r.active ? "Spenta" : r.scheduled && !r.running ? "Accesa, fuori orario" : "Attiva")),
        r.trial_left != null ? trial(r) : el("div", { class: "two" },
          r.missing ? null : act(r.active ? "Spegni" : "Accendi", "", async () => { await api("/api/rule/toggle", { id: r.id, on: !r.active }); show(); }),
          act("Elimina", "", async () => { if (!confirm("Eliminare questa regola?\n\n" + r.sentence)) return show(); await api("/api/rule/delete", { id: r.id }); show(); }))))
        : [el("div", { class: "card" }, "Nessuna regola. Con «Nuova» ne crei una in pochi passi.")]),
      history.length ? el("h2", {}, "Ultime modifiche") : null,
      history.length ? el("div", { class: "card list" }, ...history.map(h => el("div", { class: "row" }, el("div", {}, el("small", {}, when(h.ts) + (h.who === "app" ? "" : ", " + h.who)), h.message)))) : null];
  },
  async rule() { await getCaps(); if (!caps.control) return pages.rules(); draft ||= blank(); return wizard(); },
  async ettore() {
    await getCaps();
    if (!caps.ai) return [el("h1", {}, "Ettore"), off("--enable-ai")];
    return chat();
  }
};

// --- pausa e blocco
function holdCard(d) {
  if (!caps.control || d.safe) return [];
  if (d.quarantine) return [el("div", { class: "state" }, el("div", {}, el("b", {}, "In quarantena"), el("div", {}, "È nuovo: non usa Internet e non raggiunge le altre reti.")),
    act("Accetta", "dark", async () => { await api("/api/accept", { mac: d.mac }); show(); }))];
  const say = el("div", { class: "mute", role: "alert" }), go = (m, t) => async () => { const r = await hold(d.mac, m, t); await show(); if (r.closed === false) fail(new Error("Fatto, ma i collegamenti già aperti possono durare ancora qualche minuto.")); };
  if (d.hold) return [el("div", { class: "state" }, el("div", {}, el("b", {}, d.hold === "pause" ? "Internet in pausa" : d.hold === "slow" ? "Linea lenta" : "Bloccato"),
    el("div", {}, d.hold_until ? "Fino a " + when(d.hold_until) : "Finché non lo riattivi tu")), act("Riattiva", "dark", go(null), say), say)];
  return [el("div", { class: "card" }, el("b", {}, "Metti Internet in pausa"),
    el("div", { class: "opts" }, act("30 minuti", "", go("pause", 30), say), act("1 ora", "", go("pause", 60), say), act("3 ore", "", go("pause", 180), say), act("Senza scadenza", "", go("pause"), say)),
    el("details", { class: "keep" }, el("summary", {}, "Oppure rallenta la linea"), el("div", { class: "mute" }, "Un megabit al secondo: i messaggi passano, video e giochi no."), el("div", { class: "opts" }, act("1 ora", "", go("slow", 60), say), act("3 ore", "", go("slow", 180), say), act("Senza scadenza", "", go("slow"), say))),
    act("Blocca del tutto", "stop", async () => { if (!confirm(`Bloccare ${name(d)}?\n\nNon potrà usare Internet né raggiungere le altre reti.`)) return show(); await go("block")(); }, say), say)];
}
function trial(r, end_, undo = "Annulla regola") {
  const t = el("div", { class: "mute" }), end = Date.now() + r.trial_left * 1000;
  const tick = () => { const s = Math.max(0, Math.round((end - Date.now()) / 1000)); t.textContent = `Funziona tutto? Senza conferma si spegne tra ${Math.floor(s / 60)}:${String(s % 60).padStart(2, "0")}`; if (t.isConnected && s) setTimeout(tick, 1000); };
  setTimeout(tick); tick();
  return el("div", { class: "card pale" }, t, el("div", { class: "two" }, act("Conferma", "main", end_ ? end_(true) : async () => { await api("/api/rule/confirm", { id: r.id }); show(); }),
    act(undo, "", end_ ? end_(false) : async () => { await api("/api/rule/delete", { id: r.id }); show(); })));
}

// --- procedura guidata
let draft = null;
const blank = () => ({ step: 0, action: "block", who: "devices", macs: [], net: "", to: "internet", toNet: "", list: "", key: "", ports: "all", port: "", timed: false, days: [0, 1, 2, 3, 4, 5, 6], from: "22:00", until: "07:00" });
const toSpec = d => ({ action: d.action, who: d.who === "devices" ? { type: "devices", macs: d.macs } : { type: "network", net: d.net },
  what: d.to === "internet" ? { type: "internet" } : d.to === "network" ? { type: "network", net: d.toNet } : d.to === "list" ? { type: "list", list: d.key } : { type: "address", list: d.list.split(/[\s,]+/).filter(Boolean) },
  ports: d.ports === "custom" ? d.port.trim() : d.ports, when: d.timed ? { days: d.days, from: d.from, to: d.until } : null });
function fromSpec(s) {
  const known = ["all", "web", "dns"].includes(s.ports), w = s.when;
  return { ...blank(), step: 4, action: s.action, who: s.who.type, macs: s.who.macs || [], net: s.who.net || "", to: s.what.type, toNet: s.what.net || "", list: s.what.type === "address" ? s.what.list.join("\n") : "", key: s.what.type === "list" ? s.what.list : "",
    ports: known ? s.ports : "custom", port: known ? "" : s.ports, timed: !!w, ...(w && { days: w.days, from: w.from, until: w.to }) };
}
function opts(items, cur, set) { return el("div", { class: "opts" }, ...items.map(([v, t]) => el("button", { type: "button", "aria-pressed": String(Array.isArray(cur) ? cur.includes(v) : v === cur), onclick: () => { set(v); show(); } }, t))); }
async function wizard() {
  const d = draft, nets = Object.entries(caps.nets), last = d.step === 4, say = el("div", { class: "mute", role: "alert" });
  const titles = ["Cosa vuoi fare?", "Per chi?", "Verso dove?", "Quando?", "Controlla e applica"], body = [];
  let ready = true;
  if (d.step === 0) body.push(el("div", { class: "card" }, opts([["block", "Blocca"], ["pass", "Consenti"]], d.action, v => d.action = v),
    el("div", { class: "mute" }, d.action === "block" ? "Impedisce i collegamenti che scegli." : "Crea un'eccezione: passa anche se un'altra regola lo bloccherebbe. Non vale per i dispositivi in pausa o bloccati.")));
  if (d.step === 1) {
    body.push(el("div", { class: "card" }, opts([["devices", "Dispositivi"], ["network", "Un'intera rete"]], d.who, v => d.who = v)));
    if (d.who === "network") { body.push(el("div", { class: "card" }, opts(nets, d.net, v => d.net = v))); ready = !!d.net; }
    else {
      const all = await api("/api/devices");
      const { groups } = await api("/api/people");
      if (groups.length) body.push(el("div", { class: "card" }, el("b", {}, "Scegli un gruppo"), el("div", { class: "opts" }, ...groups.map(g => el("button", { type: "button", onclick: () => { d.macs = [...new Set([...d.macs, ...g.macs])]; show(); } }, g.name)))));
      body.push(el("div", { class: "card list" }, ...all.map(x => el("label", { class: "pick" }, el("input", { type: "checkbox", checked: d.macs.includes(x.mac), onchange: e => {
        d.macs = e.target.checked ? [...d.macs, x.mac] : d.macs.filter(m => m !== x.mac); next.disabled = !d.macs.length;
      } }), el("span", {}, name(x), el("small", {}, [x.interface, x.ip].filter(Boolean).join(", ")))))));
      ready = d.macs.length > 0;
    }
  }
  if (d.step === 2) {
    const kind = [["internet", "Internet"], ["network", "Un'altra rete"], ["address", "Siti o indirizzi"], ...(d.action === "block" ? [["list", "Un elenco"]] : [])];
    if (d.to === "list" && d.action !== "block") d.to = "internet";
    const lists = d.to === "list" ? (await api("/api/watch")).lists : [];
    body.push(el("div", { class: "card" }, opts(kind, d.to, v => d.to = v),
      d.to === "network" ? opts(nets.filter(([k]) => d.who !== "network" || k !== d.net), d.toNet, v => d.toNet = v) : null,
      d.to === "address" ? el("label", { for: "ad" }, "Uno per riga: IP, rete o nome del sito") : null,
      d.to === "address" ? el("textarea", { id: "ad", autocapitalize: "none", spellcheck: "false", oninput: e => { d.list = e.target.value; next.disabled = !d.list.trim(); } }, d.list) : null,
      d.to === "list" ? opts(lists.map(l => [l.key, l.name]), d.key, v => d.key = v) : null,
      d.to === "list" ? el("div", { class: "mute" }, "Gli elenchi si creano e si modificano in Allarmi, Scegli, Siti da controllare.") : null));
    if (d.to !== "list") body.push(el("div", { class: "card" }, el("b", {}, "Porte"), opts([["all", "Tutte"], ["web", "Web"], ["dns", "DNS"], ["custom", "Altra"]], d.ports, v => d.ports = v),
      d.ports === "custom" ? el("label", { for: "po" }, "Numero o intervallo, per esempio 5000-5010") : null,
      d.ports === "custom" ? el("input", { id: "po", inputmode: "numeric", value: d.port, oninput: e => { d.port = e.target.value; } }) : null));
    ready = d.to === "internet" || (d.to === "network" ? !!d.toNet : d.to === "list" ? !!d.key : !!d.list.trim());
  }
  if (d.step === 3) body.push(el("div", { class: "card" }, opts([[false, "Sempre"], [true, "A orari"]], d.timed, v => d.timed = v), ...(d.timed ? [
    opts(["Lun", "Mar", "Mer", "Gio", "Ven", "Sab", "Dom"].map((t, i) => [i, t]), d.days, v => { d.days = d.days.includes(v) ? d.days.filter(x => x !== v) : [...d.days, v]; }),
    el("div", { class: "two" }, el("div", {}, el("label", { for: "t1" }, "Dalle"), el("input", { id: "t1", type: "time", value: d.from, onchange: e => d.from = e.target.value })),
      el("div", {}, el("label", { for: "t2" }, "Alle"), el("input", { id: "t2", type: "time", value: d.until, onchange: e => d.until = e.target.value }))),
    el("div", { class: "mute" }, "Se finisce dopo mezzanotte, conta il giorno in cui comincia.")] : [])));
  if (d.step === 3 && d.timed) ready = d.days.length > 0;
  if (last) {
    try {
      const p = await api("/api/rule/preview", { spec: toSpec(d) });
      body.push(el("div", { class: "card" }, el("b", {}, p.sentence)), el("div", { class: "card pale" }, el("b", {}, "Cosa cambia in OPNsense"), el("ul", {}, ...p.effects.map(t => el("li", {}, t)))),
        el("div", { class: "mute" }, `La regola parte in prova: se non la confermi entro ${p.trial} minuti si spegne da sola.`));
    } catch (x) { if (x instanceof NeedLogin) throw x; ready = false; body.push(el("div", { class: "warn", role: "alert" }, x.message)); }
  }
  const next = last ? act("Applica in prova", "main", async () => { await api("/api/rule/add", { spec: toSpec(d) }); draft = null; location.hash = "rules"; }, say)
    : el("button", { type: "button", class: "main", onclick: () => { d.step++; show(true); } }, "Avanti");
  next.disabled = !ready;
  return [el("a", { class: "back", href: "#rules", onclick: () => { draft = null; } }, "Annulla"), el("div", { class: "steps", "aria-hidden": "true" }, ...titles.map((_, i) => el("i", { class: i <= d.step ? "on" : "" }))),
    el("div", {}, el("div", { class: "mute" }, `Passo ${d.step + 1} di 5`), el("h1", {}, titles[d.step])), ...body, say,
    el("div", { class: "two" }, el("button", { type: "button", disabled: d.step === 0, onclick: () => { d.step--; show(true); } }, "Indietro"), next)];
}

// --- Ettore
let turns = [], waiting = false;
function askEttore(text) { if (waiting) return; turns.push({ role: "user", content: text }); if (location.hash !== "#ettore") location.hash = "ettore"; send(); }
async function send() {
  waiting = true; show();
  const list = turns.filter(t => !t.error).slice(-9).map(t => ({ role: t.role, content: t.content }));
  while (list.length && list[0].role !== "user") list.shift();
  try { const r = await api("/api/ask", { turns: list }); turns.push({ role: "assistant", content: r.reply, ...r }); }
  catch (x) { if (x instanceof NeedLogin) { waiting = false; return fail(x); } turns.push({ role: "assistant", content: x.message, error: true }); }
  waiting = false;
  if (location.hash === "#ettore") { await show(); scrollTo(0, document.body.scrollHeight); }
}
function chat() {
  const box = el("textarea", { id: "q", placeholder: "Per esempio: blocca Internet alla TV dalle 22 alle 7", maxlength: 2000, onkeydown: e => { if (e.key === "Enter" && !e.shiftKey && !e.isComposing) { e.preventDefault(); go(); } } });
  const go = () => { const t = box.value.trim(); if (t && !waiting) askEttore(t); };
  const ideas = ["Cosa è successo oggi nella rete?", "Quale dispositivo si comporta in modo strano?", "Metti in pausa un dispositivo per un'ora", "Crea una regola per la notte"];
  return [el("div", { class: "head" }, el("div", {}, el("h1", {}, "Ettore"), el("div", { class: "mute" }, caps.ai + (caps.ai_cloud ? ", servizio online" : ", sulla tua rete"))),
      turns.length ? el("button", { disabled: waiting, onclick: () => { turns = []; show(); } }, "Ricomincia") : null),
    !turns.length ? el("div", { class: "card" }, el("div", {}, "Chiedimi della rete o dimmi che regola ti serve. Propongo io, decidi tu."), el("div", { class: "opts" }, ...ideas.map(t => el("button", { onclick: () => askEttore(t) }, t)))) : null,
    ...turns.map(t => t.role === "user" ? el("div", { class: "mine" }, t.content) : el("div", { class: "card" }, el("div", { class: "says" }, t.content), t.note ? el("div", { class: "warn" }, t.note) : null,
      t.rule ? el("div", { class: "card pale" }, el("b", {}, t.rule.sentence), el("ul", {}, ...t.rule.effects.map(x => el("li", {}, x))),
        el("button", { class: "main", onclick: () => { draft = fromSpec(t.rule.spec); location.hash = "rule"; } }, "Controlla e applica")) : null,
      t.pause ? el("div", { class: "card pale" }, el("b", {}, `Internet in pausa per ${t.pause.name}` + (t.pause.minutes ? `, ${t.pause.minutes} minuti` : ", senza scadenza")),
        t.done ? "Fatto." : act("Metti in pausa", "main", async () => { await hold(t.pause.mac, "pause", t.pause.minutes); t.done = true; show(); })) : null)),
    waiting ? el("div", { class: "card mute", role: "status" }, "Ettore sta pensando…") : null,
    el("form", { class: "card", onsubmit: e => { e.preventDefault(); go(); } }, el("label", { for: "q" }, "Scrivi a Ettore"), box, el("button", { class: "main", disabled: waiting }, "Invia"),
      el("div", { class: "mute" }, "Può sbagliare: controlla prima di applicare."))];
}
function info(a, b, c) { return el("div", { class: "row" }, el("div", {}, el("b", {}, a), b ? el("small", {}, b) : null), el("div", { class: "num" }, c)); }

const codeBox = id => el("input", { id, inputmode: "text", autocomplete: "one-time-code", autocapitalize: "none", spellcheck: "false", maxlength: 20, placeholder: "123456" });
// Scelta di una password nuova: `first` è ciò che la autorizza, `two` dice se chiedere subito anche il codice del telefono.
function newPass(first, two, send, done, close) {
  const field = id => el("input", { id, type: "password", autocomplete: "new-password", required: true, minlength: 12, maxlength: 256 }), one = field("pnew"), again = field("pagain"), code = codeBox("pcode"), say = el("div", { class: "mute", role: "alert" });
  const more = el("div", { class: "stack", hidden: !two }, el("label", { for: "pcode" }, "Codice della verifica in due passaggi"), code), go = el("button", { class: "main" }, "Cambia password");
  code.required = !!two;
  return el("form", { class: "card", onsubmit: async e => {
    e.preventDefault(); say.textContent = "";
    if (one.value !== again.value) { say.textContent = "Le due password nuove sono diverse."; again.select(); return; }
    go.disabled = true;
    try { await send({ new: one.value, code: code.value }); await done(); }
    catch (x) { go.disabled = false; code.value = ""; if (x.code) { more.hidden = false; code.required = true; code.focus(); } say.textContent = x.code && !x.wrong ? "Scrivi anche il codice della verifica in due passaggi." : x.message; }
  } }, ...first, el("label", { for: "pnew" }, "Nuova password"), one, el("div", { class: "mute" }, "Almeno 12 caratteri. EzyOpn controlla che non sia tra quelle già rubate, senza mandarla fuori."), el("label", { for: "pagain" }, "Ripeti la nuova password"), again, more, go, say, close ? el("button", { type: "button", onclick: close }, "Annulla") : null);
}
const oldPass = () => el("input", { id: "pold", type: "password", autocomplete: "current-password", required: true });
const fromShell = () => [el("div", {}, "Dalla shell di Proxmox, con l'ID del container al posto di ID:"), el("pre", {}, "pct exec ID -- /usr/local/sbin/ezyopn --set-password")];
function login(set, recover) {
  nav.hidden = true;
  const pw = el("input", { id: "pw", type: "password", autocomplete: "current-password", required: true }), say = el("div", { class: "mute", role: "alert" });
  const go = el("button", { class: "main" }, "Entra"), two = codeBox("code"), more = el("div", { class: "stack", hidden: true }, el("label", { for: "code" }, "Codice"), two, el("div", { class: "mute" }, "Senza telefono puoi scrivere un codice di riserva."));
  const page = (title, ...x) => view.replaceChildren(el("div", { class: "head" }, el("div", {}, el("div", { class: "brand" }, el("img", { src: "/icon.svg", alt: "", width: 64, height: 64 }), "EzyOpn"), el("h1", {}, title))), ...x.filter(Boolean)), home = () => login(set, recover);
  const change = () => { const old = oldPass(); page("Cambia password", newPass([el("label", { for: "pold" }, "Password attuale"), old], false, b => api("/api/password", { ...b, password: old.value }), () => show(), home)); old.focus(); };
  const ask = async e => {
    const b = e.currentTarget, said = b.nextElementSibling; b.disabled = true; said.textContent = "";
    try {
      const r = await api("/api/password/lost", {}), token = el("input", { id: "ptok", required: true, maxlength: 20, autocomplete: "off", autocapitalize: "none", spellcheck: "false", placeholder: "xxxx-xxxx-xxxx" });
      page("Password dimenticata", newPass([el("div", {}, "Ti ho mandato un codice con ntfy. Vale 10 minuti, una volta sola e solo in questa pagina: non chiuderla."), el("label", { for: "ptok" }, "Codice arrivato con ntfy"), token], false, b => api("/api/password/new", { ...b, page: r.page, token: token.value }), () => show(), home)); token.focus();
    } catch (x) { b.disabled = false; said.textContent = x.message; }
  };
  const lost = () => page("Password dimenticata", recover ? el("div", { class: "card" }, el("b", {}, "Ricevi un codice sul telefono"), el("div", {}, "Arriva con ntfy, sul canale degli avvisi di EzyOpn."), el("button", { type: "button", class: "main", onclick: ask }, "Invia il codice"), el("div", { class: "mute", role: "alert" })) : null,
    el("div", { class: "card" }, el("b", {}, recover ? "Oppure dal container" : "Reimpostala dal container"), ...fromShell(), recover ? null : el("div", { class: "mute" }, "Il codice con ntfy funziona solo da casa o dalla VPN, con https, se l'hai acceso in Impostazioni, Password dell'app.")), el("button", { type: "button", onclick: home }, "Torna all'accesso"));
  page("Accedi",
    set ? el("form", { class: "card", onsubmit: async e => {
      e.preventDefault(); go.disabled = true;
      try { await api("/api/login", { password: pw.value, code: two.value }); show(); }
      catch (x) { go.disabled = false; if (x.code) { more.hidden = false; two.required = true; say.textContent = x.wrong ? x.message : ""; two.select(); two.focus(); } else { say.textContent = x.message; pw.select(); } }
    } }, el("label", { for: "pw" }, "Password"), pw, more, go, say)
      : el("div", { class: "card" }, "Manca la password. Impostala nell'LXC con il comando --set-password, poi ricarica questa pagina."),
    set ? el("div", { class: "two" }, el("button", { type: "button", onclick: change }, "Cambia password"), el("button", { type: "button", onclick: lost }, "Password dimenticata?")) : null);
}
async function logout() { try { await api("/api/logout", {}); } catch { /* si torna comunque all'accesso */ } show(); }
function fail(x, where) {
  if (x instanceof NeedLogin) return login(x.set, x.recover);
  if (where) { where.textContent = x.message; return; }
  view.querySelector(".warn.net")?.remove();
  view.prepend(el("div", { class: "warn net", role: "alert" }, x.message));
}
// Pagine senza una voce propria nel menu, e la voce sotto cui stanno.
const UNDER = { misp: "trap", inquiry: "alarms", device: "devices", scan: "devices", dns: "filters", ready: "filters", opnsense: "settings", rule: "rules", habits: "alarms", watch: "alarms", list: "alarms", group: "people", mode: "modes", proposals: "claude", update: "settings", backup: "settings", address: "settings", twofa: "settings", password: "settings", pulse: "settings", about: "settings", notify: "settings", names: "settings" };
// Le sezioni del menu: ognuna raccoglie le sue pagine. Sul telefono si apre l'elenco, sul computer sono già tutte in vista.
const SECTIONS = {
  control: ["Controllo", { people: ["Persone e gruppi", "Orari, tempo al giorno, pausa"], filters: ["Filtri", "Pubblicità, siti pericolosi, categorie"], rules: ["Regole", "Blocchi su misura e ultime modifiche"], countries: ["Paesi", "Ferma il traffico con interi paesi"], modes: ["Modalità", "Notte, ospiti, vacanza"] }],
  activity: ["Attività", { traffic: ["Traffico", "Chi usa la linea, adesso e nelle ultime ore"], world: ["Mappa dal vivo", "Con quali paesi parla la casa, adesso"], apps: ["App usate", "Netflix, YouTube e le altre, per persona"], sites: ["Siti visitati", "Chi ha chiesto cosa, e cosa è stato fermato"], stats: ["Statistiche", "Numeri del DNS e del firewall"], logs: ["Registro", "Cerca tra blocchi, allarmi e modifiche"] }],
  network: ["Rete", { line: ["Linea Internet", "Velocità, ritardo, interruzioni"], omada: ["Wi-Fi e switch", "Qualità, canali, access point"], phone: ["Telefono", "Stato della linea telefonica"], vpn: ["VPN", "Entrare da fuori, o uscire da un altro paese"] }],
  safety: ["Sicurezza", { review: ["Difese da rivedere", "Blocchi suggeriti, con il motivo. Decidi tu"], protection: ["Protezione", "Malware, attacchi, indirizzi pericolosi"], trap: ["Trappola", "Un finto server che scopre chi curiosa"], security: ["Controlli", "Cosa conviene sistemare"], census: ["Scansione della rete", "Porte e servizi di tutti i dispositivi"], doors: ["Porte verso Internet", "Aprine una per il tempo che serve"], impostors: ["Impostori", "Chi finge di essere un altro, dentro casa"], guard: ["Accessi a OPNsense", "Chi entra nel firewall, e cosa cambia"], mirror: ["Visto da Internet", "Quali porte vede chi ti cerca da fuori"] }],
  more: ["Altro", { status: ["Stato", "Cosa funziona e cosa no"], settings: ["Impostazioni", "Notifiche, nomi, copie, aggiornamenti"], claude: ["Claude", "Collegamento, permessi, indagini"], advanced: ["Console", "Terminale su OPNsense"] }],
};
const lifeCards = l => !l ? [] : [l.flaws ? el("div", { class: "card warn" }, el("b", {}, "Modello preso di mira"), el("div", {}, `Nel catalogo CISA come ${l.flaws.name}.`), el("div", {}, l.flaws.dead ? "Il produttore potrebbe non correggerlo più: meglio sostituirlo." : "Controlla che il suo software sia aggiornato."), el("div", { class: "mute" }, "Falle già usate negli attacchi: " + l.flaws.cves.slice(0, 6).join(", "))) : null,
  ...l.ended.map(x => el("div", { class: "card" + (x.state === "ended" ? " warn" : "") }, el("b", {}, x.state === "ended" ? "Aggiornamenti finiti" : "Aggiornamenti quasi finiti"), el("div", {}, x.what + (x.date ? ", fino al " + x.date : "")), el("div", { class: "mute" }, "Le falle scoperte dopo non vengono più corrette. Usalo solo per cose poco importanti, o sostituiscilo.")))];
const sectionOf = p => Object.keys(SECTIONS).find(k => (UNDER[p] || p) in SECTIONS[k][1]);
const EXTRA = ["trap", "apps", "logs", "line", "phone", "omada"];
for (const [k, [title, list]] of Object.entries(SECTIONS)) pages[k] = async () => {
  await getCaps();
  const row = ([p, [n, about]], there) => el("a", { class: "row", href: "#" + p }, ico(p, there ? "" : "off"), el("div", {}, el("b", {}, n), el("small", {}, about)), "›"), all = Object.entries(list), miss = all.filter(([p]) => EXTRA.includes(p) && !caps[p]);
  return [el("h1", {}, title), el("div", { class: "card list hub" }, ...all.filter(x => !miss.includes(x)).map(x => row(x, true))),
    ...(miss.length ? [el("h2", {}, "Da aggiungere, se vuoi"), el("div", { class: "card list hub" }, ...miss.map(x => row(x, false)))] : [])];
};
async function show(jump) {
  const mine = ++run, [page, arg] = (location.hash.slice(1) || "home").split("/"), draw = pages[page] || pages.home;
  try {
    if (!caps) await getCaps().catch(() => {});
    const kids = await draw(arg && decodeURIComponent(arg));
    if (mine !== run) return;
    view.replaceChildren(...kids.filter(Boolean));
    const first = nav.hidden;
    nav.hidden = false;
    for (const k of EXTRA) nav.querySelector(`[href="#${k}"]`).hidden = !caps?.[k];
    const here = "#" + (UNDER[page] || page), sec = "#" + sectionOf(page);
    for (const a of nav.querySelectorAll("a")) a.hash === here ? a.setAttribute("aria-current", "page") : a.hash === sec ? a.setAttribute("aria-current", "true") : a.removeAttribute("aria-current");
    if (jump || first) [...nav.querySelectorAll("[aria-current]")].filter(a => a.offsetParent).at(-1)?.scrollIntoView({ block: "nearest" });
    if (jump) scrollTo(0, 0);
  } catch (x) { if (mine === run) fail(x); }
}
addEventListener("hashchange", () => show(true));
const refresh = () => { if (!document.hidden && !nav.hidden && !/^#(rule$|ettore|group|mode\/|vpn|countries|update|backup|address|twofa|password|pulse|census|mirror|impostors|guard|doors|dns|ready|opnsense|protection|habits|logs|list|world|trap)/.test(location.hash) && !document.querySelector("dialog, button:disabled, details[open]") && !/INPUT|TEXTAREA/.test(document.activeElement?.tagName)) show(); };
setInterval(refresh, 30000);
document.addEventListener("visibilitychange", refresh);
