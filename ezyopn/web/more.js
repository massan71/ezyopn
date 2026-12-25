"use strict";
// Persone, modalità, filtri, traffico, linea, sicurezza, VPN, proposte e impostazioni.
const site = x => x.name ? x.name.split(".").slice(-3).join(".") : x.dst || "Altre destinazioni";
const mins = n => n >= 60 ? `${Math.floor(n / 60)} h${n % 60 ? " " + n % 60 + " min" : ""}` : n + " min";
const groupState = g => g.paused ? "In pausa, " + g.paused + (g.until ? ", fino a " + when(g.until) : "") : g.extra_until ? "Tempo in più fino a " + when(g.extra_until) : g.daily ? `Oggi ${mins(g.used)} su ${mins(g.daily)}` : `Oggi ${mins(g.used)}`;
const back = (t, href) => el("a", { class: "back", href }, t);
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
const devicePicks = async (list, set) => picks((await api("/api/devices")).map(d => [d.mac, name(d), [d.interface, d.ip].filter(Boolean).join(", ")]), list, set);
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
const axis = hours => el("div", { class: "axis" }, ...[0, 6, 12, 18].map(i => el("span", {}, hour(hours[i].t))), el("span", {}, "ora"));

Object.assign(pages, {
  async people() {
    const [p] = await Promise.all([api("/api/people"), getCaps()]);
    form = null;
    if (!caps.control) return [back("Home", "#home"), el("h1", {}, "Persone e gruppi"), off("--enable-control")];
    return [back("Home", "#home"), el("div", { class: "head" }, el("h1", {}, "Persone e gruppi"), el("a", { class: "btn main", href: "#group/new" }, "Nuovo")),
      ...(p.groups.length ? p.groups.map(g => el("div", { class: "card" }, el("a", { class: "row1", href: "#group/" + g.id }, el("div", {}, el("b", {}, g.name), el("div", { class: "mute" }, groupState(g))), "›"), groupButtons(g)))
        : [el("div", { class: "card" }, "Riunisci i dispositivi di una persona, o tutte le TV: li metti in pausa con un tocco, a orari o dopo un certo tempo al giorno.")])];
  },
  async group(id) {
    const [p] = await Promise.all([api("/api/people"), getCaps()]);
    if (!caps.control) return pages.people();
    const g = p.groups.find(x => String(x.id) === id);
    if (id !== "new" && !g) return [back("Persone e gruppi", "#people"), el("div", { class: "card" }, "Questo gruppo non c'è più.")];
    if (!form || form.key !== "g" + id) form = { key: "g" + id, name: g?.name || "", macs: g?.macs || [], daily: g?.daily || null, when: g?.when ? { ...g.when } : null };
    const f = form, say = saying();
    return [back("Persone e gruppi", "#people"), el("h1", {}, g ? g.name : "Nuovo gruppo"),
      g ? el("div", { class: "card" }, el("div", { class: "mute" }, groupState(g)), groupButtons(g)) : null,
      el("div", { class: "card" }, el("label", { for: "gn" }, "Nome"), el("input", { id: "gn", maxlength: 40, value: f.name, placeholder: "Per esempio: Giulia, oppure Televisori", autocomplete: "off", oninput: e => f.name = e.target.value })),
      el("div", { class: "card" }, el("b", {}, "Senza Internet"), ...clock(f, "when"), el("div", { class: "mute" }, "Se finisce dopo mezzanotte, conta il giorno in cui comincia.")),
      el("div", { class: "card" }, el("b", {}, "Tempo massimo al giorno"), opts([[null, "Nessuno"], [30, "30 min"], [60, "1 ora"], [120, "2 ore"], [180, "3 ore"], [240, "4 ore"]], f.daily, v => f.daily = v),
        el("div", { class: "mute" }, "È una stima: conta i momenti in cui i dispositivi scambiano davvero dati, anche da soli in sottofondo.")),
      el("h2", {}, "Dispositivi"), await devicePicks(f.macs, v => f.macs = v), say,
      act("Salva", "main", async () => { const r = await api("/api/group/save", { ...(g && { id: g.id }), name: f.name, macs: f.macs, daily: f.daily, when: f.when }); form = null; location.hash = "people"; closedNote(r); }, say),
      g ? act("Elimina gruppo", "", async () => { if (!confirm(`Eliminare il gruppo ${g.name}?\n\nI dispositivi restano.`)) return show(); await api("/api/group/delete", { id: g.id }); form = null; location.hash = "people"; }, say) : null];
  },
  async modes() {
    const [p] = await Promise.all([api("/api/people"), getCaps()]);
    form = null;
    if (!caps.control) return [back("Home", "#home"), el("h1", {}, "Modalità"), off("--enable-control")];
    const about = { usual: "nuovi dispositivi come al solito", allow: "chi arriva entra subito", quarantine: "chi arriva resta isolato" }, say = saying();
    return [back("Home", "#home"), el("h1", {}, "Modalità"), say, ...Object.entries(p.modes).map(([k, m]) => {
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
  async filters() {
    await getCaps();
    if (!caps.control) return [back("Home", "#home"), el("h1", {}, "Filtri"), off("--enable-control")];
    const f = await api("/api/filters"), cur = f.scopes.find(s => s.scope === (form?.key === "f" && form.scope)) || f.scopes[0], say = saying();
    if (f.busy) setTimeout(() => location.hash === "#filters" && refresh(), 4000);
    return [back("Home", "#home"), el("h1", {}, "Filtri"),
      f.error ? el("div", { class: "warn", role: "status" }, /403/.test(f.error) ? "Manca un permesso: in OPNsense aggiungi all'utente ezyopn «Services: Unbound»." : "Filtri non applicati: " + f.error)
        : f.busy ? el("div", { class: "card mute", role: "status" }, "OPNsense sta preparando gli elenchi: può servire qualche minuto.") : null,
      f.scopes.length > 1 ? el("div", { class: "chips" }, ...f.scopes.map(s => el("button", { "aria-pressed": String(s === cur), onclick: () => { form = { key: "f", scope: s.scope }; show(); } }, s.name))) : null,
      el("div", { class: "card list" }, ...f.categories.map(c => { const on = cur.on.includes(c.key); return el("div", { class: "row" }, el("div", {}, el("b", {}, c.name), el("small", {}, c.about)),
        el("button", { type: "button", role: "switch", class: "switch", "aria-checked": String(on), "aria-label": c.name, onclick: async e => { e.currentTarget.disabled = true; try { await api("/api/filters", { scope: cur.scope, on: on ? cur.on.filter(x => x !== c.key) : [...cur.on, c.key] }); show(); } catch (x) { fail(x, say); } } })); })),
      say, el("div", { class: "mute" }, "Vale per chi usa il DNS di OPNsense (Unbound). «Aggiramento» ferma chi prova a usarne un altro cifrato. App già aperte possono continuare per qualche minuto.")];
  },
  async traffic() {
    await getCaps();
    if (!caps.traffic) return [back("Home", "#home"), el("h1", {}, "Traffico"), el("div", { class: "card" }, "La misura è spenta nella configurazione.")];
    const t = await api("/api/traffic"), max = Math.max(1, ...t.top.map(x => x.down + x.up));
    return [back("Home", "#home"), el("h1", {}, "Traffico"), t.error ? el("div", { class: "warn" }, "Misura ferma: " + t.error) : null,
      el("div", { class: "card dark" }, el("div", { class: "two" }, el("div", {}, el("div", { class: "mute" }, "Scaricati, 24 ore"), el("div", { class: "big" }, size(t.down))), el("div", {}, el("div", { class: "mute" }, "Inviati"), el("div", { class: "big" }, size(t.up)))),
        chart(t.hours.map(h => ({ t: h.t, n: h.down + h.up })), "Traffico", size), axis(t.hours)),
      t.top.length ? el("div", { class: "card list" }, ...t.top.map(x => el("a", { class: "row", href: "#device/" + encodeURIComponent(x.mac) }, el("div", { class: "grow" }, el("b", {}, name(x)), el("small", {}, `${size(x.down)} scaricati, ${size(x.up)} inviati`), el("progress", { max, value: x.down + x.up, "aria-hidden": "true" })), el("div", { class: "num" }, size(x.down + x.up)))))
        : el("div", { class: "card" }, "Ancora nessun dato. Le prime misure arrivano entro un minuto o due."),
      el("div", { class: "mute" }, "Conta solo il traffico verso Internet, da quando EzyOpn è acceso.")];
  },
  async line() {
    const l = await api("/api/line");
    if (l.off) return [back("Home", "#home"), el("h1", {}, "Linea Internet"), el("div", { class: "card" }, "La misura è spenta nella configurazione.")];
    return [back("Home", "#home"), el("h1", {}, "Linea Internet"), l.down ? el("div", { class: "warn" }, "Internet non funziona in questo momento.") : null,
      el("div", { class: "card dark" }, el("div", { class: "two" }, el("div", {}, el("div", { class: "mute" }, "Ritardo medio"), el("div", { class: "big" }, l.ms == null ? "n.d." : dec(l.ms) + " ms")), el("div", {}, el("div", { class: "mute" }, "Perdite"), el("div", { class: "big" }, l.loss == null ? "n.d." : dec(l.loss) + "%"))),
        bars(l.hours, "ms", n => dec(n) + " ms", "Ritardo per ora"), axis(l.hours), el("div", { class: "mute" }, "In arancione le ore con tentativi falliti")),
      el("h2", {}, "Interruzioni"),
      l.outages.length ? el("div", { class: "card list" }, ...l.outages.map(o => info(when(o.start), "", o.stop ? mins(Math.max(1, Math.round((o.stop - o.start) / 60))) : "In corso"))) : el("div", { class: "card" }, "Nessuna da quando EzyOpn misura la linea.")];
  },
  async security() {
    const [list] = await Promise.all([api("/api/security"), getCaps()]), bad = list.filter(x => x.level === "warn").length, tag = { warn: "Da vedere", info: "Consiglio", ok: "A posto" };
    return [back("Home", "#home"), el("div", {}, el("h1", {}, "Sicurezza"), el("div", { class: "mute" }, bad ? (bad === 1 ? "Una cosa da vedere" : bad + " cose da vedere") : "Niente di urgente")),
      ...list.map(x => el("div", { class: "card " + x.level }, el("div", {}, el("div", { class: "tag" }, tag[x.level]), el("b", {}, x.title), x.detail ? el("div", { class: "mute" }, x.detail) : null))),
      caps.ai && bad ? el("button", { onclick: () => askEttore("Ho questi avvisi di sicurezza, da dove comincio? " + list.filter(x => x.level === "warn").map(x => x.title + ". " + x.detail).join(" ")) }, "Chiedi a Ettore") : null];
  },
  async vpn() {
    await getCaps();
    if (!caps.control) return [back("Home", "#home"), el("h1", {}, "VPN"), off("--enable-control")];
    const v = await api("/api/vpn"), g = Object.entries(v.gateways), say = saying();
    if (form?.key !== "vpn") form = { key: "vpn", gateway: v.gateway, macs: v.macs };
    const f = form;
    return [back("Home", "#home"), el("h1", {}, "VPN"), v.error ? el("div", { class: "warn" }, "Non applicata: " + v.error) : null,
      el("div", { class: "card" }, el("b", {}, "Da dove escono"), opts([["", "Nessuna VPN"], ...g.map(([k]) => [k, k])], f.gateway, x => { f.gateway = x; if (!x) f.macs = []; }), el("div", { class: "mute" }, "Scegli il gateway della tua VPN, non quello della linea normale. La VPN e la sua regola NAT in uscita vanno già create in OPNsense.")),
      f.gateway ? el("h2", {}, "Dispositivi") : null, f.gateway ? await devicePicks(f.macs, x => f.macs = x) : null,
      f.gateway ? el("div", { class: "card pale" }, "Se la VPN cade, OPNsense li fa uscire dalla linea normale. Per lasciarli invece senza Internet attiva in Firewall, Settings, Advanced «Skip rules when gateway is down». L'IPv6 di questi dispositivi resta fermo, perché non passerebbe dalla VPN.") : null, say,
      act("Salva", "main", async () => { await api("/api/vpn", { gateway: f.macs.length ? f.gateway : "", macs: f.macs }); form = null; await show(); }, say)];
  },
  async proposals() {
    const [p] = await Promise.all([api("/api/proposals"), getCaps()]), open = p.filter(x => x.state === "in attesa"), old = p.filter(x => x.state !== "in attesa"), say = saying();
    const go = (x, ok) => async () => { const r = await api("/api/proposal", { id: x.id, ok }); if (ok && r.kind === "rule") location.hash = "rules"; else await show(); };
    return [back("Home", "#home"), el("h1", {}, "Proposte"), say,
      ...(open.length ? open.map(x => el("div", { class: "card" }, el("div", {}, el("div", { class: "mute" }, "Da Claude, " + when(x.ts)), el("b", {}, x.sentence), x.reason ? el("div", { class: "mute" }, "Motivo indicato: " + x.reason) : null),
        el("div", { class: "two" }, act(x.kind === "rule" ? "Applica in prova" : "Approva", "main", go(x, true), say), act("Rifiuta", "", go(x, false), say))))
        : [el("div", { class: "card" }, caps.mcp ? "Nessuna proposta in attesa. Quando Claude ne prepara una la trovi qui." : "Qui arrivano le proposte di Claude, quando attivi il collegamento con ezyopn --enable-mcp.")]),
      old.length ? el("h2", {}, "Già decise") : null, old.length ? el("div", { class: "card list" }, ...old.map(x => info(x.sentence, when(x.ts), x.state))) : null];
  },
  async claude() {
    const [c] = await Promise.all([api("/api/claude"), getCaps()]);
    if (!c.enabled) return [back("Home", "#home"), el("h1", {}, "Claude"), el("div", { class: "card" }, "Claude può leggere lo stato della rete e preparare proposte, che approvi tu qui. I dati che legge vengono inviati a Claude."), off("--enable-mcp")];
    const conf = '"ezyopn": ' + JSON.stringify({ command: "python3", args: ["/percorso/ezyopn-mcp.py"], env: c.env }, null, 2), late = c.refused && c.refused > (c.last || 0);
    return [back("Home", "#home"), el("h1", {}, "Claude"),
      late ? el("div", { class: "warn" }, `Un collegamento con un token sbagliato, ${when(c.refused)}. Copia di nuovo il token nella configurazione.`) : null,
      el("div", { class: "card list" }, info("Server MCP", c.env.EZYOPN_URL, "Attivo"), info("Ultimo collegamento", c.last ? "" : "Claude non è ancora riuscito a collegarsi", c.last ? when(c.last) : "Mai"),
        el("a", { class: "row", href: "#proposals" }, el("div", {}, el("b", {}, "Proposte"), el("small", {}, "Le applichi solo tu")), el("div", { class: "num" }, caps.proposals ? caps.proposals + " in attesa" : "›"))),
      el("details", { class: "card", open: !c.last }, el("summary", {}, el("b", {}, "Come collegarlo")), el("ol", {},
        el("li", {}, "Sul computer con Claude scarica il ponte:", el("pre", {}, "cd ~ && curl -fsSLO https://raw.githubusercontent.com/massan71/ezyopn/main/tools/ezyopn-mcp.py")),
        el("li", {}, "In Claude, Impostazioni, Sviluppatore, Modifica configurazione. Dentro «mcpServers» aggiungi, separato da una virgola dagli altri:", el("pre", {}, conf)),
        el("li", {}, "Correggi il percorso e metti il token. Per rivederlo, nella shell di Proxmox:", el("pre", {}, "pct exec ID -- /usr/local/sbin/ezyopn --enable-mcp")),
        el("li", {}, "Sul Mac consenti a Claude l'accesso in Impostazioni di Sistema, Privacy e sicurezza, Rete locale."), el("li", {}, "Chiudi del tutto Claude e riaprilo."))),
      el("details", { class: "card" }, el("summary", {}, el("b", {}, "Cosa può fare")), el("ul", {}, ...c.tools.map(t => el("li", {}, t.about))))];
  },
  async settings() {
    const [s] = await Promise.all([api("/api/settings"), getCaps()]), say = saying();
    const save = async b => { try { await api("/api/settings", b); show(); } catch (x) { fail(x, say); } };
    const kinds = { new_device: "Dispositivo nuovo", blocks: "Molti blocchi insoliti", upload: "Invio di dati insolito", line: "Interruzioni di Internet", firewall: "OPNsense non risponde", brief: "Riepilogo del mattino", proposal: "Proposte di Claude" };
    const sw = (on, label, fn) => el("button", { type: "button", role: "switch", class: "switch", "aria-checked": String(on), "aria-label": label, onclick: fn }), ntfy = s.sinks.ntfy;
    return [back("Home", "#home"), el("h1", {}, "Impostazioni"), say,
      el("div", { class: "card list" }, el("div", { class: "row" }, el("div", {}, el("b", {}, "Quarantena"), el("small", {}, "Un dispositivo nuovo resta senza Internet finché non lo accetti. Può passare qualche decina di secondi prima che sia isolato.")), sw(s.quarantine, "Quarantena", () => save({ quarantine: !s.quarantine })))),
      el("div", { class: "card" }, el("b", {}, "Riepilogo del mattino"), opts([["", "Mai"], ["07:00", "7:00"], ["08:00", "8:00"], ["09:00", "9:00"]], s.brief, v => save({ brief: v })), el("div", { class: "mute" }, caps.ai ? "Lo scrive Ettore, con i numeri di EzyOpn." : "Con i numeri di EzyOpn. Se attivi Ettore, lo scrive lui.")),
      el("h2", {}, "Notifiche"),
      caps.notify ? el("div", { class: "card list" }, ...s.kinds.map(k => el("div", { class: "row" }, el("div", {}, el("b", {}, kinds[k])), sw(s.notify.includes(k), kinds[k], () => save({ notify: s.notify.includes(k) ? s.notify.filter(x => x !== k) : [...s.notify, k] })))),
        el("div", { class: "row" }, el("div", {}, el("b", {}, "Prova"), el("small", {}, ntfy?.error ? "Ultimo invio non riuscito: " + ntfy.error : "Manda un avviso adesso")), act("Invia", "", async () => { await api("/api/notify/test", { ok: true }); show(); }, say))) : off("--enable-notify"),
      caps.ha ? null : el("h2", {}, "Home Assistant e Alexa"), caps.ha ? null : off("--enable-ha")];
  }
});
function groupButtons(g) {
  const say = saying(), pause = m => async () => { const r = await api("/api/group/pause", { id: g.id, minutes: m }); await show(); closedNote(r); }, extra = m => async () => { await api("/api/group/extra", { id: g.id, minutes: m }); show(); };
  if (!g.macs.length) return el("div", { class: "mute" }, "Nessun dispositivo.");
  return el("div", { class: "opts" }, ...(g.paused === "a mano" ? [act("Riattiva Internet", "main", pause(null), say)] : g.paused ? [act("Altri 30 minuti", "main", extra(30), say), act("Altra ora", "", extra(60), say)]
    : [act("Pausa", "stop", pause(0), say), act("1 ora", "", pause(60), say), act("3 ore", "", pause(180), say)]), say);
}
show();
