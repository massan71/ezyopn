"use strict";
// Mappa dal vivo. Confini: Natural Earth, pubblico dominio, dal pacchetto world-atlas.
let shapes = null, spot = null, frame = null; // confini, paese scelto, inquadratura
const landName = (() => { const n = new Intl.DisplayNames(["it"], { type: "region" }); return k => { try { return n.of(k); } catch { return k; } }; })();
const flat = lat => { const p = Math.max(-60, Math.min(82, lat)) * Math.PI / 180; return 1.25 * Math.log(Math.tan(Math.PI / 4 + .4 * p)) * 180 / Math.PI; }; // proiezione di Miller
async function borders() {
  if (shapes) return shapes;
  const w = await (await fetch("/world.json")).json(), land = {}, at = {};
  for (const [k, rings] of Object.entries(w.land)) land[k] = rings.map(r => { const o = []; let x = 0, y = 0; for (let i = 0; i < r.length; i += 2) { x += r[i]; y += r[i + 1]; o.push([x / 5, -flat(y / 5)]); } return o; });
  for (const [k, [x, y]] of Object.entries(w.at)) at[k] = [x, -flat(y)];
  return shapes = { land, at };
}

function worldMap(pick) {
  const cv = el("canvas", { class: "world", role: "img", "aria-label": "Mappa del mondo con i collegamenti della casa. Gli stessi dati sono nell'elenco qui sotto." }), g = cv.getContext("2d"), back_ = document.createElement("canvas"), still = matchMedia("(prefers-reduced-motion: reduce)");
  const W = { cv, data: null, shots: [], dirty: true };
  const TOP = -flat(76), LOW = -flat(-55), whole = { x: 5, y: (TOP + LOW) / 2, z: 1 };
  frame ||= { ...whole };
  let w = 0, h = 0, dpr = 1, last = 0;
  const unit = () => Math.min(w / 350, h / (LOW - TOP)) * frame.z, X = x => w / 2 + (x - frame.x) * unit(), Y = y => h / 2 + (y - frame.y) * unit();
  const size_ = () => { const b = cv.getBoundingClientRect(); dpr = Math.min(2, devicePixelRatio || 1); if (Math.round(b.width) !== w || Math.round(b.height) !== h) { w = Math.round(b.width); h = Math.round(b.height); for (const c of [cv, back_]) { c.width = w * dpr; c.height = h * dpr; } W.dirty = true; } };
  const keep = () => { frame.z = Math.max(1, Math.min(14, frame.z)); const u = unit(), mx = Math.max(0, 180 - w / 2 / u), my = Math.max(0, (LOW - TOP) / 2 - h / 2 / u); frame.x = Math.max(whole.x - mx - 5, Math.min(whole.x + mx + 5, frame.x)); frame.y = Math.max(whole.y - my, Math.min(whole.y + my, frame.y)); cv.classList.toggle("free", frame.z > 1.05); W.dirty = true; };
  W.go = (x, y, z) => { Object.assign(frame, x == null ? whole : { x, y: -flat(y), z }); size_(); keep(); };
  W.zoom = k => { frame.z *= k; keep(); };
  // --- fondo: si ridisegna solo se cambia qualcosa
  function base() {
    const c = back_.getContext("2d"), d = W.data, by = new Map((d?.countries || []).map(x => [x.cc, x])), top = Math.max(1, ...(d?.countries || []).map(x => x.down + x.up));
    c.setTransform(dpr, 0, 0, dpr, 0, 0); c.clearRect(0, 0, w, h); c.lineWidth = .6; c.lineJoin = "round";
    for (const [k, rings] of Object.entries(shapes.land)) {
      const on = by.get(k), bad = d?.stopped[k];
      c.beginPath();
      for (const r of rings) { r.forEach(([x, y], i) => i ? c.lineTo(X(x), Y(y)) : c.moveTo(X(x), Y(y))); c.closePath(); }
      c.fillStyle = on ? `hsl(214 72% ${30 + 22 * Math.sqrt((on.down + on.up) / top)}%)` : bad ? "#6B3A22" : "#1D3E54"; c.strokeStyle = "#0F2A3D"; c.fill(); c.stroke();
      if (k === spot) { c.save(); c.strokeStyle = "#fff"; c.lineWidth = 1.6; c.stroke(); c.restore(); }
    }
    W.dirty = false;
  }
  const place = k => { const p = shapes.at[k]; return p && [X(p[0]), Y(p[1])]; };
  const path = (a, b) => { const dx = b[0] - a[0], dy = b[1] - a[1], n = Math.hypot(dx, dy), lift = Math.min(n * .28, h * .3); return [a, [(a[0] + b[0]) / 2, (a[1] + b[1]) / 2 - lift], b]; };
  const along = ([a, m, b], t) => { const u = 1 - t; return [0, 1].map(i => u * u * a[i] + 2 * u * t * m[i] + t * t * b[i]); };
  const dot = ([x, y], r, fill) => { g.beginPath(); g.arc(x, y, r, 0, 7); g.fillStyle = fill; g.fill(); };
  function draw(now) {
    if (!cv.isConnected) return;
    requestAnimationFrame(draw);
    if (document.hidden || now - last < 30) return;
    last = now; size_();
    if (!w || !shapes) return;
    if (W.dirty) base();
    g.setTransform(1, 0, 0, 1, 0, 0); g.clearRect(0, 0, cv.width, cv.height); g.drawImage(back_, 0, 0); g.setTransform(dpr, 0, 0, dpr, 0, 0);
    const d = W.data, home = place(d?.home || "IT"), s = Math.min(1.6, .8 + frame.z * .12), move = !still.matches;
    if (!d || !home) return;
    const top = Math.max(1, ...d.countries.map(x => x.down + x.up));
    for (const c of d.countries) {
      const p = place(c.cc); if (!p) continue;
      const load = Math.sqrt((c.down + c.up) / top), hot = !spot || spot === c.cc;
      if (c.cc !== d.home) {
        const q = path(home, p);
        g.globalAlpha = hot ? 1 : .25; g.beginPath(); g.moveTo(...q[0]); g.quadraticCurveTo(...q[1], ...q[2]); g.strokeStyle = `rgba(111,168,255,${.22 + .4 * load})`; g.lineWidth = .8 + 1.8 * load; g.stroke();
        if (move && c.down + c.up) { const n = 1 + Math.round(4 * load), len = Math.hypot(p[0] - home[0], p[1] - home[1]), T = 1400 + len * 6, back = c.down >= c.up; for (let i = 0; i < n; i++) { const t = (now / T + i / n + c.cc.charCodeAt(0) / 26) % 1; dot(along(q, back ? 1 - t : t), (1.3 + load) * s, "#CFE1FF"); } }
      }
      dot(p, (2 + 3.5 * load) * s, "#6FA8FF"); g.globalAlpha = 1;
    }
    // collegamenti fermati: una scia arancione che si spegne prima di arrivare
    W.shots = W.shots.filter(b => now < b.at + 2100);
    for (const b of W.shots) {
      const p = place(b.cc); if (!p || now < b.at) continue;
      const q = b.cc === d.home ? null : path(home, p), end = b.in ? .1 : .5, t = Math.min(1, (now - b.at) / 1300), k = b.in ? 1 - (1 - end) * t : end * t, z = q ? along(q, k) : p;
      if (q && t < 1 && move) for (let i = 0; i < 6; i++) { g.globalAlpha = .9 - i * .15; dot(along(q, Math.max(0, Math.min(1, k + (b.in ? 1 : -1) * i * .012))), 2.4 * s, "#FF9A5C"); }
      if (t >= 1 || !move) { const f = move ? (now - b.at - 1300) / 800 : .4; g.globalAlpha = Math.max(0, 1 - f); g.beginPath(); g.arc(...z, (3 + 9 * f) * s, 0, 7); g.strokeStyle = "#FF9A5C"; g.lineWidth = 1.8; g.stroke(); }
      g.globalAlpha = 1;
    }
    const beat = move ? now / 1800 % 1 : .3;
    g.globalAlpha = 1 - beat; g.beginPath(); g.arc(...home, (4 + 12 * beat) * s, 0, 7); g.strokeStyle = "#fff"; g.lineWidth = 1.5; g.stroke(); g.globalAlpha = 1; dot(home, 3.6 * s, "#fff");
  }
  // --- dita e mouse
  const fingers = new Map(); let far = 0, moved = 0;
  const apart = () => { const [a, b] = [...fingers.values()]; return Math.hypot(a[0] - b[0], a[1] - b[1]); };
  cv.addEventListener("pointerdown", e => { fingers.set(e.pointerId, [e.clientX, e.clientY]); if (fingers.size === 1) moved = 0; else { far = apart(); moved = 99; } try { cv.setPointerCapture(e.pointerId); } catch { /* puntatore già finito */ } });
  cv.addEventListener("pointermove", e => {
    const was = fingers.get(e.pointerId); if (!was) return;
    fingers.set(e.pointerId, [e.clientX, e.clientY]);
    if (fingers.size === 2) { const n = apart(); frame.z *= n / (far || n); far = n; keep(); return; }
    moved += Math.hypot(e.clientX - was[0], e.clientY - was[1]);
    if (frame.z > 1.05 && moved > 5) { frame.x -= (e.clientX - was[0]) / unit(); frame.y -= (e.clientY - was[1]) / unit(); keep(); }
  });
  const lift = tap => e => {
    const one = fingers.size === 1 && fingers.delete(e.pointerId); if (!one) return void fingers.delete(e.pointerId);
    if (!tap || moved > 8 || !W.data) return;
    const b = cv.getBoundingClientRect(), x = e.clientX - b.left, y = e.clientY - b.top, seen = new Set([...W.data.countries.map(c => c.cc), ...Object.keys(W.data.stopped)]);
    let best = null, near = 26;
    for (const k of seen) { const p = place(k), n = p ? Math.hypot(p[0] - x, p[1] - y) : 99; if (n < near) { near = n; best = k; } }
    if (!best) for (const [k, rings] of Object.entries(shapes.land)) if (seen.has(k) && rings.some(r => { let i = false; for (let a = 0, c = r.length - 1; a < r.length; c = a++) { const [x1, y1] = [X(r[a][0]), Y(r[a][1])], [x2, y2] = [X(r[c][0]), Y(r[c][1])]; if (y1 > y !== y2 > y && x < (x2 - x1) * (y - y1) / (y2 - y1) + x1) i = !i; } return i; })) best = k;
    pick(best);
  };
  cv.addEventListener("pointerup", lift(true)); cv.addEventListener("pointercancel", lift(false));
  cv.addEventListener("wheel", e => { if (!e.ctrlKey && !document.body.classList.contains("wide")) return; e.preventDefault(); W.zoom(e.deltaY < 0 ? 1.15 : 1 / 1.15); }, { passive: false });
  W.start = () => { size_(); keep(); requestAnimationFrame(draw); };
  return W;
}

Object.assign(pages, {
  async world(cc) {
    if (cc) spot = cc;
    await getCaps(); await borders();
    let since = 0, first = true, chosen_ = 0;
    const counts = el("div", { class: "three" }), note = el("div", { class: "mute", role: "status" }), detail = el("div", { class: "stack" }), feed = el("div", { class: "stack" }), list = el("div", { class: "stack" });
    const pick = async k => {
      spot = k && k !== spot ? k : null; map.dirty = true; rows();
      const mine = ++chosen_;
      if (!spot) return detail.replaceChildren();
      const d = await api("/api/world?country=" + spot).catch(() => null); if (mine !== chosen_ || !d) return;
      detail.replaceChildren(el("div", { class: "card" }, el("div", { class: "row1" }, el("b", {}, landName(d.cc)), el("button", { type: "button", onclick: () => pick(null) }, "Chiudi")),
        d.open.length ? el("div", {}, ...d.open.map(r => el("a", { class: "row", href: "#device/" + encodeURIComponent(r.mac) }, el("div", {}, el("b", {}, r.who), el("small", {}, [r.name ? r.name.split(".").slice(-3).join(".") : "", r.ip, r.port && "porta " + r.port].filter(Boolean).join(", "))), el("div", { class: "num" }, r.down + r.up ? size(r.down + r.up) : "fermo")))) : el("div", { class: "mute" }, "Nessun collegamento aperto adesso."),
        d.n > d.open.length ? el("div", { class: "mute" }, `E altri ${num(d.n - d.open.length)} collegamenti.`) : null,
        d.stopped.length ? el("b", {}, "Fermati, ultimi 15 minuti") : null, d.stopped.length ? el("div", {}, ...d.stopped.map(r => el("div", { class: "row" }, el("div", {}, el("b", {}, r.in ? "Da fuori" + (r.who ? " verso " + r.who : "") : r.who || "Non riconosciuto"), el("small", {}, [r.ip, r.ports.length && (r.ports.length === 1 ? "porta " : "porte ") + r.ports.join(", ")].filter(Boolean).join(", "))), el("div", { class: "num" }, num(r.n))))) : null));
    };
    const map = worldMap(pick);
    const rows = () => {
      const d = map.data; if (!d) return;
      const top = Math.max(1, ...d.countries.map(c => c.down + c.up)), seen = new Set(d.countries.map(c => c.cc)), only = Object.entries(d.stopped).filter(([k]) => !seen.has(k)).sort((a, b) => b[1][0] + b[1][1] - a[1][0] - a[1][1]);
      const row = (k, about, right, bar) => el("button", { type: "button", class: "row pickrow", "aria-pressed": String(k === spot), onclick: () => { pick(k); if (spot) detail.scrollIntoView({ block: "nearest" }); } }, el("div", { class: "grow" }, el("b", {}, landName(k)), el("small", {}, about), bar), el("div", { class: "num" }, right));
      const halted = k => { const s = d.stopped[k]; return s ? num(s[0] + s[1]) + " fermati" : ""; };
      list.replaceChildren(...[d.countries.length ? el("h2", {}, `Paesi, ultimi ${Math.round(d.secs)} secondi`) : null, d.countries.length ? el("div", { class: "card list" }, ...d.countries.map(c => row(c.cc, [c.who.slice(0, 3).map(m => d.names[m]).join(", ") + (c.who.length > 3 ? " e altri" : ""), halted(c.cc)].filter(Boolean).join(" · "), c.down + c.up ? size(c.down + c.up) : "fermo", el("progress", { max: top, value: c.down + c.up, "aria-hidden": "true" })))) : null,
        only.length ? el("h2", {}, "Solo fermati, ultimi 15 minuti") : null, only.length ? el("div", { class: "card list" }, ...only.slice(0, 20).map(([k, [out, inside]]) => row(k, [out ? num(out) + " in uscita" : "", inside ? num(inside) + " da fuori" : ""].filter(Boolean).join(", "), num(out + inside)))) : null].filter(Boolean));
    };
    const tick = async () => {
      if (first || !document.hidden) try {
        const d = await api("/api/world?since=" + since), now = performance.now();
        map.data = d; map.dirty = true;
        if (!first) d.fresh.slice(-40).forEach((b, i, all) => map.shots.push({ ...b, at: now + i / all.length * 3500 }));
        else d.fresh.slice(-6).forEach((b, i) => map.shots.push({ ...b, at: now + 400 + i * 350 }));
        since = d.last; first = false;
        const halted = Object.values(d.stopped).reduce((a, s) => a + s[0] + s[1], 0);
        counts.replaceChildren(...[[d.countries.length, d.countries.length === 1 ? "paese" : "paesi"], [d.countries.reduce((a, c) => a + c.n, 0), "collegamenti"], [halted, "fermati"]].map(([n, t]) => el("div", {}, el("b", {}, num(n)), el("small", {}, t))));
        note.textContent = !d.traffic ? "La misura del traffico è spenta: vedi solo i collegamenti fermati." : !d.ready ? d.error ? "Non riesco a scaricare l'elenco dei paesi: " + d.error + ". Riprovo tra un paio di minuti." : "Scarico l'elenco dei paesi: succede solo la prima volta e dura meno di un minuto." : "";
        note.hidden = !note.textContent;
        const latest = d.fresh.slice(-5).reverse();
        if (latest.length) feed.replaceChildren(el("h2", {}, "Appena fermati"), el("div", { class: "card list" }, ...latest.map(b => el("div", { class: "row" }, el("div", {}, el("b", {}, b.in ? `Da ${landName(b.cc)}` : `${d.names[b.mac] || "Non riconosciuto"} verso ${landName(b.cc)}`), el("small", {}, [b.ip, b.port && "porta " + b.port].filter(Boolean).join(", "))), el("div", { class: "num" }, hour(b.ts))))));
        rows();
      } catch (x) { if (x instanceof NeedLogin) return fail(x); note.hidden = false; note.textContent = x.message; }
      if (map.cv.isConnected || first) setTimeout(() => map.cv.isConnected && tick(), map.data?.ready === false ? 2500 : 4000);
    };
    const wide = on => { document.body.classList.toggle("wide", on); full.setAttribute("aria-label", on ? "Esci da schermo intero" : "Schermo intero"); full.setAttribute("aria-pressed", String(on)); map.dirty = true; };
    const full = el("button", { type: "button", "aria-label": "Schermo intero", onclick: () => wide(!document.body.classList.contains("wide")) }, ico("full", "bare")), btn = (t, label, fn) => el("button", { type: "button", "aria-label": label, onclick: fn }, t);
    setTimeout(async () => { map.start(); await tick(); if (cc) { spot = null; pick(cc); } }, 0);
    return [up(), el("h1", {}, "Mappa dal vivo"), note, el("div", { class: "card dark globe" }, map.cv, el("div", { class: "opts" }, btn("Mondo", "Tutto il mondo", () => map.go()), btn("Europa", "Europa", () => map.go(12, 50, 4.6)), btn("+", "Ingrandisci", () => map.zoom(1.5)), btn("−", "Rimpicciolisci", () => map.zoom(1 / 1.5)), full), counts,
        el("div", { class: "legend mute" }, el("span", {}, el("i", { class: "k1" }), "Aperti"), el("span", {}, el("i", { class: "k2" }), "Fermati, 15 minuti"), el("span", {}, el("i", { class: "k0" }), "Casa"))),
      detail, feed, list, el("div", { class: "mute" }, "Tocca un paese per vedere chi ci parla. Mostra dove sta il server, non chi lo gestisce, e i grandi servizi rispondono da molti paesi. Gli indirizzi si cercano in un elenco che sta qui in casa: nessuno esce per la mappa.")];
  },
});
addEventListener("hashchange", () => document.body.classList.remove("wide"));
