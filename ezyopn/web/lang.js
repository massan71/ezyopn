"use strict";
// Texts in the code are in Italian; words.js brings the chosen language and the English book (same rules as lang.py).
// The page is translated as it is written, before it is painted: nothing else in the app has to know the language.
const LOC = LANG === "it" ? "it-IT" : "en-GB", keep = new Set(), T = (() => {
  if (LANG === "it") return s => s;
  const MIXED = /(?<![\p{L}\d'’-])(il|lo|gli|di|del|della|dei|delle|che|non|con|una|sono|dal|dalla|alla|nel|nella|più|questo|questa|anche|ogni|è|cui|chi|ha)(?![\p{L}\d-])/giu, DECIMAL = /(?<![\d.,])(\d+),(\d+)(?= ?(?:[kMGT]?B|%|ms|Mbit|secondi|seconds)\b)/g;
  const exact = new Map(), shapes = [], done = new Map(), esc = s => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"), SEPS = [" · ", "\n", ". ", "; ", ": ", ", ", " (", ")", "«", "»"];
  const lone = s => s.replace(/^[ .,:;]+|[ .,:;]+$/g, ""), book = { ...Object.fromEntries(Object.entries(WORDS).filter(([k]) => /^[ .,:;]/.test(k) && k.includes("{") && k.replace(/[^\p{L}]/gu, "").length > 7).map(([k, v]) => [lone(k), lone(v)])), ...WORDS }; // a sentence that continues another is also met alone
  for (const [k, v] of Object.entries(book)) {
    if (!k.includes("{}")) { exact.set(k, v); continue; }
    const p = k.split("{}");
    shapes.push([p.join("").replace(/[^\p{L}]/gu, "").length, p.reduce((a, b) => b.length > a.length ? b : a), () => new RegExp("^" + p.map((x, i) => (i ? /\p{L}$/u.test(p[i - 1]) ? "([a-zà-ù]{0,4}|[ ,.:;(][\\s\\S]*?)" : "([\\s\\S]+?)" : "") + esc(x)).join("") + "$"), v]);
  }
  const bare = s => s.replace(/^[ .,:;]+|[ .,:;]+$/g, "");
  for (const [k, v] of [...exact]) { const a = bare(k); if (a && !exact.has(a)) exact.set(a, bare(v)); }
  shapes.sort((a, b) => b[0] - a[0]);
  const fill = (v, got) => { let n = 0; return v.replace(/\{(?:(\d+)(?::(\w+))?)?\}/g, (m, i, end) => m === "{}" ? got[n++] : end ? got[i].trim() === "1" ? "" : end : got[i]); };
  function go(s, deep) {
    const t = s.trim();
    if (!/[a-zà-ù]{2}|[eoè](?![a-z])/.test(t) || deep > 12 || keep.has(t)) return s;
    const at = s.indexOf(t), pad = x => s.slice(0, at) + x + s.slice(at + t.length);
    if (exact.has(t)) return pad(exact.get(t));
    const shaped = (most, least) => {
      for (const x of shapes) {
        if (x[0] < least) return null;
        if (x[0] >= most || !t.includes(x[1])) continue;
        if (typeof x[2] === "function") x[2] = x[2]();
        const m = x[2].exec(t);
        if (m && (x[0] > 3 || /\d/.test(t))) return pad(fill(x[3], m.slice(1).map(g => go(g, deep + 1))));
      }
      return null;
    };
    let r = shaped(1e6, 8);
    if (r !== null) return r;
    const core = bare(t), w = t.split(" ");
    if (core && core !== t && (r = go(core, deep + 1)) !== core) return pad(t.replace(core, () => r));
    for (let i = w.length - 1; i > 2; i--) { const a = w.slice(0, i).join(" "), b = bare(a); if (exact.has(b)) return pad(a.replace(b, () => exact.get(b)) + " " + go(w.slice(i).join(" "), deep + 1)); }
    for (const sep of SEPS) if (t.includes(sep)) {
      const x = t.split(sep).map(y => go(y, deep + 1)).join(sep);
      if (x !== t) return pad(x);
    }
    if ((r = shaped(8, 2)) !== null) return r;
    for (let i = w.length - 1; i > 0; i--) { const a = w.slice(0, i).join(" "); if (exact.has(a) && !keep.has(a)) return pad(exact.get(a) + " " + go(w.slice(i).join(" "), deep + 1)); }
    for (let i = 1; i < w.length; i++) { const b = w.slice(i).join(" "); if (exact.has(b) && !keep.has(b)) return pad(go(w.slice(0, i).join(" "), deep + 1) + " " + exact.get(b)); }
    return s;
  }
  return s => {
    if (done.has(s)) return done.get(s);
    if (done.size > 20000) done.clear();
    let r = go(s, 0);
    if (r !== s && (r.match(MIXED) || []).length > 1) r = s; // better a text left as it was than half of it translated
    r = r.replace(DECIMAL, "$1.$2");
    done.set(s, r);
    return r;
  };
})();
document.documentElement.lang = LANG;
if (LANG !== "it") {
  const SAID = ["aria-label", "placeholder", "title", "alt"], mine = new WeakMap(), ask = window.confirm.bind(window);
  window.confirm = s => ask(T(s));
  const text = n => { const s = n.data; if (mine.get(n) === s || n.parentElement?.closest("pre, textarea, script, style, #term, [translate=no]")) return; const r = T(s); mine.set(n, r); if (r !== s) n.data = r; };
  const says = e => { // what was written here is remembered: a second pass would translate a translation
    for (const k of SAID) {
      const s = e.getAttribute(k), was = mine.get(e) || {};
      if (!s || was[k] === s) continue;
      mine.set(e, { ...was, [k]: T(s) });
      if (T(s) !== s) e.setAttribute(k, T(s));
    }
  };
  const all = n => {
    if (n.nodeType === 3) return text(n);
    if (n.nodeType !== 1) return;
    says(n);
    const w = document.createTreeWalker(n, 5);
    while (w.nextNode()) w.currentNode.nodeType === 3 ? text(w.currentNode) : says(w.currentNode);
  };
  const eye = new MutationObserver(list => {
    for (const m of list) m.type === "childList" ? m.addedNodes.forEach(all) : m.type === "characterData" ? text(m.target) : says(m.target);
  });
  eye.observe(document, { childList: true, subtree: true, characterData: true, attributes: true, attributeFilter: SAID });
  all(document.documentElement);
}
