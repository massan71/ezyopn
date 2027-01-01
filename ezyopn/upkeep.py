"""Il controller Omada software: se TP-Link ha una versione nuova e se questo sistema e' pronto a riceverla. Non installa niente."""
import html, logging, re, time
from .lookout import fetch

log = logging.getLogger("controller omada")
PAGE = "https://support.omadanetworks.com/en/download/software/omada-controller/"
NOTES = "https://static.tp-link.com/"
DAY, STALE = 86400, 30 * 86400
# Cosa chiede ogni versione, dalle sue note di rilascio: da quale si parte, Java, MongoDB (minimo, massimo), sistemi. Le altre non si indovinano
NEEDS = {(6, 4): {"from": (6, 3), "java": 21, "mongo": ((4, 4), (8, 0)), "os": {"debian": ("11", "12"), "ubuntu": ("20.04", "22.04", "24.04")}}}
KNOWN = (6, 4)  # l'ultima versione in cui la documentazione del controller ha tutti i comandi che EzyOpn usa
ROOM = 3 * 1024  # MB liberi: il pacchetto, quello nuovo scompattato e una copia dei dati
FACTS = {"os": r"[a-z]{2,20}", "release": r"[0-9][0-9.]{0,9}", "arch": r"[a-z0-9_]{3,12}", "avx": r"[01]", "java": r"\d{1,3}", "mongo": r"\d{1,3}\.\d{1,3}(?:\.\d{1,4})?", "disk": r"\d{1,9}", "memory": r"\d{1,8}", "package": r"\d{1,3}(?:\.\d{1,5}){2,3}"}


def number(v):
    m = re.fullmatch(r"v?(\d{1,4}(?:\.\d{1,5}){1,3})", str(v or "").strip())
    return tuple(map(int, m[1].split("."))) if m else None


def latest(page):
    """{version, date, notes} dalla pagina dei download di TP-Link."""
    m = re.search(r"latest version:?\s*(\d{1,3}(?:\.\d{1,5}){3})\b", page, re.I)
    if not m: raise ValueError("la pagina di TP-Link è cambiata")
    v, out = m[1], {"version": m[1], "date": None, "notes": None}
    for u in re.findall(r'href="([^"<>]{10,400}\.pdf)"', page):
        u = html.unescape(u).replace(" ", "%20")
        if v in u and u.startswith(NOTES): out["notes"] = u; break
    if d := re.search(r"/(20\d\d)(\d\d)(\d\d)/[^\"/]*" + re.escape(v), page): out["date"] = "-".join(d.groups())
    return out


def facts(text):
    """Le righe chiave=valore raccolte nel container del controller. Cio' che non torna si scarta."""
    out = {}
    for l in str(text)[:4000].splitlines():
        k, _, v = l.partition("=")
        if k in FACTS and re.fullmatch(FACTS[k], v.strip()): out[k] = v.strip()
    return out


def checks(now, new, f):
    """[{what, ok, text}]: ok True, False o None se non si sa."""
    a, b, out = number(now), number(new), []
    add = lambda what, ok, text: out.append({"what": what, "ok": ok, "text": text})
    n = NEEDS.get(b[:2])
    if not n:
        add("Requisiti", None, "EzyOpn non conosce ancora quelli di questa versione: leggili nelle note di TP-Link")
        return out
    start = ".".join(map(str, n["from"]))
    add("Versione di partenza", a[:2] >= n["from"], f"Hai la {now}" + (": si aggiorna direttamente" if a[:2] >= n["from"] else f": passa prima dalla {start}"))
    if not f: return out
    name, rel = f.get("os"), f.get("release", "")
    good = n["os"].get(name)
    young = bool(good and rel not in good and (number(rel + ".0" if "." not in rel else rel) or (0,)) > max(number(x + ".0" if "." not in x else x) for x in good))  # un sistema piu' nuovo di solito va: lo si dice, senza fermare
    add("Sistema", None if young or not good else rel in good, f"{(name or 'sconosciuto').capitalize()} {rel}" + ("" if good and rel in good else ": più nuovo di quelli indicati da TP-Link, di solito funziona" if young else ": non è tra quelli indicati da TP-Link"))
    add("Processore", f["arch"] == "x86_64" if "arch" in f else None, f.get("arch", "sconosciuto") + ("" if f.get("arch") == "x86_64" else ": serve un sistema x64"))
    j = int(f["java"]) if "java" in f else None
    add("Java", None if j is None else True if j == n["java"] else False if j < n["java"] else None, "non trovato" if j is None else f"versione {j}" + ("" if j == n["java"] else f": serve la {n['java']}" if j < n["java"] else f": TP-Link indica la {n['java']}"))
    low, high = n["mongo"]
    g = number(f.get("mongo"))
    say = ".".join(map(str, low)), ".".join(map(str, high))
    fit = g and low <= g[:2] <= high
    add("MongoDB", None if not g else fit, "non trovato" if not g else f"versione {f['mongo']}" + ("" if fit else f": serve tra la {say[0]} e la {say[1]}" + (". Il processore non ha AVX: fermati alla 4.4" if f.get("avx") == "0" else "")))
    d = int(f["disk"]) if "disk" in f else None
    add("Spazio libero", None if d is None else d >= ROOM, "sconosciuto" if d is None else f"{d / 1024:.1f} GB".replace(".", ",") + ("" if d >= ROOM else ": liberane almeno 3"))
    return out


def take(config):
    """Dati raccolti da plugins.sh nel container del controller, da stdin: si tengono e si dice subito com'e' andata."""
    import sys, tomllib
    from .store import Store
    with open(config, "rb") as f: c = tomllib.load(f)
    got = facts(sys.stdin.read(5000))
    if not got: raise SystemExit("Dal container del controller non è arrivato niente di leggibile.")
    s = Store(c["database"])
    s.set_meta("omada_facts", {"facts": got, "at": time.time()})
    v = Upkeep(s, lambda *a: None).view(s.meta("omada_version"))
    if v["state"] == "unknown": return print("Dati salvati. EzyOpn non sa ancora qual è la versione nuova: guarda tra qualche minuto in Wi-Fi e switch.")
    if v["state"] == "ok": return print(f"Il controller è già aggiornato: {v['now']}")
    print(f"Controller Omada: hai la {v['now']}, è uscita la {v['new']}\n")
    for x in v["checks"]: print(f"  {'ok' if x['ok'] else 'NO' if x['ok'] is False else '? '}  {x['what']}: {x['text']}")
    print("\n" + {"ready": "Il tuo sistema è pronto. Prima fai una copia del container e del controller.", "stop": "Non aggiornare ancora: sistema prima le righe con NO.", "unsure": "Qualcosa non è sicuro: guarda le righe con il punto interrogativo."}.get(v["state"], ""))


class Upkeep:
    def __init__(self, store, said): self.store, self.said, self.error = store, said, None

    def look(self, now, t):
        """Una volta al giorno: versione nuova, controlli, e un avviso solo quando cambia qualcosa."""
        try: self.store.set_meta("omada_new", {**latest("".join(fetch(PAGE))), "at": t}); self.error = None
        except Exception as e: self.error = str(e)[:200]; log.info("%s", e)
        self.tell(now, t)

    def view(self, now, t=None):
        x, f = self.store.meta("omada_new") or {}, self.store.meta("omada_facts") or {}
        a, b = number(now), number(x.get("version"))
        out = {"now": now, "new": x.get("version"), "date": x.get("date"), "notes": x.get("notes"), "at": x.get("at"), "error": self.error, "state": "unknown", "checks": [], "facts_at": f.get("at"), "api": None}
        if not a or not b: return out
        if a >= b: return {**out, "state": "ok"}
        fresh = f.get("at", 0) > (t or time.time()) - STALE
        c = checks(now, x["version"], f.get("facts") if fresh else None)
        word = "stop" if any(x["ok"] is False for x in c) else "check" if not fresh else "unsure" if any(x["ok"] is None for x in c) else "ready"
        return {**out, "state": word, "fresh": fresh, "checks": c, "api": b[:2] <= KNOWN}

    def tell(self, now, t=None):
        v = self.view(now, t)
        if v["state"] in ("ok", "unknown") or (self.store.meta("omada_new_told") or [None, None]) in ([v["new"], v["state"]], [v["new"], "ready"]): return
        why = "; ".join(f"{x['what']}, {x['text']}" for x in v["checks"] if x["ok"] is False)
        self.said(f"Controller Omada {v['new']}: " + {"ready": "il tuo sistema è pronto per aggiornarlo", "stop": f"non aggiornarlo ancora. {why}", "check": "c'è una versione nuova. Prima controlla se il tuo sistema è pronto", "unsure": "c'è una versione nuova, ma qualche requisito non è sicuro"}[v["state"]], True)
        self.store.set_meta("omada_new_told", [v["new"], v["state"]])
