"""Il controller Omada software e MISP: se c'e' una versione nuova e se questo sistema e' pronto a riceverla. Non installa niente."""
import html, json, logging, re, time
from .lookout import fetch

log = logging.getLogger("versioni nuove")
PAGE = "https://support.omadanetworks.com/en/download/software/omada-controller/"
NOTES = "https://static.tp-link.com/"
DAY, STALE = 86400, 30 * 86400
# Cosa chiede ogni versione, dalle sue note di rilascio: da quale si parte, Java, MongoDB (minimo, massimo), sistemi. Le altre non si indovinano
NEEDS = {(6, 4): {"from": (6, 3), "java": 21, "mongo": ((4, 4), (8, 0)), "os": {"debian": ("11", "12"), "ubuntu": ("20.04", "22.04", "24.04")}}}
KNOWN = (6, 4)  # l'ultima versione in cui la documentazione del controller ha tutti i comandi che EzyOpn usa
ROOM = 3 * 1024  # MB liberi: il pacchetto, quello nuovo scompattato e una copia dei dati
FACTS = {"os": r"[a-z]{2,20}", "release": r"[0-9][0-9.]{0,9}", "arch": r"[a-z0-9_]{3,12}", "avx": r"[01]", "java": r"\d{1,3}", "mongo": r"\d{1,3}\.\d{1,3}(?:\.\d{1,4})?", "disk": r"\d{1,9}", "memory": r"\d{1,8}", "package": r"\d{1,3}(?:\.\d{1,5}){2,3}", "updater": r"[01]", "pending": r"\d{1,5}"}
MISP_TAGS, MISP_NOTES, MISP_KNOWN = "https://api.github.com/repos/MISP/MISP/tags?per_page=100", "https://github.com/MISP/MISP/releases/tag/v", (3, 0)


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


def misp_latest(page, now):
    """La piu' alta tra le versioni con lo stesso primo numero; se non ce ne sono di nuove, la piu' alta in assoluto."""
    have = sorted((v, x["name"][1:]) for x in json.loads(page) if re.fullmatch(r"v\d{1,3}(\.\d{1,5}){2}", str(x.get("name"))) and (v := number(x["name"])))
    if not have: raise ValueError("GitHub non ha dato le versioni di MISP")
    a = number(now)
    same = [x for x in have if a and x[0][0] == a[0]]
    v = (same[-1] if same and same[-1][0] > a else have[-1])[1]
    return {"version": v, "date": None, "notes": MISP_NOTES + v}


def misp_checks(now, new, f):
    a, b, out = number(now), number(new), []
    add = lambda what, ok, text: out.append({"what": what, "ok": ok, "text": text})
    add("Versione di partenza", True if a[0] == b[0] else None, f"Hai la {now}" + (": si aggiorna direttamente" if a[0] == b[0] else ": è un salto di versione, leggi prima le note"))
    if not f: return out
    add("Come si aggiorna", True if f.get("updater") == "1" else None, "C'è il comando misp-update" if f.get("updater") == "1" else "Non c'è misp-update: usa il metodo con cui l'hai installato")
    d, m, p = (int(f[k]) if k in f else None for k in ("disk", "memory", "pending"))
    add("Spazio libero", None if d is None else d >= ROOM, "sconosciuto" if d is None else f"{d / 1024:.1f} GB".replace(".", ",") + ("" if d >= ROOM else ": liberane almeno 3"))
    add("Memoria", None if m is None or m < 2500 else True, "sconosciuta" if m is None else f"{m / 1024:.1f} GB".replace(".", ",") + ("" if m >= 2500 else ": meglio 3 durante l'aggiornamento"))
    if p is not None: add("Pacchetti di sistema", True, f"Da aggiornare: {p}, anche dopo" if p else "Aggiornati")
    return out


def take(config, what="omada"):
    """Dati raccolti da plugins.sh nel container, da stdin: si tengono e si dice subito com'e' andata."""
    import sys, tomllib
    from .store import Store
    with open(config, "rb") as f: c = tomllib.load(f)
    got = facts(sys.stdin.read(5000))
    if not got: raise SystemExit("Dal container non è arrivato niente di leggibile.")
    s, K = Store(c["database"]), KEEP[what]
    s.set_meta(what + "_facts", {"facts": got, "at": time.time()})
    v = K(s, lambda *a: None).view(s.meta(what + "_version"))
    if v["state"] == "unknown": return print("Dati salvati. EzyOpn non sa ancora se c'è una versione nuova: guarda nell'app tra qualche minuto.")
    if v["state"] == "ok": return print(f"{K.NAME} è già aggiornato: {v['now']}")
    print(f"{K.NAME}: hai la {v['now']}, è uscita la {v['new']}\n")
    for x in v["checks"]: print(f"  {'ok' if x['ok'] else 'NO' if x['ok'] is False else '? '}  {x['what']}: {x['text']}")
    print("\n" + {"ready": "Il tuo sistema è pronto. Prima fai una copia del container.", "stop": "Non aggiornare ancora: sistema prima le righe con NO.", "unsure": "Qualcosa non è sicuro: guarda le righe con il punto interrogativo."}.get(v["state"], ""))


class Upkeep:
    KEY, NAME, TOP = "omada", "Controller Omada", KNOWN

    def __init__(self, store, said): self.store, self.said, self.error = store, said, None
    def meta(self, k, *v): return self.store.set_meta(f"{self.KEY}_{k}", v[0]) if v else self.store.meta(f"{self.KEY}_{k}")
    def newest(self, now): return latest("".join(fetch(PAGE)))
    def checks(self, *a): return checks(*a)

    def look(self, now, t):
        """Una volta al giorno: versione nuova, controlli, e un avviso solo quando cambia qualcosa."""
        try: self.meta("new", {**self.newest(now), "at": t}); self.error = None
        except Exception as e: self.error = str(e)[:200]; log.info("%s: %s", self.NAME, e)
        self.tell(now, t)

    def mind(self, now, t):
        """Da chiamare spesso con la versione installata: tiene il conto da se'."""
        if t - (self.meta("new_at") or 0) > DAY: self.meta("new_at", t); self.look(now, t)
        else: self.tell(now, t)

    def view(self, now, t=None):
        x, f = self.meta("new") or {}, self.meta("facts") or {}
        a, b = number(now), number(x.get("version"))
        out = {"now": now, "new": x.get("version"), "date": x.get("date"), "notes": x.get("notes"), "at": x.get("at"), "error": self.error, "state": "unknown", "checks": [], "facts_at": f.get("at"), "api": None}
        if not a or not b: return out
        if a >= b: return {**out, "state": "ok"}
        fresh = f.get("at", 0) > (t or time.time()) - STALE
        c = self.checks(now, x["version"], f.get("facts") if fresh else None)
        word = "stop" if any(x["ok"] is False for x in c) else "check" if not fresh else "unsure" if any(x["ok"] is None for x in c) else "ready"
        return {**out, "state": word, "fresh": fresh, "checks": c, "api": b[:2] <= self.TOP}

    def tell(self, now, t=None):
        v = self.view(now, t)
        if v["state"] in ("ok", "unknown") or (self.meta("new_told") or [None, None]) in ([v["new"], v["state"]], [v["new"], "ready"]): return
        why = "; ".join(f"{x['what']}, {x['text']}" for x in v["checks"] if x["ok"] is False)
        self.said(f"{self.NAME} {v['new']}: " + {"ready": "il tuo sistema è pronto per aggiornarlo", "stop": f"non aggiornarlo ancora. {why}", "check": "c'è una versione nuova. Prima controlla se il tuo sistema è pronto", "unsure": "c'è una versione nuova, ma qualche requisito non è sicuro"}[v["state"]], True)
        self.meta("new_told", [v["new"], v["state"]])


class MispKeep(Upkeep):
    KEY, NAME, TOP = "misp", "MISP", MISP_KNOWN

    def newest(self, now): return misp_latest("".join(fetch(MISP_TAGS)), now)
    def checks(self, *a): return misp_checks(*a)


KEEP = {"omada": Upkeep, "misp": MispKeep}
