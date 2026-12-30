"""Apparecchi e programmi che non ricevono piu' aggiornamenti, o di un modello gia' preso di mira.

Due elenchi pubblici, scaricati una volta al giorno e consultati qui: le date di endoflife.date (MIT) e il catalogo CISA delle falle sfruttate (pubblico dominio).
Nessun nome di dispositivo esce per essere cercato. Il modello si legge da come l'apparecchio si presenta: nel dubbio si tace.
"""
import json, logging, os, re, threading, time
from datetime import date, timedelta
from . import lookout
from .inventory import plain

log = logging.getLogger("aggiornamenti finiti")
ENDS = "https://raw.githubusercontent.com/endoflife-date/endoflife.date/master/products/%s.md"
KEV = "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json"
# prodotto: cio' che manca davanti al nome del modello
MODELS = {"iphone": "iPhone ", "ipad": "", "apple-watch": "Apple Watch ", "samsung-mobile": "", "samsung-galaxy-tab": "", "samsung-galaxy-watch": "", "pixel": "", "oneplus": "OnePlus ", "motorola-mobility": "", "nokia": "", "sony-xperia": "", "fairphone": ""}
SYSTEMS = {"opnsense": "OPNsense", "debian": "Debian", "ubuntu": "Ubuntu"}
# la versione di Debian o Ubuntu, da quella di OpenSSH che ognuna porta con se'
SSH = {"debian": {"7.4": "9", "7.9": "10", "8.4": "11", "9.2": "12", "10.0": "13"}, "ubuntu": {"7.2": "16.04", "7.6": "18.04", "8.2": "20.04", "8.9": "22.04", "9.6": "24.04"}}
VARIANT = {"plus", "pro", "ultra", "fe", "max", "mini", "lite", "edge", "se", "xl", "note", "fold", "classic", "neo", "5g", "active", "power"}
DAY, HOUR, SOON = 86400, 3600, 90


def words(t): return " ".join(re.sub(r"[^\w]+", " ", str(t).lower().replace("+", " plus ")).split())


def ends(raw, before=""):
    """[(nome, sigla Samsung, fine)] da una pagina di endoflife.date. fine: «2026-08-31», vero (gia' finito) o falso (nessuna data)."""
    out, x = [], None
    head = raw.split("\n---", 1)[0]
    if "\nreleases:" not in head: raise ValueError("elenco senza versioni")
    def close():
        if x and "eol" in x:
            name = re.sub(r"\((\d+)(?:st|nd|rd|th) generation\)", r"\1", x.get("releaseLabel") or x["releaseCycle"], flags=re.I)
            if "__" in name: name = x["releaseCycle"]
            e = {"true": True, "false": False}.get(x["eol"], x["eol"])
            if e not in (True, False): date.fromisoformat(e)
            code = re.search(r"SM-([A-Z]\d{3,4})", x.get("link", ""))
            out.append([name if before and name.lower().startswith(before.lower().strip()) else before + name, code[1].lower() if code else "", e])
    for line in head.split("\nreleases:", 1)[1].splitlines():
        m = re.match(r"(  - |    )(\w+): *(\"[^\"]*\"|'[^']*'|[^#]*)", line)
        if not m: continue
        if m[1] == "  - ": close(); x = {}
        if x is not None: x[m[2]] = m[3].strip().strip("\"'")
    close()
    if not out: raise ValueError("elenco vuoto")
    return out


def models(t, join=True):
    """Le sigle di modello in un testo: lettere e almeno due cifre, senza trattini. «DIR-820L» e «DIR 820L» diventano dir820l.
    join: unisce due parole vicine; nei testi del catalogo no, «port 80» non e' un modello."""
    parts = [re.sub(r"[^a-z0-9]", "", p) for p in re.split(r"[\s,;/()|]+", str(t).lower()) if not p.startswith(("cve-", "cwe-"))]
    both = parts + [a + b for a, b in zip(parts, parts[1:]) if join and a.isalpha() and len(a) < 5 and b[:1].isdigit()]
    return {p for p in both if 4 <= len(p) <= 16 and re.search("[a-z]", p) and len(re.findall(r"\d", p)) > 1 and not re.fullmatch(r"v?\d+[a-z]?|(rce|build|version|before)\w*", p)}


def flaws(raw):
    """[{maker, name, models, cve, dead}] dal catalogo CISA: solo le voci che nominano un modello."""
    out, rows = [], json.loads(raw)["vulnerabilities"]
    if len(rows) < 500: raise ValueError("il catalogo è troppo corto")
    for v in rows:
        about = f"{v['product']} {v['vulnerabilityName']} {v['shortDescription']}"
        makers = [m for m in (re.sub(r"[^a-z0-9]", "", x.lower()) for x in re.split(r" and |\(|\)", v["vendorProject"])) if len(m) > 1]
        if makers and re.fullmatch(r"CVE-\d{4}-\d{4,7}", v["cveID"]) and (m := models(about, False)):
            out.append({"maker": makers, "name": f"{v['vendorProject']} {v['product']}"[:80], "models": sorted(m), "cve": v["cveID"], "dead": bool(re.search(r"end[- ]of[- ](life|service)|\bEoL\b", v["shortDescription"], re.I))})
    return out


class Life(threading.Thread):
    def __init__(self, svc, folder):
        super().__init__(daemon=True, name="vita")
        self.svc, self.store, self.path, self.fetch = svc, svc.store, os.path.join(folder, "vita.json"), lookout.fetch
        self.error, self.at, self.names, self.codes, self.systems, self.by = None, 0, {}, {}, {}, {}

    def build(self, d):
        names, codes, systems, by = {}, {}, {}, {}
        for p, rows in d["ends"].items():
            for name, code, e in rows:
                if p in SYSTEMS: systems[p, name] = e; continue
                w = words(name)
                if len(w.split()) > 1 and (p == "iphone" or re.search(r"\d", w)): names[w] = (name, e)  # «Pixel» o «Galaxy Watch» da soli non dicono quale
                if code: codes[code] = (name, e)
        for f in d["kev"]:
            for m in f["models"]: by.setdefault(m, []).append(f)
        self.names, self.codes, self.systems, self.by, self.at = names, codes, systems, by, d["ts"]

    def load(self):
        try:
            with open(self.path, encoding="utf-8") as f: d = json.load(f)
            self.build(d)
            return d
        except FileNotFoundError: pass
        except (OSError, ValueError, KeyError, TypeError): log.warning("elenchi illeggibili: li riscarico")
        return {"ends": {}, "kev": []}

    def download(self):
        """Un elenco che non arriva lascia al suo posto quello di prima."""
        d, last = self.load(), None
        for p in (*MODELS, *SYSTEMS):
            if self.svc.stop.is_set(): return
            try: d["ends"][p] = ends("".join(self.fetch(ENDS % p)), MODELS.get(p, ""))
            except Exception as e: last = e; log.warning("%s: %s", p, e)
        try: d["kev"] = flaws("".join(self.fetch(KEV)))
        except Exception as e: last = e; log.warning("catalogo CISA: %s", e)
        d["ts"] = time.time() if last is None else 0
        with open(self.path + ".nuovo", "w", encoding="utf-8") as f: json.dump(d, f, separators=(",", ":"))
        os.replace(self.path + ".nuovo", self.path)
        self.build(d)
        self.error = plain(last).rstrip(".") if last else None

    # --- riconoscere
    def phone(self, text):
        """(nome, fine) del telefono, tablet o orologio nominato nel testo. Il piu' preciso; se segue una variante sconosciuta, niente."""
        if (m := re.search(r"\bsm[- _]?([a-z]\d{3,4})", text.lower())) and m[1] in self.codes: return self.codes[m[1]]
        t = f" {words(text)} "
        best = max((n for n in self.names if f" {n} " in t), key=len, default=None)
        if not best: return None
        after = t.split(f" {best} ", 1)[1].split()
        return None if after and after[0] in VARIANT else self.names[best]

    def os(self, banner):
        """(sistema, versione) da cio' che risponde SSH."""
        if m := re.search(r"\+deb(\d+)u", banner): return "debian", m[1]
        if m := re.search(r"OpenSSH_([\d.]+)p\d+ (Debian|Ubuntu)", banner):
            if v := SSH[m[2].lower()].get(m[1]): return m[2].lower(), v

    def system(self, name, version):
        """{what, date, state} se la versione e' finita o sta per finire."""
        return self.judge(f"{SYSTEMS[name]} {version}", self.systems.get((name, version), False))

    @staticmethod
    def judge(what, e, today=None):
        today = today or date.today()
        if e is True: return {"what": what, "date": None, "state": "ended"}
        if e and (d := date.fromisoformat(e)) <= today + timedelta(days=SOON): return {"what": what, "date": f"{d:%d/%m/%Y}", "state": "ended" if d <= today else "soon"}
        return None

    def seen(self, d):
        """Cio' che un dispositivo dice di se', oltre al nome scelto dalla persona. La nota resta fuori: e' privata."""
        row = self.store.one("SELECT ports FROM census WHERE mac=?", (d["mac"],))
        ports = json.loads(row["ports"]) if row else []
        return [d.get("custom_name") or "", d.get("called") or d.get("name") or "", d.get("guess") or ""], [p["info"] for p in ports if p.get("info")]

    def of(self, d):
        """Cosa si sa di un dispositivo: {ended: [...], flaws: {name, cves, dead} o None}."""
        said, heard = self.seen(d)
        out = []
        if x := next((p for t in said if t and (p := self.phone(t))), None): out.append(self.judge(*x))
        if x := next((o for t in heard if (o := self.os(t))), None): out.append(self.system(*x))
        texts = said + heard
        maker = re.sub(r"[^a-z0-9]", "", " ".join([d.get("vendor") or "", *texts]).lower())
        mine = set().union(*map(models, texts))
        found = {f["cve"]: f for m in mine for f in self.by.get(m, ()) if any(k in maker for k in f["maker"])}
        if "dlink" in maker: found |= {f["cve"]: f for m in mine if m[-1] == "l" for f in self.by.get(m[:-1], ()) if "dlink" in f["maker"]}  # CISA scrive DIR-820 per il DIR-820L
        hit = {"name": next(iter(found.values()))["name"], "cves": sorted(found, reverse=True), "dead": any(f["dead"] for f in found.values())} if found else None
        return {"ended": [x for x in out if x], "flaws": hit}

    @staticmethod
    def own():
        """Il sistema del container di EzyOpn."""
        try:
            with open("/etc/os-release") as f: x = dict(re.findall(r'^(ID|VERSION_ID)="?([\w.]+)', f.read(), re.M))
        except OSError: return None
        return (x["ID"], x["VERSION_ID"]) if x.get("ID") in SYSTEMS and "VERSION_ID" in x else None

    # --- per la pagina Controlli
    @staticmethod
    def say(x): return ("Non riceve più correzioni di sicurezza" if x["state"] == "ended" else "Le correzioni di sicurezza stanno per finire") + (f": {x['what']}, fino al {x['date']}." if x["date"] else f": {x['what']}.")

    @staticmethod
    def warn(f):
        n = len(f["cves"])
        return (f"Il suo modello ha una falla già usata negli attacchi: {f['cves'][0]}" if n == 1 else f"Il suo modello ha {n} falle già usate negli attacchi: " + ", ".join(f["cves"][:4])) + (". Il produttore potrebbe non correggerla più: meglio sostituirlo." if f["dead"] else ". Controlla che il suo software sia aggiornato.")

    def checks(self, w):
        """[(livello, titolo, dettaglio)]"""
        if not self.names and not self.by: return [("info", "Apparecchi senza più aggiornamenti", "Gli elenchi non sono ancora arrivati.")] if self.error else []
        out = []
        for m, d in w.devices.items():
            if (d.get("last_seen") or 0) < time.time() - 30 * DAY: continue
            r = self.of(d)
            if r["flaws"]: out.append(("warn", f"{w.name(m)}: modello preso di mira", self.warn(r["flaws"])))
            for x in r["ended"]: out.append(("warn" if x["state"] == "ended" else "info", f"{w.name(m)}: aggiornamenti " + ("finiti" if x["state"] == "ended" else "quasi finiti"), self.say(x)))
        if (o := self.own()) and (x := self.system(*o)): out.append(("warn" if x["state"] == "ended" else "info", "Il container di EzyOpn: aggiornamenti " + ("finiti" if x["state"] == "ended" else "quasi finiti"), self.say(x)))
        return out or [("ok", "Nessun apparecchio abbandonato, tra quelli riconosciuti", "Se EzyOpn non può sapere il modello, scrivilo nel nome del dispositivo: per esempio «Galaxy S9» o «DIR-820L».")]

    def announce(self):
        """Un avviso solo, la prima volta che il modello di un dispositivo entra nel catalogo."""
        told = set(self.store.meta("life_told") or [])
        for d in self.store.rows("SELECT * FROM devices WHERE last_seen>?", (time.time() - 30 * DAY,)):
            f = self.of(d)["flaws"]
            if not f or not (new := [c for c in f["cves"] if f"{d['mac']} {c}" not in told]): continue
            told |= {f"{d['mac']} {c}" for c in new}
            self.store.set_meta("life_told", sorted(told)[-2000:])
            if (key := f"model:{d['mac']}") not in self.svc.house.settings()["mute"]: self.svc.alarm("threat", d["mac"], self.warn({**f, "cves": new}), mute=key)

    def run(self):
        self.load()
        while not self.svc.stop.is_set():
            try:
                if time.time() - self.at > DAY: self.download()
                self.announce()
            except Exception as e:
                self.error = plain(e).rstrip(".")
                log.warning("%s", e)
            self.svc.stop.wait(HOUR)
