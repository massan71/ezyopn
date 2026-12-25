"""Avvisi sui siti: confronta le richieste DNS con gli elenchi scelti. Il confronto si fa qui: fuori non va ne' il sito ne' il dispositivo."""
import array, bisect, hashlib, ipaddress, itertools, logging, os, re, socket, threading, time, urllib.request
from urllib.parse import urlsplit
from .dns import CATEGORIES
from .inventory import clean
from .rules import RuleError
from .sites import HOST, SHARED, domain

log = logging.getLogger("lookout")
RAW = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/%s-onlydomains.txt"
READY = {"adult": "nsfw", "gambling": "gambling.mini", "social": "social", "piracy": "anti.piracy", "bypass": "doh-vpn-proxy-bypass", "threats": "tif.mini", "games": "", "video": ""}  # senza file: domini nostri
STRICT = {"adult", "gambling", "piracy"}  # conta solo il sito aperto: i sottodomini sono spesso pubblicita' dentro altre pagine
FRONT = re.compile(r"(www\d?|m|mobile|[a-z]{2})")
BIG, MANY, FRESH, KEEP = 60_000_000, 1_000_000, 86400, 7 * 86400


def mark(name): return int.from_bytes(hashlib.blake2b(name.encode(), digest_size=8).digest(), "big")


def entry(line):
    """Il dominio di una riga, come lo legge OPNsense: nomi, *.nomi o file hosts."""
    p = [x for x in line.split("#")[0].lower().split() if x not in ("127.0.0.1", "0.0.0.0", "::", "::1")]
    d = p[-1].removeprefix("*.").strip(".") if p else ""
    return d if HOST.fullmatch(d) else None


def address(url):
    """Solo https verso Internet: un elenco non deve diventare un modo per interrogare la rete di casa."""
    url = str(url).strip()
    try:
        u = urlsplit(url)
        ok = u.scheme == "https" and u.hostname and "." in u.hostname and not u.username and not u.password and u.port in (None, 443)
    except ValueError: ok = False
    if not ok or len(url) > 500 or re.search(r"[\s,\"'\\\x00-\x1f\x7f-\uffff]", url): raise RuleError("Indirizzo non valido: deve iniziare con https:// e non contenere spazi, virgole o password.")
    return url


class Safe(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, new):
        public(new)
        return super().redirect_request(req, fp, code, msg, headers, new)


def public(url):
    host = urlsplit(address(url)).hostname
    if not all(ipaddress.ip_address(x[4][0].split("%")[0]).is_global for x in socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)): raise RuleError("L'indirizzo porta dentro la rete di casa.")


def fetch(url):
    """Righe dell'elenco, con un limite di peso."""
    public(url)
    with urllib.request.build_opener(Safe).open(urllib.request.Request(url, headers={"User-Agent": "EzyOpn"}), timeout=60) as r:
        size = 0
        while line := r.readline(4096):
            size += len(line)
            if size > BIG: raise RuleError("Elenco troppo grande.")
            yield line.decode("utf-8", "ignore")


class Lookout(threading.Thread):
    def __init__(self, svc, folder):
        super().__init__(daemon=True, name="lookout")
        self.svc, self.store, self.folder, self.fetch = svc, svc.store, folder, fetch
        self.wake, self.lock, self.edit, self.data, self.busy = threading.Event(), threading.Lock(), threading.Lock(), {}, None

    # --- scelte
    def settings(self): return {"on": [], "macs": [], **self.svc.house.settings()["watch"]}

    def custom(self): return self.svc.house.settings()["lists"]

    def names(self): return {**{k: CATEGORIES[k][0] for k in READY}, **{x["id"]: x["name"] for x in self.custom()}}

    def active(self): return bool(set(self.settings()["on"]) & self.names().keys())

    def save(self, b):
        with self.edit:
            s, before, all_ = self.settings(), self.active(), self.names()
            if "on" in b: s["on"] = [k for k in all_ if k in b["on"]]
            if "macs" in b:
                s["macs"] = sorted({str(m).lower() for m in b["macs"]})
                if not set(s["macs"]) <= {r["mac"] for r in self.store.rows("SELECT mac FROM devices")}: raise RuleError("Uno dei dispositivi non è conosciuto.")
            if s["on"] and not before and not self.svc.sites.settings()["on"]:  # si parte da adesso, non dall'ora passata
                with self.svc.sites.lock:
                    self.store.set_meta("sites_last", time.time())
                    self.svc.sites.last = None
            self.svc.house.change(watch=s)
        self.svc.audit("Avvisi sui siti: " + (", ".join(all_[k] for k in s["on"]) or "spenti"), "app")
        self.wake.set()
        self.svc.sites.wake.set()
        return {"ok": True}

    def list_save(self, b):
        name, url = clean(b.get("name"), 40), str(b.get("url") or "").strip()
        if not name: raise RuleError("Scrivi un nome per l'elenco.")
        if url: x = {"url": address(url)}
        else:
            x = {"domains": list(dict.fromkeys(domain(t) for t in re.split(r"[\s,;]+", str(b.get("domains") or "")) if t))}
            if not x["domains"]: raise RuleError("Scrivi almeno un sito, oppure l'indirizzo di un elenco.")
            if len(x["domains"]) > 300: raise RuleError("Al massimo 300 siti: per averne di più usa l'indirizzo di un elenco.")
        with self.edit:
            all_, i = self.custom(), b.get("id")
            if i and not any(y["id"] == i for y in all_): raise RuleError("Elenco non trovato.")
            if any(n.lower() == name.lower() and k != i for k, n in self.names().items()): raise RuleError("C'è già un elenco con questo nome.")
            if not i:
                if len(all_) >= 20: raise RuleError("Al massimo 20 elenchi tuoi.")
                i = f"mio{self.store.meta('lists_next', 1)}"
                self.store.set_meta("lists_next", int(i[3:]) + 1)
            x = {"id": i, "name": name, **x}
            self._forget(i)
            self.svc.house.change(lists=[x if y["id"] == i else y for y in all_] if any(y["id"] == i for y in all_) else [*all_, x])
        self._changed("Elenco salvato: " + name)
        return {"ok": True, "id": i}

    def list_delete(self, b):
        with self.edit:
            i, h = b["id"], self.svc.house.settings()
            x = next((y for y in h["lists"] if y["id"] == i), None)
            if not x: raise RuleError("Elenco non trovato.")
            w = self.settings()
            self.svc.house.change(lists=[y for y in h["lists"] if y["id"] != i], watch={**w, "on": [k for k in w["on"] if k != i]}, filters={k: [c for c in v if c != i] for k, v in h["filters"].items()})
            self._forget(i)
        self._changed("Elenco eliminato: " + x["name"])
        return {"ok": True}

    def _changed(self, text):
        self.svc.audit(text, "app")
        self.wake.set()
        self.svc.filters.busy = True
        self.svc.filters.wake.set()

    # --- elenchi scaricati
    def _path(self, k): return os.path.join(self.folder, f"list-{k}.bin")

    def _forget(self, k):
        with self.lock:
            self.data.pop(k, None)
            self.store.set_meta("lists", {a: v for a, v in self.store.meta("lists", {}).items() if a != k})
            try: os.unlink(self._path(k))
            except OSError: pass

    def _url(self, k):
        if k in READY: return RAW % READY[k] if READY[k] else None
        return next((x.get("url") for x in self.custom() if x["id"] == k), None)

    def _own(self, k): return set(CATEGORIES[k][3]) if k in READY else set(next((x.get("domains") or [] for x in self.custom() if x["id"] == k), []))

    def load(self, k):
        """Scarica un elenco e ne tiene solo le impronte: otto byte a sito."""
        url, a = self._url(k), array.array("Q")
        for line in self.fetch(url):
            if d := entry(line):
                a.append(mark(d))
                if len(a) > MANY: raise RuleError("Elenco troppo grande.")
        if not a: raise RuleError("Nessun sito riconosciuto. Servono nomi semplici, uno per riga, o un file hosts.")
        a = array.array("Q", (k for k, _ in itertools.groupby(sorted(a))))
        with self.lock:
            if self._url(k) != url: return  # cambiato nel frattempo
            with open(self._path(k) + ".new", "wb") as f: a.tofile(f)
            os.replace(self._path(k) + ".new", self._path(k))
            self.data[k] = a
            self._note(k, ts=time.time(), n=len(a), error=None)

    def _note(self, k, **kw):
        m = self.store.meta("lists", {})
        self.store.set_meta("lists", {**m, k: {**m.get(k, {}), "tried": time.time(), **kw}})

    def tick(self):
        on, mine = set(self.settings()["on"]), {x["id"] for x in self.custom()}
        for k in [k for k in self.data if k not in on]: self.data.pop(k, None)
        for k in self.names():
            if self.svc.stop.is_set(): return
            if not self._url(k) or k not in on | mine: continue
            m = self.store.meta("lists", {}).get(k, {})
            if k in on and k not in self.data and m.get("n"):
                try:
                    a = array.array("Q")
                    with open(self._path(k), "rb") as f: a.frombytes(f.read())
                    self.data[k] = a
                except (OSError, ValueError): m = {}
            if time.time() - m.get("ts", 0) < FRESH or m.get("error") and time.time() - m.get("tried", 0) < 1800: continue
            self.busy, url = k, self._url(k)
            try: self.load(k)
            except Exception as e:
                log.warning("elenco %s: %s", k, e)
                if self._url(k) == url: self._note(k, error=str(e) if isinstance(e, RuleError) else "Non riesco a scaricarlo. Riprovo tra mezz'ora.")
            finally: self.busy = None
        self.store.write("DELETE FROM alarms WHERE kind='site' AND ts<?", (time.time() - KEEP,))

    def run(self):
        while not self.svc.stop.is_set():
            try: self.tick()
            except Exception: log.exception("elenchi")
            self.wake.wait(600)
            self.wake.clear()

    # --- confronto
    def match(self, k, host, own=None):
        """Il nome dell'elenco che comprende questo sito, o niente."""
        p, a, own = host.split("."), self.data.get(k), self._own(k) if own is None else own
        for i in range(len(p) - 1):
            d = ".".join(p[i:])
            if d in SHARED and d != host: continue
            if d in own: return d
            if a:
                m = mark(d)
                j = bisect.bisect_left(a, m)
                if j < len(a) and a[j] == m: return d if k not in STRICT or i == 0 or i == 1 and FRONT.fullmatch(p[0]) else None
        return None

    def look(self, seen):
        """seen: (dispositivo, sito, bloccato). Un avviso al giorno per dispositivo e per elenco."""
        s, names, found = self.settings(), self.names(), {}
        ok = self.svc.house.settings()["domains"]["allow"]
        own = {k: self._own(k) for k in s["on"]}
        for mac, host, blocked in seen:
            if s["macs"] and mac not in s["macs"] or any(host == d or host.endswith("." + d) for d in ok): continue
            for k in s["on"]:
                if k in names and (d := self.match(k, host, own[k])): found.setdefault((mac, k), {}).setdefault(d, []).append(blocked)
        for (mac, k), sites in found.items():
            free = [d for d, b in sites.items() if not all(b)]
            d, more = (free or list(sites))[0], len(free or sites) - 1
            text = f"{names[k]}: ha chiesto {d}" + (f" e {'un altro sito' if more == 1 else f'altri {more} siti'}" if more else "") + ("" if free else ". Un filtro lo ha fermato" if not more else ". Un filtro li ha fermati")
            self.svc.habits.tell("site-" + k, mac, text, kind="site", about={"list": k, "name": names[k], "site": d, "blocked": not free})

    def view(self):
        s, f, m, S = self.settings(), self.svc.filters.view(), self.store.meta("lists", {}), self.svc.sites
        house, mine = f["scopes"][0]["on"], {x["id"]: x for x in self.custom()}
        return {"lists": [{"key": k, "name": n, "about": CATEGORIES[k][1] if k in READY else "", "mine": k in mine, "url": mine.get(k, {}).get("url"), "domains": mine.get(k, {}).get("domains"),
                           "warn": k in s["on"], "block": k in house, "groups": [x["name"] for x in f["scopes"][1:] if k in x["on"]], "n": m.get(k, {}).get("n") if self._url(k) else len(self._own(k)), "error": m.get(k, {}).get("error"),
                           "loading": self.busy == k or bool(self._url(k)) and not m.get(k) and (k in mine or k in s["on"])} for k, n in self.names().items()],
                "macs": s["macs"], "busy": f["busy"], "filters_error": f["error"], "error": S.error if self.active() else None, "stats_off": S.off, "blind": S.blind, "free": len(S.settings()["free"])}
