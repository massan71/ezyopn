"""Avvisi sui siti: confronta le richieste DNS con gli elenchi scelti. Il confronto si fa qui: fuori non va ne' il sito ne' il dispositivo."""
import array, bisect, hashlib, ipaddress, itertools, json, logging, os, re, socket, threading, time, urllib.request
from urllib.parse import urlsplit
from . import ready
from .dns import CATEGORIES, WEB
from .inventory import clean
from .rules import RuleError, _ports
from .sites import HOST, SHARED, domain

log = logging.getLogger("lookout")
RAW = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/%s-onlydomains.txt"
READY = {"adult": "nsfw", "gambling": "gambling.mini", "social": "social", "piracy": "anti.piracy", "bypass": "doh-vpn-proxy-bypass", "threats": "tif.mini", "games": "", "video": "", "relay": "", "new": WEB["new"],
         "tor": "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/et_tor.ipset"}  # senza file: domini nostri
STRICT = {"adult", "gambling", "piracy"}  # conta solo il sito aperto: i sottodomini sono spesso pubblicita' dentro altre pagine
FRONT = re.compile(r"(www\d?|m|mobile|[a-z]{2})")
BIG, MANY, FRESH, KEEP = 60_000_000, 1_000_000, 86400, 7 * 86400
WALL = 10_000  # indirizzi di un elenco che si possono dare al firewall


# nomi che da soli non dicono di che servizio si tratta
SERVICES = {**dict.fromkeys(("mask.icloud.com", "mask-h2.icloud.com", "mask-api.icloud.com", "mask.apple-dns.net"), "Private Relay di Apple"),
            **dict.fromkeys(("nordvpn.com", "nordcdn.com", "napps-1.com", "napps-2.com", "napps-3.com"), "NordVPN"),
            "protonvpn.com": "Proton VPN", "surfshark.com": "Surfshark", "expressvpn.com": "ExpressVPN", "mullvad.net": "Mullvad", "windscribe.com": "Windscribe", "cyberghostvpn.com": "CyberGhost"}


def service(host):
    p = host.split(".")
    return next((SERVICES[d] for i in range(len(p) - 1) if (d := ".".join(p[i:])) in SERVICES), None)


def mark(name): return int.from_bytes(hashlib.blake2b(name.encode(), digest_size=8).digest(), "big")


def entry(line):
    """Il dominio di una riga, come lo legge OPNsense: nomi, *.nomi o file hosts."""
    p = [x for x in line.split("#")[0].lower().split() if x not in ("127.0.0.1", "0.0.0.0", "::", "::1")]
    d = p[-1].removeprefix("*.").strip(".") if p else ""
    return d if HOST.fullmatch(d) else None


def net(text):
    """Un indirizzo o una rete, in forma normale. None se non lo e'."""
    try: n = ipaddress.ip_network(str(text).strip(), strict=False)
    except ValueError: return None
    return n if n.prefixlen else None


class Nets:
    """Indirizzi e reti di un elenco, da confrontare in fretta."""
    def __init__(self, items):
        self.by = {}
        for t in items:
            n = ipaddress.ip_network(t)
            self.by.setdefault((n.version, n.prefixlen), set()).add(int(n.network_address))

    def __contains__(self, ip):
        try: a = ipaddress.ip_address(str(ip))
        except ValueError: return False
        x, size = int(a), a.max_prefixlen
        return any(v == a.version and (x >> size - p << size - p) in s for (v, p), s in self.by.items())


def address(url, most=500):
    """Solo https verso Internet: un elenco non deve diventare un modo per interrogare la rete di casa."""
    url = str(url).strip()
    try:
        u = urlsplit(url)
        ok = u.scheme == "https" and u.hostname and "." in u.hostname and not u.username and not u.password and u.port in (None, 443)
    except ValueError: ok = False
    if not ok or len(url) > most or re.search(r"[\s,\"'\\\x00-\x1f\x7f-\uffff]", url): raise RuleError("Indirizzo non valido: deve iniziare con https:// e non contenere spazi, virgole o password.")
    return url


class Safe(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, new):
        public(new)
        return super().redirect_request(req, fp, code, msg, headers, new)


def public(url):
    host = urlsplit(address(url, 4000)).hostname  # GitHub rimanda a indirizzi firmati, lunghi quasi mille caratteri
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
        self.nets, self.seen = {}, {}  # elenchi di indirizzi: per il confronto, e gia' letti dal disco

    # --- scelte
    def settings(self): return {"on": [], "macs": [], "quiet": [], **self.svc.house.settings()["watch"]}

    def custom(self): return self.svc.house.settings()["lists"]

    def names(self): return {**{k: CATEGORIES[k][0] for k in READY}, **{x["id"]: x["name"] for x in self.custom()}}

    def active(self): return bool(set(self.settings()["on"]) & self.names().keys())

    def save(self, b):
        with self.edit:
            s, before, all_ = self.settings(), self.active(), self.names()
            if "on" in b: s["on"], s["quiet"] = [k for k in all_ if k in b["on"]], [k for k in s["quiet"] if k not in b["on"]]
            if "quiet" in b: s["quiet"], s["on"] = [k for k in all_ if k in b["quiet"]], [k for k in s["on"] if k not in b["quiet"]]
            if "macs" in b:
                s["macs"] = sorted({str(m).lower() for m in b["macs"]})
                if not set(s["macs"]) <= {r["mac"] for r in self.store.rows("SELECT mac FROM devices")}: raise RuleError("Uno dei dispositivi non è conosciuto.")
            if s["on"] and not before and not self.svc.sites.settings()["on"]:  # si parte da adesso, non dall'ora passata
                with self.svc.sites.lock:
                    self.store.set_meta("sites_last", time.time())
                    self.svc.sites.last = None
            self.svc.house.change(watch=s)
        self.svc.audit("Avvisi sui siti: " + (", ".join(all_[k] for k in s["on"]) or "spenti") + ("" if not s["quiet"] else ". Fidati: " + ", ".join(all_[k] for k in s["quiet"])), "app")
        self.wake.set()
        self.svc.sites.wake.set()
        return {"ok": True}

    def list_save(self, b):
        name, url = clean(b.get("name"), 40), str(b.get("url") or "").strip()
        if not name: raise RuleError("Scrivi un nome per l'elenco.")
        if str(b.get("id") or "").startswith("pro_"): raise RuleError("Questo elenco è già pronto: si può solo togliere.")
        if "%" in url: raise RuleError("OPNsense non accetta indirizzi con il simbolo %: fermerebbe tutti i filtri. Cerca un altro indirizzo per lo stesso elenco.")
        if url: x = {"url": address(url)}
        else:
            sites, nets = {}, {}
            for t in re.split(r"[\s,;]+", str(b.get("domains") or "")):
                if not t: continue
                if n := net(t):
                    if n.version == ipaddress.ip_address(self.svc.fw_ip).version and ipaddress.ip_address(self.svc.fw_ip) in n: raise RuleError(f"{t} comprende OPNsense: bloccarlo toglierebbe DNS e gestione.")
                    nets[str(n.network_address) if n.num_addresses == 1 else str(n)] = 1
                else: sites[domain(t)] = 1
            if not sites and not nets: raise RuleError("Scrivi almeno un sito o un indirizzo, oppure l'indirizzo web di un elenco.")
            if len(sites) > 300: raise RuleError("Al massimo 300 siti: per averne di più usa l'indirizzo di un elenco.")
            if len(nets) > 2000: raise RuleError("Al massimo 2000 indirizzi: per averne di più usa l'indirizzo di un elenco.")
            x = {"domains": list(sites), "nets": list(nets)}
        ports = list(dict.fromkeys(_ports(p) for p in re.split(r"[\s,;]+", str(b.get("ports") or "")) if p))
        if len(ports) > 10: raise RuleError("Al massimo 10 porte o intervalli.")
        if ports: x["ports"] = ports
        with self.edit:
            all_, i = self.custom(), b.get("id")
            if i and not any(y["id"] == i for y in all_): raise RuleError("Elenco non trovato.")
            if any(n.lower() == name.lower() and k != i for k, n in self.names().items()): raise RuleError("C'è già un elenco con questo nome.")
            if not i:
                if sum(not y["id"].startswith("pro_") for y in all_) >= 20: raise RuleError("Al massimo 20 elenchi tuoi.")
                i = f"mio{self.store.meta('lists_next', 1)}"
                self.store.set_meta("lists_next", int(i[3:]) + 1)
            x = {"id": i, "name": name, **x}
            self._forget(i)
            self.svc.house.change(lists=[x if y["id"] == i else y for y in all_] if any(y["id"] == i for y in all_) else [*all_, x])
        self._changed("Elenco salvato: " + name)
        return {"ok": True, "id": i}

    def ready(self):
        """Gli elenchi pronti di altri autori, e com'e' messo ognuno."""
        have, m, f = {x["id"] for x in self.custom()}, self.store.meta("lists", {}), self.svc.filters.view()
        w = self.settings()["on"]
        return {"busy": f["busy"], "error": f["error"], "lists": [{"key": k, "group": v[0], "name": v[1], "about": v[2], "by": v[3], "site": "" if isinstance(v[4], list) else "/".join(v[4].split("/")[3:5]), "n": m.get("pro_" + k, {}).get("n") or v[5], "on": "pro_" + k in have, "error": m.get("pro_" + k, {}).get("error"),
                 "blocked": [x["name"] for x in f["scopes"] if "pro_" + k in x["on"]], "warn": "pro_" + k in w} for k, v in ready.LISTS.items()]}

    def ready_save(self, b):
        """Attivare un elenco pronto vuol dire aggiungerlo e bloccarlo per tutta la casa; spegnerlo lo toglie del tutto."""
        k = str(b.get("key"))
        if k not in ready.LISTS: raise RuleError("Elenco non trovato.")
        i, (_, name, _, _, what, _) = "pro_" + k, ready.LISTS[k]
        if b.get("on") is not True: return self.list_delete({"id": i})
        with self.edit:
            h = self.svc.house.settings()
            if any(x["id"] == i for x in h["lists"]): return {"ok": True}
            if name.lower() in {n.lower() for n in self.names().values()}: raise RuleError(f"C'è già un elenco che si chiama {name}: cambia prima il nome del tuo.")
            self._forget(i)
            self.svc.house.change(lists=[*h["lists"], {"id": i, "name": name, **({"domains": what, "nets": []} if isinstance(what, list) else {"url": what})}], filters={**h["filters"], "all": [*h["filters"].get("all", []), i]}, **({"watch": {**self.settings(), "on": [*self.settings()["on"], i]}} if k == "redpill" else {}))  # chi cerca un sito di malware va guardato, anche se e' stato fermato
        self._changed("Elenco attivato per tutta la casa: " + name)
        return {"ok": True}

    def whole(self, k):
        try:
            with open(self._path(k) + ".names") as f: return f.read().split()
        except OSError: return []

    def list_add(self, b):
        """Un sito o un indirizzo da un avviso o dai siti visitati, in un elenco scritto a mano o in uno nuovo."""
        t = str(b.get("item") or "").strip().lower().rstrip(".")
        while t.startswith("_") and "." in t: t = t.split(".", 1)[1]
        if not b.get("id"): return self.list_save({"name": b.get("name"), "domains": t})
        x = next((y for y in self.custom() if y["id"] == b["id"]), None)
        if not x or x.get("url"): raise RuleError("Si può aggiungere solo a un elenco scritto da te.")
        return self.list_save({"id": x["id"], "name": x["name"], "domains": " ".join([*x["domains"], *x.get("nets", []), t]), "ports": " ".join(x.get("ports", []))})

    def ruled(self):
        """Gli elenchi usati dalle regole."""
        return {s["what"]["list"] for r in self.store.rows("SELECT spec FROM rules") if (s := json.loads(r["spec"]))["what"]["type"] == "list"}

    def list_delete(self, b):
        with self.edit:
            i, h = b["id"], self.svc.house.settings()
            x = next((y for y in h["lists"] if y["id"] == i), None)
            if not x: raise RuleError("Elenco non trovato.")
            if i in self.ruled(): raise RuleError("È usato da una regola: elimina prima quella, dalla pagina Regole.")
            w = self.settings()
            self.svc.house.change(lists=[y for y in h["lists"] if y["id"] != i], watch={**w, "on": [k for k in w["on"] if k != i], "quiet": [k for k in w["quiet"] if k != i]}, filters={k: [c for c in v if c != i] for k, v in h["filters"].items()})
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
            for d in (self.data, self.nets, self.seen): d.pop(k, None)
            self.store.set_meta("lists", {a: v for a, v in self.store.meta("lists", {}).items() if a != k})
            for p in (self._path(k), self._path(k) + ".ip", self._path(k) + ".names"):
                try: os.unlink(p)
                except OSError: pass

    def _url(self, k):
        if k in READY: return READY[k] if READY[k].startswith("https") else RAW % READY[k] if READY[k] else None
        return next((x.get("url") for x in self.custom() if x["id"] == k), None)

    def _own(self, k): return set(CATEGORIES[k][3]) if k in READY else set(next((x.get("domains") or [] for x in self.custom() if x["id"] == k), []))

    def addresses(self, k):
        """Indirizzi e reti di un elenco, da dare al firewall."""
        x = next((y for y in self.custom() if y["id"] == k), None)
        if x and not x.get("url"): return x.get("nets", [])
        m = self.store.meta("lists", {}).get(k, {})
        if not 0 < m.get("ip", 0) <= WALL: return []
        if self.seen.get(k, (0,))[0] != m["ts"]:
            try:
                with open(self._path(k) + ".ip") as f: self.seen[k] = (m["ts"], f.read().split())
            except OSError: return []
        return self.seen[k][1]

    def catalog(self):
        """Gli elenchi che si possono usare in una regola."""
        m, mine = self.store.meta("lists", {}), {x["id"]: x for x in self.custom()}
        only = lambda k: k == "tor" or m.get(k, {}).get("ip") and not m[k].get("n")
        out = {k: {"name": v[0], "sites": not only(k), "nets": self.addresses(k), "ports": []} for k, v in CATEGORIES.items()}
        return out | {k: {"name": x["name"], "sites": bool(x["domains"]) if "domains" in x else not only(k), "nets": self.addresses(k), "ports": x.get("ports", [])} for k, x in mine.items()}

    def load(self, k):
        """Scarica un elenco: dei siti tiene solo le impronte, otto byte l'uno. Gli indirizzi di reti private si scartano."""
        url, a, ips, names = self._url(k), array.array("Q"), {}, {}
        for line in self.fetch(url):
            if n := net(line.split("#")[0].split(";")[0].strip()):
                if n.is_global and not n.is_multicast and n.prefixlen >= (8 if n.version == 4 else 16): ips[str(n.network_address) if n.num_addresses == 1 else str(n)] = 1
                if len(ips) > 200_000: raise RuleError("Elenco troppo grande.")
            elif d := entry(line):
                a.append(mark(d))
                if k in ready.WHOLE and re.fullmatch(r"([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z0-9]([a-z0-9-]*[a-z0-9])?", d): names[d] = 1
                if len(names) > ready.MOST: raise RuleError("Elenco molto più grande del previsto: non lo uso.")
                if len(a) > MANY: raise RuleError("Elenco troppo grande.")
        if not a and not ips: raise RuleError("Nessun sito o indirizzo riconosciuto. Ne serve uno per riga, oppure un file hosts.")
        a = array.array("Q", (k for k, _ in itertools.groupby(sorted(a))))
        with self.lock:
            if self._url(k) != url: return  # cambiato nel frattempo
            with open(self._path(k) + ".new", "wb") as f: a.tofile(f)
            os.replace(self._path(k) + ".new", self._path(k))
            with open(self._path(k) + ".ip.new", "w") as f: f.write("\n".join(sorted(ips)))
            os.replace(self._path(k) + ".ip.new", self._path(k) + ".ip")
            if k in ready.WHOLE:
                with open(self._path(k) + ".names.new", "w") as f: f.write("\n".join(sorted(names)))
                os.replace(self._path(k) + ".names.new", self._path(k) + ".names")
            self.data[k], self.nets[k] = a, Nets(ips)
            self._note(k, ts=time.time(), n=len(a), ip=len(ips), error=None)
        if ips or names: self.svc.filters.wake.set()

    def _note(self, k, **kw):
        m = self.store.meta("lists", {})
        self.store.set_meta("lists", {**m, k: {**m.get(k, {}), "tried": time.time(), **kw}})

    def tick(self):
        s, h, mine = self.settings(), self.svc.house.settings(), {x["id"] for x in self.custom()}
        on = {*s["on"], *s["quiet"]}
        wall = {"tor"} & (self.ruled() | {k for v in h["filters"].values() for k in v})  # questi li scarichiamo noi per il firewall
        for d in (self.data, self.nets):
            for k in [k for k in d if k not in on]: d.pop(k, None)
        for x in self.custom():
            if x["id"] in on and x.get("nets"): self.nets[x["id"]] = Nets(x["nets"])
        for k in self.names():
            if self.svc.stop.is_set(): return
            if not self._url(k) or k not in on | mine | wall: continue
            m = self.store.meta("lists", {}).get(k, {})
            if k in ready.WHOLE and not os.path.exists(self._path(k) + ".names") and not m.get("error"): m = {}  # per esempio dopo aver rimesso una copia
            if k in on and k not in self.data and m.get("ts"):
                try:
                    if m.get("ip"):
                        with open(self._path(k) + ".ip") as f: self.nets[k] = Nets(f.read().split())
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

    def trusted(self, about):
        """Il sito o l'indirizzo di un avviso sta in un elenco di cui la persona si fida?"""
        q, about = self.settings()["quiet"], about or {}
        site, ip = str(about.get("site") or ""), about.get("ip")
        while site.startswith("_") and "." in site: site = site.split(".", 1)[1]
        return any(site and self.match(k, site) or ip and k in self.nets and ip in self.nets[k] for k in q)

    def touch(self, mac, ip):
        """Un collegamento in corso verso un indirizzo di un elenco: un avviso al giorno, come per i siti."""
        s = self.settings()
        if s["macs"] and mac not in s["macs"]: return
        for k in s["on"]:
            if k in self.nets and ip in self.nets[k]:
                name = self.names().get(k)
                if name and not self.trusted({"ip": ip}): self.svc.habits.tell("site-" + k, mac, f"{name}: ha contattato {ip}", kind="site", about={"list": k, "name": name, "ip": ip, "blocked": False})

    def look(self, seen):
        """seen: (dispositivo, sito, bloccato, e chi l'ha chiesto se il dispositivo non si conosce). Un avviso al giorno per dispositivo e per elenco."""
        s, names, found = self.settings(), self.names(), {}
        ok = self.svc.house.settings()["domains"]["allow"]
        own = {k: self._own(k) for k in s["on"]}
        for mac, host, blocked, *client in seen:
            if s["macs"] and mac not in s["macs"] or any(host == d or host.endswith("." + d) for d in ok): continue
            if any(self.match(k, host) for k in s["quiet"]): continue
            for k in s["on"]:
                if k in names and (d := self.match(k, host, own[k])): found.setdefault((mac, k, "" if mac or not client else clean(client[0], 60)), {}).setdefault(d, []).append(blocked)
        for (mac, k, client), sites in found.items():
            if k in ("bypass", "relay"): sites = self._services(mac, k, names[k], sites, client)
            if not sites: continue
            free = [d for d, b in sites.items() if not all(b)]
            d, more = (free or list(sites))[0], len(free or sites) - 1
            text = f"{names[k]}: ha chiesto {d}" + (f" e {'un altro sito' if more == 1 else f'altri {more} siti'}" if more else "") + ("" if free else ". Un filtro lo ha fermato" if not more else ". Un filtro li ha fermati")
            self.svc.habits.tell("site-" + k + (f"@{client}" if client else ""), mac, text + (f". Dispositivo non riconosciuto: {client}" if client else ""), kind="site", about={"list": k, "name": names[k], "site": d, "blocked": not free})

    def _services(self, mac, k, name, sites, client):
        """VPN note e Private Relay: un avviso con il nome del servizio, che non si ripete finche' continua. Restituisce i siti rimasti."""
        rest, by, mute = {}, {}, self.svc.house.settings()["mute"]
        for d, b in sites.items(): (by.setdefault(x, {}) if (x := service(d)) else rest)[d] = b
        for x, found in by.items():
            if f"site-{k}:{mac}" in mute: continue
            free = [d for d, b in found.items() if not all(b)]
            text = f"Cerca {x}" + (". Un filtro lo ha fermato" if not free else ". Se è acceso, i filtri non vedono i siti aperti con Safari" if x.startswith("Private") else ". Se è collegato, i filtri non vedono i siti")
            self.svc.habits.tell(f"service-{x}" + (f"@{client}" if client else ""), mac, text + (f". Dispositivo non riconosciuto: {client}" if client else ""), days=14, quiet=True, kind="site", about={"list": k, "name": name, "site": (free or list(found))[0], "blocked": not free})
        return rest

    def view(self):
        s, f, m, S = self.settings(), self.svc.filters.view(), self.store.meta("lists", {}), self.svc.sites
        ruled, house, mine = self.ruled(), f["scopes"][0]["on"], {x["id"]: x for x in self.custom()}
        return {"lists": [{"key": k, "name": n, "about": CATEGORIES[k][1] if k in READY else ready.about(k), "ready": k.startswith("pro_"), "mine": k in mine, "url": mine.get(k, {}).get("url"), "domains": mine.get(k, {}).get("domains"), "nets": mine.get(k, {}).get("nets", []), "ports": mine.get(k, {}).get("ports", []), "quiet": k in s["quiet"], "ruled": k in ruled,
                           "ip": m.get(k, {}).get("ip", 0) if self._url(k) else len(mine.get(k, {}).get("nets", [])), "heavy": m.get(k, {}).get("ip", 0) > WALL,
                           "warn": k in s["on"], "block": k in house, "groups": [x["name"] for x in f["scopes"][1:] if k in x["on"]], "n": m.get(k, {}).get("n") if self._url(k) else len(self._own(k)), "error": m.get(k, {}).get("error"),
                           "loading": self.busy == k or bool(self._url(k)) and not m.get(k) and (k in mine or k in s["on"])} for k, n in self.names().items()],
                "macs": s["macs"], "busy": f["busy"], "filters_error": f["error"], "error": S.error if self.active() else None, "stats_off": S.off, "blind": S.blind, "free": len(S.settings()["free"])}
