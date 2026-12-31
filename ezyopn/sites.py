"""Registro dei siti chiesti dai dispositivi, letto dalle statistiche di Unbound. Spento finche' non lo si accende; i dati restano qui e durano pochi giorni."""
import collections, logging, re, threading, time
from .opnsense import OpnError
from .rules import RuleError

log = logging.getLogger("sites")
EVERY, FULL, ROOM = 60, 1000, 500  # ogni quanto si legge; quante richieste restituisce OPNsense; nomi all'ora per dispositivo
HOST = re.compile(r"(?=.{4,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]")
NAME = re.compile(r"(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]")  # come la maschera di OPNsense
SECOND = {"co", "com", "net", "org", "gov", "edu", "ac", "or", "ne", "go", "gob", "gouv"}
LOCAL = (".arpa", ".local", ".lan", ".home", ".internal", ".localdomain", ".localhost", ".invalid", ".test")
# ospitano siti di tutti: bloccarli per intero romperebbe mezza rete
SHARED = {"cloudfront.net", "amazonaws.com", "akamaiedge.net", "akamai.net", "akamaized.net", "akadns.net", "edgekey.net", "edgesuite.net", "googleapis.com", "gstatic.com", "googleusercontent.com", "azureedge.net",
          "azurefd.net", "windows.net", "azure.com", "trafficmanager.net", "cloudflare.net", "cloudflare.com", "fastly.net", "fastlylb.net", "cdn77.org", "b-cdn.net", "github.io", "herokuapp.com", "vercel.app", "netlify.app",
          "workers.dev", "pages.dev", "web.app", "firebaseapp.com", "firebaseio.com", "blogspot.com", "wordpress.com", "shopify.com", "myshopify.com"}
# Nomi usati per sapere se una falla ha funzionato: chi attacca li mette nella richiesta, e il computer violato li cerca. La prima forma e' di ARTEX, gli altri sono servizi pubblici per queste prove
OOB = re.compile(r"(^|\.)oob-[0-9a-f]{32}\.|(^|\.)(oast\.(pro|live|site|online|fun|me)|interact\.sh|oastify\.com|burpcollaborator\.net|dnslog\.cn|ceye\.io)$")
DEFAULTS = {"on": False, "days": 3, "free": []}


def base(host):
    """Il sito a cui appartiene un nome: video.cdn.esempio.it -> esempio.it"""
    p = host.split(".")
    return ".".join(p[-3 if len(p) > 2 and len(p[-1]) == 2 and p[-2] in SECOND else -2:])


def domain(text):
    """Un nome scritto da una persona, anche incollato dal browser."""
    t = re.sub(r"^[a-z]+://", "", str(text).strip().lower()).split("/")[0].split(":")[0].strip(".")
    try: t = t.encode("idna").decode()
    except UnicodeError: raise RuleError("Nome del sito non valido.") from None
    if not NAME.fullmatch(t): raise RuleError("Nome del sito non valido. Per esempio: esempio.it")
    p = t.split(".")
    if len(p) == 2 and len(p[1]) == 2 and p[0] in SECOND: raise RuleError("Così bloccheresti migliaia di siti. Scrivi il nome completo.")
    return t


class Sites(threading.Thread):
    def __init__(self, svc):
        super().__init__(daemon=True, name="sites")
        self.svc, self.store, self.fw = svc, svc.store, svc.fw
        self.wake, self.lock, self.error, self.off, self.last = threading.Event(), threading.Lock(), None, None, None
        self.names, self.named, self.blind, self.gap, self.wait = {}, 0, False, 0, EVERY

    def settings(self): return {**DEFAULTS, **self.svc.house.settings()["sites"]}

    # --- raccolta
    def _who(self, clients):
        """OPNsense mostra il nome al posto dell'indirizzo, quando lo sa: qui si torna al dispositivo."""
        by = self.svc.by_ip
        if any(c not in by and c not in self.names for c in clients) and time.time() - self.named > 300:
            self.named, found = time.time(), collections.defaultdict(set)
            for ip, name in self.fw.dns_clients():
                if ip in by and name: found[name].add(by[ip]["mac"])
            self.names |= {n: next(iter(m)) if len(m) == 1 else "" for n, m in found.items()}  # due dispositivi con lo stesso nome: non si indovina
        return {c: by[c]["mac"] if c in by else self.names.get(c) or self._last(c) for c in clients}

    def _last(self, ip):
        """Appena acceso, OPNsense puo' non elencarlo ancora: vale l'ultimo dispositivo visto a quell'indirizzo, se e' uno solo."""
        r = self.store.rows("SELECT mac FROM devices WHERE ip=? AND last_seen>?", (ip, time.time() - 7 * 86400))
        return r[0]["mac"] if len(r) == 1 else ""

    def poll(self):
        """Legge le ultime richieste e somma solo quelle nuove."""
        s = self.settings()
        if not (s["on"] or self.svc.lookout.active()): return
        self.off = not self.fw.dns_stats()
        if self.off: return
        rows, now, seen = [], time.time(), []
        for r in self.fw.dns_queries():
            host = str(r.get("domain", "")).rstrip(".").lower()
            if r.get("type") in ("A", "AAAA", "HTTPS", "CNAME") and isinstance(r.get("time"), (int, float)) and now - 86400 < r["time"] < now + 300:
                rows.append((int(r["time"]), str(r.get("client", "")).split("%")[0], host, r.get("action") == "Block", str(r.get("blocklist") or "")[:80], str(r.get("policy") or "")[:80]))
        with self.lock:
            have = collections.Counter(rows)
            if self.last is None: new = [r for r in have if r[0] > (self.store.meta("sites_last") or now - 3600)]
            else: new = list((have - self.last).keys())
            oldest = min((r[0] for r in rows), default=now)
            # se la finestra non arriva alla lettura precedente, qualcosa e' andato perso: si legge piu' spesso
            if self.last and rows and oldest > max(r[0] for r in self.last): self.gap = now
            self.wait = 20 if len(rows) >= FULL * .8 and now - oldest < 3 * EVERY else EVERY
            self.last = have
            who, count = self._who({r[1] for r in new}), {}
            once = {(who[c], h, t // 10, b, "" if who[c] else c): (why, pol) for t, c, h, b, why, pol in new if HOST.fullmatch(h) and not h.endswith(LOCAL) and c not in ("127.0.0.1", "::1", "localhost")}
            self.blind = bool(new) and all(c in ("127.0.0.1", "::1", "localhost") for _, c, *_ in new)
            for (mac, h, t, b, c), (why, pol) in once.items():  # A, AAAA e HTTPS insieme contano una volta
                if mac in s["free"]: continue
                seen.append((mac, h, b, c))
                if not s["on"]: continue  # solo avvisi: qui non si conserva niente
                x = count.setdefault((t // 360, mac, h, int(b)), [0, 0, "", ""])
                x[0], x[1], x[2], x[3] = x[0] + 1, max(x[1], t * 10), why, pol
            with self.store.lock, self.store.db:
                if s["on"] and not self.settings()["on"]: return  # spento mentre leggeva
                room = {(r["hour"], r["mac"]): r["n"] for r in self.store.db.execute("SELECT hour, mac, COUNT(*) n FROM sites WHERE hour>=? GROUP BY hour, mac", (int(now // 3600) - 1,))}
                for (hour, mac, h, b), (n, ts, why, pol) in count.items():
                    k = (hour, mac)
                    if not self.store.db.execute("UPDATE sites SET n=n+?, ts=MAX(ts,?), why=?, policy=? WHERE hour=? AND mac=? AND host=? AND blocked=?", (n, ts, why, pol, hour, mac, h, b)).rowcount and room.get(k, 0) < ROOM:
                        self.store.db.execute("INSERT INTO sites VALUES(?,?,?,?,?,?,?,?)", (hour, mac, h, b, n, ts, why, pol))
                        room[k] = room.get(k, 0) + 1
                self.store.db.execute("DELETE FROM sites WHERE hour<?", (int(now // 3600) - 24 * s["days"],))
            if rows: self.store.set_meta("sites_last", max(r[0] for r in rows))
        self.called(seen)
        self.svc.lookout.look(seen)

    def called(self, seen):
        """Un avviso al giorno per dispositivo. Il nome cercato non esce da qui: si legge in Siti visitati."""
        for mac in {mac for mac, host, *_ in seen if mac and OOB.search(host)}:
            if self.svc.trap and mac == self.svc.trap.mac: continue
            self.svc.habits.tell("callback", mac, "Cerca un indirizzo che serve a confermare un attacco riuscito. Se non stai facendo prove di sicurezza, potrebbe essere stato violato", kind="threat")

    def run(self):
        while not self.svc.stop.is_set():
            if self.svc.by_ip:
                try:
                    self.poll()
                    self.error = None
                except Exception as e:
                    if str(e) != self.error: log.warning("registro dei siti: %s", e)
                    self.error = str(e)
            self.wake.wait(self.wait if self.settings()["on"] or self.svc.lookout.active() else 3600)
            self.wake.clear()

    # --- app
    def save(self, b):
        s = self.settings()
        if "on" in b: s["on"] = b["on"] is True
        if "days" in b:
            if b["days"] not in (1, 3, 7): raise RuleError("Durata non valida.")
            s["days"] = b["days"]
        if "free" in b:
            s["free"] = sorted({str(m).lower() for m in b["free"]})
            if not set(s["free"]) <= {r["mac"] for r in self.store.rows("SELECT mac FROM devices")}: raise RuleError("Uno dei dispositivi non è conosciuto.")
        with self.lock:
            self.svc.house.change(sites=s)
            if not s["on"] or b.get("clear") is True:
                self.store.write("DELETE FROM sites")
                self.store.set_meta("sites_last", time.time())  # quello cancellato non rientra
                self.last = None
            for m in s["free"]: self.store.write("DELETE FROM sites WHERE mac=?", (m,))
            self.store.write("DELETE FROM sites WHERE hour<?", (int(time.time() // 3600) - 24 * s["days"],))
        self.svc.audit("Registro dei siti: " + ("cancellato" if b.get("clear") is True and s["on"] else "acceso" if s["on"] else "spento e cancellato"), "app")
        self.wake.set()
        return {"ok": True}

    def view(self, q):
        s, f = self.settings(), self.svc.filters
        out = {**s, "error": self.error, "stats_off": self.off, "blind": self.blind, "gap": self.gap > time.time() - 3600, "chosen": f.chosen() if f else None, "filters_error": f.error if f else None, "busy": bool(f and f.busy)}
        if not s["on"]: return {**out, "sites": [], "devices": [], "more": 0}
        mac, find, where, args = q.get("mac"), str(q.get("find", "")).strip().lower()[:80], "", []
        if mac is not None: where, args = " AND s.mac=?", ["" if mac == "-" else mac]
        if q.get("only") == "blocked": where += " AND s.blocked=1"
        if find: where, args = where + " AND instr(s.host, ?)", [*args, find]
        by = {}
        for r in self.store.rows(f"SELECT host, mac, blocked, SUM(n) n, MAX(ts) ts, why, policy FROM sites s WHERE 1{where} GROUP BY host, mac, blocked", args):
            g = by.setdefault(base(r["host"]), {"n": 0, "blocked": 0, "ts": 0, "macs": set(), "hosts": {}})
            h = g["hosts"].setdefault(r["host"], {"host": r["host"], "n": 0, "blocked": 0, "ts": 0, "why": "", "ours": False})
            for x in (g, h): x["n"], x["blocked"], x["ts"] = x["n"] + r["n"], x["blocked"] + r["n"] * r["blocked"], max(x["ts"], r["ts"])
            if r["blocked"]: h["why"], h["ours"] = r["why"], r["policy"].startswith("EzyOpn")
            g["macs"].add(r["mac"])
        top = sorted(by.items(), key=lambda x: -x[1]["ts"])
        return {**out, "more": max(0, len(top) - 60),
                "sites": [{"site": k, "shared": k in SHARED, **g, "macs": sorted(g["macs"]), "hosts": sorted(g["hosts"].values(), key=lambda h: -h["n"])[:25]} for k, g in top[:60]],
                "devices": self.store.rows("SELECT s.mac, d.name, d.custom_name, d.vendor, d.ip, SUM(s.n) n FROM sites s LEFT JOIN devices d USING(mac) GROUP BY s.mac ORDER BY SUM(s.n) DESC")}
