"""App usate dai dispositivi, dal plugin di ntopng. Facoltativo: senza il plugin questo modulo non parte. Raccoglie solo quando la persona lo accende."""
import hashlib, http.client, json, logging, re, ssl, threading, time
from urllib.parse import urlsplit
from .inventory import clean
from .rules import RuleError
from .signs import Signs

log = logging.getLogger("apps")
EVERY, ALIVE, ROOM = 60, 40_000, 80  # secondi tra due letture; byte al minuto perche' un'app conti come in uso; app all'ora per dispositivo
# servizi della rete, non app
PLUMBING = {"DNS", "DHCP", "DHCPV6", "MDNS", "LLMNR", "NTP", "ICMP", "ICMPV6", "IGMP", "SSDP", "NETBIOS", "SMBV1", "SMBV23", "STUN", "OCSP", "UPNP", "SYSLOG", "ARP", "WSD", "DROPBOX_LAN", "DROPBOXLAN", "ZEROCONF"}
VAGUE = {"TLS", "QUIC", "HTTP", "HTTPS", "UNKNOWN", "HTTP_PROXY", "HTTP_CONNECT", "HTTP2", "DTLS", "TCP", "UDP", "AMAZONAWS", "CLOUDFLARE", "AKAMAI", "FASTLY", "MICROSOFTAZURE", "GOOGLECLOUD", "AZURE", "EDGECAST", "CACHEFLY"}
OTHER = "Altro traffico"
SAME = {"whatsappfiles": "WhatsApp", "whatsappcall": "WhatsApp", "youtubeupload": "YouTube", "youtubekids": "YouTube", "netflix": "Netflix", "telegramvoip": "Telegram", "signalvoip": "Signal", "facebookvoip": "Messenger", "googlecall": "Google Meet", "tiktok": "TikTok"}
# usate da chi vuole uscire di nascosto o comandare un apparecchio da fuori
WATCH = {"TOR": "Tor", "OPENVPN": "una VPN", "WIREGUARD": "una VPN", "IPSEC": "una VPN", "TAILSCALE": "una VPN", "NORDVPN": "una VPN", "SURFSHARK": "una VPN", "PROTONVPN": "una VPN", "MULLVAD": "una VPN", "PSIPHON": "un programma che aggira i blocchi", "ULTRASURF": "un programma che aggira i blocchi",
         "BITTORRENT": "BitTorrent", "TEAMVIEWER": "il controllo remoto TeamViewer", "ANYDESK": "il controllo remoto AnyDesk", "RUSTDESK": "il controllo remoto RustDesk", "MINING": "la creazione di criptovalute"}
DEFAULTS = {"on": False, "days": 3, "free": [], "watch": True}


def label(app):
    """«TLS.YouTube» -> «YouTube»; None se e' un servizio della rete."""
    parts = [p for p in clean(app, 60).split(".") if p]
    if not parts: return OTHER
    name = parts[-1]
    if name.upper() in PLUMBING: return None
    if name.upper() in VAGUE: return OTHER
    return SAME.get(name.lower(), name)


def sneaky(app): return next((p.upper() for p in app.split(".") if p.upper() in WATCH), None)


class PluginError(Exception):
    pass


class Plugin:
    """Il container di ntopng, che risponde solo a EzyOpn. Certificato riconosciuto dall'impronta; se cambia indirizzo lo si ritrova dal MAC."""
    def __init__(self, cfg, token, locate=lambda mac: None):
        u = urlsplit(cfg["url"])
        self.fp, self.mac = str(cfg["fingerprint"]).replace(":", "").lower(), str(cfg.get("mac", "")).lower()
        if u.scheme != "https" or not u.hostname or not re.fullmatch(r"[0-9a-f]{64}", self.fp): raise ValueError("plugin delle app: servono un indirizzo https e l'impronta SHA-256 del certificato")
        self.name, self.port, self.token, self.locate = u.hostname, u.port or 443, token, locate

    def call(self, path, body=None, wait=60):
        """Prova l'indirizzo noto, poi quello attuale dello stesso apparecchio."""
        try: return self._call(self.name, path, body, wait)
        except OSError as e:
            ip = self.locate(self.mac) if self.mac else None
            if not ip or ip == self.name: raise PluginError(f"il plugin non risponde ({e})") from None
        try: r = self._call(ip, path, body, wait)
        except OSError as e: raise PluginError(f"il plugin non risponde ({e})") from None
        self.name = ip
        return r

    def _call(self, host, path, body, wait):
        c = http.client.HTTPSConnection(host, self.port, timeout=8, context=ssl._create_unverified_context())  # l'identita' si verifica con l'impronta, prima di inviare il token
        try:
            c.connect()
            c.sock.settimeout(wait)
            if hashlib.sha256(c.sock.getpeercert(True)).hexdigest() != self.fp: raise PluginError("il certificato del plugin è cambiato")
            c.request("POST", path, json.dumps(body or {}), {"Content-Type": "application/json", "Authorization": "Bearer " + self.token})
            r = c.getresponse()
            data = r.read(8_000_000)
        except http.client.HTTPException as e: raise PluginError(f"risposta non valida ({e})") from None
        finally: c.close()
        if r.status == 401: raise PluginError("token non valido")
        try: x = json.loads(data)
        except ValueError: raise PluginError("risposta non leggibile") from None
        if r.status != 200 or not isinstance(x, dict): raise PluginError(clean(x.get("error"), 200) if isinstance(x, dict) else f"risposta {r.status}")
        return x

    def status(self): return self.call("/status", wait=15)
    def power(self, on): return self.call("/power", {"on": on}).get("ok")
    def update(self): return self.call("/update").get("ok")

    def alerts(self, after): return self.call("/alerts", {"after": after})

    def apps(self, ips):
        """{indirizzo: {app: (inviati, ricevuti)}}"""
        return {str(ip): {str(a): (int(v[0]), int(v[1])) for a, v in x.items()} for ip, x in self.call("/apps", {"ips": ips}).items()}


class Apps(threading.Thread):
    def __init__(self, svc, plugin):
        super().__init__(daemon=True, name="apps")
        self.svc, self.store, self.plugin, self.info, self.still = svc, svc.store, plugin, None, (0, 0)
        self.signs, self.signs_error = Signs(svc), None
        self.wake, self.lock, self.last, self.at, self.error, self.ok = threading.Event(), threading.Lock(), None, 0, None, None

    def settings(self): return {**DEFAULTS, **self.svc.house.settings()["apps"]}

    def signing(self): return self.svc.protect.settings()["signs"]

    def align(self, on, now):
        """Porta il plugin nello stato voluto. Vero se e' acceso e pronto."""
        i = self.info = {**self.plugin.status(), "ts": now}
        if i.get("busy"): return False
        if bool(i.get("on")) != on:
            self.plugin.power(on)
            self.still = (0, now)
            return False
        if not on: return False
        n = int(i.get("packets") or 0)
        if n != self.still[0]: self.still = (n, now)
        if now - self.still[1] > 300: raise PluginError("la copia del traffico non arriva. Sul nodo Proxmox: systemctl status ezyopn-mirror")
        return True

    def poll(self, now=None):
        now, s = now or time.time(), self.settings()
        if not self.align(s["on"] or self.signing(), now):
            self.last = None
            return
        self.signals()
        if not s["on"]:
            self.last = None
            return
        new, sums, sly = {}, {}, set()
        secs = min(int(now - self.at), 3 * EVERY) if self.last is not None else 0
        gone = self.last or {}
        online = {r["mac"] for r in self.store.rows("SELECT mac FROM devices WHERE online=1")} - set(s["free"])
        where = {ip: d["mac"] for ip, d in list(self.svc.by_ip.items()) if d["mac"] in online and not ip.startswith("fe80")}
        for ip, found in (self.plugin.apps(list(where)) if where else {}).items():
            if ip not in where: continue
            for app, (sent, got) in found.items():
                new[(ip, app)] = (sent, got)
                was = gone.get((ip, app), (0, 0))
                if sent < was[0] or got < was[1]: was = (0, 0)  # ntopng aveva dimenticato l'indirizzo e ha ricominciato
                up, down = sent - was[0], got - was[1]
                if self.last is None or not (up or down): continue  # la prima lettura fa solo da riferimento
                if (w := sneaky(app)) and up + down > 5000: sly.add((where[ip], w))
                if not (name := label(app)): continue
                x = sums.setdefault(where[ip], {}).setdefault(name, [0, 0])
                x[0] += down
                x[1] += up
        with self.lock:
            if not self.settings()["on"]: return  # spento mentre leggeva
            hour = int(now // 3600)
            groups = {}
            for g in self.store.rows("SELECT gid, mac FROM members"): groups.setdefault(g["mac"], []).append(f"g{g['gid']}")
            rows = {}
            for mac, apps in sums.items():
                for name, (down, up) in apps.items():
                    busy = secs if name != OTHER and down + up >= ALIVE * max(secs, 1) / 60 else 0
                    for who in [mac, *groups.get(mac, [])]:  # per un gruppo, due dispositivi insieme contano una volta sola
                        r = rows.setdefault((who, name), [0, 0, 0])
                        r[0], r[1], r[2] = r[0] + down, r[1] + up, max(r[2], busy)
            with self.store.lock, self.store.db:
                room = {r["who"]: r["n"] for r in self.store.db.execute("SELECT who, COUNT(*) n FROM apps WHERE hour=? GROUP BY who", (hour,))}
                for (who, name), (down, up, busy) in rows.items():
                    if not self.store.db.execute("UPDATE apps SET down=down+?, up=up+?, secs=secs+? WHERE hour=? AND who=? AND app=?", (down, up, busy, hour, who, name)).rowcount and room.get(who, 0) < ROOM:
                        self.store.db.execute("INSERT INTO apps VALUES(?,?,?,?,?,?)", (hour, who, name, down, up, busy))
                        room[who] = room.get(who, 0) + 1
                self.store.db.execute("DELETE FROM apps WHERE hour<?", (hour - 24 * s["days"],))
            self.last, self.at, self.ok = new, now, now
        if s["watch"]:
            fine = {r["mac"] for r in self.store.rows("SELECT mac FROM devices WHERE p2p=1")}
            for mac, app in sly:
                if app == "BITTORRENT" and mac in fine: continue
                self.svc.habits.tell("uso " + WATCH[app], mac, f"Sta usando {WATCH[app]}", days=14, quiet=True, was=["app-" + a.lower() for a, t in WATCH.items() if t == WATCH[app]])  # WireGuard, OpenVPN e simili sono la stessa notizia

    def signals(self):
        """Avvisi seri di ntopng, per la pagina Protezione. Un errore qui non ferma la misura delle app."""
        if not self.signing(): return
        try:
            r = self.plugin.alerts(self.store.meta("signs_last"))
            self.store.set_meta("signs_last", int(r["last"]))
            self.signs.read(r["rows"])
            self.signs_error = None
        except (PluginError, KeyError, TypeError, ValueError) as e:
            self.signs_error = "aggiorna il plugin dalla pagina App usate" if "sconosciuta" in str(e) else str(e)

    def run(self):
        while not self.svc.stop.is_set():
            try:
                self.poll()
                self.error = None
            except Exception as e:
                if str(e) != self.error: log.warning("plugin delle app: %s", e)
                self.error = str(e)
            idle = not self.settings()["on"] and not self.signing() and self.info and not self.info.get("on") and not self.info.get("busy") and not self.error
            self.wake.wait(3600 if idle else 10 if self.info and self.info.get("busy") else EVERY)
            self.wake.clear()

    # --- app
    def save(self, b):
        s = self.settings()
        for k in ("on", "watch"):
            if k in b: s[k] = b[k] is True
        if "days" in b:
            if b["days"] not in (1, 3, 7): raise RuleError("Durata non valida.")
            s["days"] = b["days"]
        if "free" in b:
            s["free"] = sorted({str(m).lower() for m in b["free"]})
            if not set(s["free"]) <= {r["mac"] for r in self.store.rows("SELECT mac FROM devices")}: raise RuleError("Uno dei dispositivi non è conosciuto.")
        with self.lock:
            self.svc.house.change(apps=s)
            if not s["on"] or b.get("clear") is True: self.store.write("DELETE FROM apps")
            for m in s["free"]: self.store.write("DELETE FROM apps WHERE who=?", (m,))
        self.svc.audit("App usate: " + ("cancellate" if b.get("clear") is True and s["on"] else "raccolta accesa" if s["on"] else "raccolta spenta e cancellata"), "app")
        self.wake.set()
        return {"ok": True}

    def update(self, b):
        try:
            if not self.plugin.update(): raise RuleError("Il plugin è occupato: riprova tra poco.")
        except PluginError as e: raise RuleError(f"Non riuscito: {e}.") from None
        self.info = {**(self.info or {}), "busy": "Aggiorno il plugin"}
        self.svc.audit("Plugin delle app: aggiornamento", "app")
        self.wake.set()
        return {"ok": True}

    def view(self, q):
        s, week = self.settings(), q.get("range") == "week"
        out = {**s, "error": self.error, "seen": self.ok, "plugin": self.info, "signs": self.signing()}
        if not s["on"]: return out
        names = {r["mac"]: r for r in self.store.rows("SELECT mac, name, custom_name, vendor, ip FROM devices")}
        who = str(q.get("who", ""))
        step, n = (6, 4 * s["days"]) if week and s["days"] > 1 else (1, 24)
        last = int(time.time() // 3600) // step
        first = (last - n + 1) * step
        # per tutta la casa si sommano i dispositivi; i gruppi li contengono gia'
        where, args = ("who=?", [who]) if who else ("who NOT LIKE 'g%'", [])
        apps = {}
        for r in self.store.rows(f"SELECT hour, app, SUM(down) down, SUM(up) up, SUM(secs) secs FROM apps WHERE hour>=? AND {where} GROUP BY hour, app", [first, *args]):
            a = apps.setdefault(r["app"], {"app": r["app"], "down": 0, "up": 0, "secs": 0, "values": [0] * n})
            for k in ("down", "up", "secs"): a[k] += r[k]
            if 0 <= (i := r["hour"] // step - last + n - 1) < n: a["values"][i] += r["down"] + r["up"]
        rank = sorted(apps.values(), key=lambda a: (a["app"] == OTHER, -(a["down"] + a["up"])))
        most = self.store.rows("SELECT who, app, secs FROM (SELECT who, app, SUM(secs) secs, SUM(down+up) n, ROW_NUMBER() OVER (PARTITION BY who ORDER BY SUM(secs) DESC, SUM(down+up) DESC) k FROM apps WHERE hour>=? AND app<>? GROUP BY who, app) WHERE k<=3", (first, OTHER))
        by = {}
        for m in most: by.setdefault(m["who"], []).append({"app": m["app"], "secs": m["secs"]})
        return {**out, "times": [(last - n + 1 + i) * step * 3600 for i in range(n)], "step": step * 3600, "apps": rank[:40],
                "people": [{"who": f"g{g['id']}", "name": g["name"], "top": by.get(f"g{g['id']}", [])} for g in self.svc.house.groups()],
                "devices": [{"who": m, **names[m], "top": t} for m, t in by.items() if m in names]}
