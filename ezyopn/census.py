"""Scansione di tutta la casa, chiesta dalla persona: porte aperte, che servizio risponde e cosa e' cambiato. Solo collegamenti normali, a ritmo lento."""
import concurrent.futures, html, http.client, ipaddress, json, logging, re, socket, ssl, threading, time
from datetime import datetime
from .inventory import clean
from .rules import RuleError
from .scanner import PORTS, SILENT

log = logging.getLogger("census")
# mai le porte delle stampanti: 515 e 9100-9107 stampano tutto cio' che ricevono
MANY = sorted(({*range(1, 1025), *PORTS, 1194, 1400, 1433, 1521, 1900, 2375, 2376, 3128, 3260, 3400, 4000, 4040, 4070, 4567, 4711, 5353, 5357, 5555, 5683, 5900, 5901, 5984, 5985, 6443, 6881, 7001, 7070, 7681, 7878, 8001, 8002, 8060, 8069, 8086, 8091,
                8100, 8112, 8181, 8200, 8332, 8384, 8500, 8686, 8787, 8800, 8880, 8989, 9001, 9091, 9117, 9191, 9390, 9696, 9981, 9999, 10001, 10243, 11434, 15672, 16992, 18789, 19999, 20000, 25565, 34400, 41641, 49153, 49154, 51413, 51820, 55000, 55443, 60000}) - {515, *range(9100, 9108)})
NAMES = {21: "FTP", 22: "SSH", 23: "Telnet", 25: "Posta (SMTP)", 53: "DNS", 88: "Kerberos", 110: "Posta (POP3)", 111: "RPC", 135: "Windows RPC", 139: "Condivisione file (SMB)", 143: "Posta (IMAP)", 445: "Condivisione file (SMB)", 548: "Condivisione file (AFP)", 554: "Video (RTSP)",
         631: "Stampa (IPP)", 873: "rsync", 1883: "MQTT", 2049: "Condivisione file (NFS)", 2375: "Docker", 3306: "MySQL", 3389: "Desktop remoto (RDP)", 5060: "Telefonia (SIP)", 5432: "PostgreSQL", 5555: "ADB di Android", 5900: "Schermo remoto (VNC)", 6379: "Redis", 6380: "Redis",
         7547: "Gestione remota (TR-069)", 8009: "Chromecast", 8291: "MikroTik Winbox", 8554: "Video (RTSP)", 8883: "MQTT cifrato", 11211: "Memcached", 11434: "Ollama", 27017: "MongoDB", 32400: "Plex", 34567: "Telecamera (DVRIP)", 37777: "Telecamera (Dahua)", 62078: "iPhone"}
# cosa merita attenzione anche senza cercare falle, e perche'
RISK = {"Telnet": "Chi è nella rete può leggere password e comandi", "FTP": "Password e file viaggiano senza cifratura", "Docker": "Senza protezione dà il controllo completo della macchina", "ADB di Android": "Permette di installare app e leggere dati",
        "Gestione remota (TR-069)": "Serve all'operatore per cambiare le impostazioni: di solito non deve rispondere in casa"}
HANDS, WAIT, PAIR = 24, 1.2, 2  # collegamenti insieme per dispositivo, secondi di attesa, dispositivi insieme
HISTORY = 12


def knock(ip, port, wait=WAIT):
    """1 aperta, 0 chiusa, None nessuna risposta."""
    try:
        with socket.create_connection((ip, port), wait): return 1
    except ConnectionRefusedError: return 0
    except OSError: return None


def _talk(ip, port, say=b"", wait=1.5):
    """Cio' che il servizio dice per primo, o in risposta a una riga. Al massimo mille byte."""
    try:
        with socket.create_connection((ip, port), 3) as s:
            s.settimeout(wait)
            if say: s.sendall(say)
            return s.recv(1000)
    except OSError: return b""


def _web(ip, port):
    ctx = ssl._create_unverified_context()  # si legge soltanto il titolo: gli apparecchi di casa hanno certificati propri
    try: ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
    except ssl.SSLError: pass
    for tls in ((True, False) if port % 1000 == 443 or port in (8006, 9443) else (False, True)):
        c = http.client.HTTPSConnection(ip, port, timeout=4, context=ctx) if tls else http.client.HTTPConnection(ip, port, timeout=4)
        try:
            c.request("GET", "/", headers={"User-Agent": "Mozilla/5.0", "Connection": "close"})
            r = c.getresponse()
            page, server = r.read(20_000).decode("utf-8", "replace"), r.getheader("Server") or ""
            if not tls and r.status == 400 and "https" in page.lower(): continue  # vuole il collegamento cifrato
            t = re.search(r"<title[^>]*>([^<]{1,200})", page, re.I)
            return "Pagina web" + (" cifrata" if tls else ""), clean(html.unescape(t[1]) if t else server, 80)
        except (OSError, http.client.HTTPException, ValueError): pass
        finally: c.close()
    return None


def identify(ip, port):
    """{port, name, info, risk}: che servizio risponde. I testi vengono dagli apparecchi: si ripuliscono e si accorciano."""
    def out(name, info="", risk=None): return {"port": port, "name": name, "info": clean(info, 80), "risk": risk or RISK.get(name, "")}
    if port in (6379, 6380):
        a = _talk(ip, port, b"PING\r\n")
        return out("Redis", "", "Risponde senza password: chiunque in casa può leggere e cambiare i dati" if a.startswith(b"+PONG") else None)
    if port in (1883,):  # richiesta MQTT minima, senza nome utente
        a = _talk(ip, port, bytes.fromhex("101000044d5154540402003c0004657a796f"))
        return out("MQTT", "", "Accetta chi non ha una password: può leggere e comandare la domotica" if a[:1] == b"\x20" and a[3:4] == b"\0" else None)
    if port == 11211: return out("Memcached", "", "Risponde senza password" if _talk(ip, port, b"version\r\n").startswith(b"VERSION") else None)
    if port in (554, 8554): return out("Video (RTSP)", "" if not (m := re.search(rb"\nServer: ?([^\r\n]+)", _talk(ip, port, b"OPTIONS * RTSP/1.0\r\nCSeq: 1\r\n\r\n"))) else m[1].decode("latin-1"))
    if port in (139, 445, 2049, 3389, 5432, 27017, 34567, 37777, 62078, 111, 135): return out(NAMES[port])
    first = _talk(ip, port)
    text = first.decode("latin-1")
    if text.startswith("SSH-"): return out("SSH", text.split("\n")[0].split("-", 2)[-1])
    if first[:1] == b"\xff" or re.search(r"(login|username|password): ?$", text, re.I): return out("Telnet")
    if text.startswith("220"): return out("Posta (SMTP)" if re.search("smtp|mail", text, re.I) or port in (25, 465, 587) else "FTP", text[4:].split("\n")[0])
    if text.startswith("+OK"): return out("Posta (POP3)")
    if text.startswith("* OK"): return out("Posta (IMAP)")
    if text.startswith("RFB "): return out("Schermo remoto (VNC)")
    if len(first) > 6 and first[3:5] == b"\0\n": return out("MySQL", text[5:].split("\0")[0])
    if port not in SILENT and (w := _web(ip, port)):
        name, info = w
        if port == 2375: return out("Docker")
        if port == 9200: return out("Elasticsearch", info, "Se risponde senza password, chiunque in casa può leggere i dati")
        known = NAMES.get(port, "")
        return out(known if port in (631, 8009, 11434, 32400) else name, info)
    return out(NAMES.get(port, "Servizio non riconosciuto"), text.split("\n")[0] if text.isprintable() else "")


class Census(threading.Thread):
    def __init__(self, svc):
        super().__init__(daemon=True, name="census")
        self.svc, self.store, self.now, self.lock = svc, svc.store, None, threading.Lock()
        self.knock, self.identify = knock, identify

    def settings(self): return {"free": [], "weekly": False, **self.svc.house.settings()["census"]}

    def targets(self):
        """I dispositivi collegati, meno OPNsense, EzyOpn e gli esclusi."""
        w, free = self.svc.world(), set(self.settings()["free"])
        def home(ip):
            try: a = ipaddress.ip_address(ip or "")
            except ValueError: return False
            return a.version == 4 and a.is_private and not a.is_loopback and not a.is_link_local
        return [(m, d["ip"]) for m, d in w.devices.items() if d["online"] and home(d["ip"]) and d["ip"] != w.firewall_ip and m != w.my_mac and m not in free]

    def save(self, b):
        """Avvio, arresto o scelte."""
        if b.get("stop") is True:
            if n := self.now: n["stop"].set()
            if self.svc.nuclei and self.now and self.now["deep"]: self.svc.nuclei.stop({})
            return {"ok": True}
        s = self.settings()
        if "free" in b:
            s["free"] = sorted({str(m).lower() for m in b["free"]})
            if not set(s["free"]) <= {r["mac"] for r in self.store.rows("SELECT mac FROM devices")}: raise RuleError("Uno dei dispositivi non è conosciuto.")
        if "weekly" in b: s["weekly"] = b["weekly"] is True
        if "free" in b or "weekly" in b: self.svc.house.change(census=s)
        if b.get("start") is True: self.start_scan(b.get("deep") is True, b.get("logins") is True)
        return {"ok": True}

    def start_scan(self, deep=False, logins=False, who="app"):
        if deep and not self.svc.nuclei: raise RuleError("Per cercare le falle serve Nuclei. Nel container esegui: ezyopn --enable-nuclei")
        with self.lock:
            if self.now: raise RuleError("C'è già una scansione in corso.")
            todo = self.targets()
            if not todo: raise RuleError("Nessun dispositivo collegato da controllare.")
            self.now = {"ts": time.time(), "total": len(todo), "done": 0, "who": set(), "deep": deep, "phase": "ports", "found": 0, "stop": threading.Event()}
        self.svc.audit(f"Scansione della rete: {len(todo)} dispositivi" + (", con le falle note" if deep else ""), who)
        threading.Thread(target=self.go, args=(todo, deep, logins), daemon=True, name="scansione").start()

    def ports(self, ip, stop):
        """(porte aperte, ha risposto?)"""
        found, alive = [], False
        with concurrent.futures.ThreadPoolExecutor(HANDS) as pool:
            for p, r in zip(MANY, pool.map(lambda p: None if stop.is_set() else self.knock(ip, p), MANY)):
                if r: found.append(p)
                alive = alive or r is not None
        return found, alive

    def one(self, mac, ip, n):
        if n["stop"].is_set(): return
        n["who"].add(mac)
        try:
            found, alive = self.ports(ip, n["stop"])
            if n["stop"].is_set(): return
            if len(found) > 200: rows = [{"port": p, "name": "", "info": "", "risk": ""} for p in found[:200]]  # risponde su tutto: una trappola, o un filtro in mezzo
            else:
                with concurrent.futures.ThreadPoolExecutor(6) as pool: rows = list(pool.map(lambda p: self.identify(ip, p), found))
            self.note(mac, rows, alive)
            n["found"] += len(rows)
        except Exception: log.exception("scansione di %s", ip)
        finally:
            n["who"].discard(mac)
            n["done"] += 1

    def note(self, mac, rows, alive):
        """Conserva il risultato e avvisa delle porte mai viste prima. La prima volta non avvisa: non c'e' un prima."""
        old = self.store.one("SELECT * FROM census WHERE mac=?", (mac,))
        ever = set(json.loads(old["ever"])) if old else set()
        ports = {r["port"] for r in rows}
        new = sorted(ports - ever) if old else []
        self.store.write("INSERT OR REPLACE INTO census VALUES(?,?,?,?,?,?)", (mac, time.time(), json.dumps(rows, ensure_ascii=False), json.dumps(sorted(ever | ports)), json.dumps(new), int(alive)))
        if not new or len(rows) >= 200: return
        by = {r["port"]: r for r in rows}
        say = ", ".join(f"{by[p]['name'] or 'servizio'} ({p})" for p in new[:4]) + (f" e altre {len(new) - 4}" if len(new) > 4 else "")
        risk = next((by[p]["risk"] for p in new if by[p]["risk"]), "")
        self.svc.habits.tell("census-" + "-".join(map(str, new[:4])), mac, ("Ha una porta aperta che prima non c'era: " if len(new) == 1 else f"Ha {len(new)} porte aperte che prima non c'erano: ") + say + (f". {risk}" if risk else ""), kind="threat")

    def go(self, todo, deep, logins):
        n = self.now
        try:
            with concurrent.futures.ThreadPoolExecutor(PAIR) as pool: list(pool.map(lambda x: self.one(*x, n), todo))
            if deep and not n["stop"].is_set(): self.deep(todo, logins, n)
        finally:
            past = (self.store.meta("census_runs") or [])[-HISTORY + 1:]
            self.store.set_meta("census_runs", [*past, {"ts": n["ts"], "secs": int(time.time() - n["ts"]), "total": n["total"], "found": n["found"], "deep": deep, "stopped": n["stop"].is_set()}])
            with self.lock: self.now = None

    def deep(self, todo, logins, n):
        """Nuclei, uno alla volta, solo dove c'e' qualcosa di aperto."""
        open_ = {r["mac"] for r in self.store.rows("SELECT mac, ports FROM census WHERE ts>=?", (n["ts"],)) if r["ports"] != "[]"}
        todo = [m for m, _ in todo if m in open_]
        n.update(phase="holes", total=len(todo), done=0)
        for mac in todo:
            while self.svc.nuclei.now and not n["stop"].wait(2): pass  # un controllo gia' avviato a mano
            if n["stop"].is_set(): return
            n["who"].add(mac)
            try:
                self.svc.nuclei.start({"mac": mac, "logins": logins})
                while self.svc.nuclei.now: time.sleep(.5)
            except RuleError as e: log.info("falle, %s: %s", mac, e)
            n["who"].discard(mac)
            n["done"] += 1

    def view(self):
        n = self.now
        rows = self.store.rows("SELECT c.*, d.name, d.custom_name, d.vendor, d.ip, d.guess, d.random_mac FROM census c JOIN devices d USING(mac)")
        holes = {m: len(f) for m, f in self.svc.nuclei.open()} if self.svc.nuclei else {}
        out = [{**{k: r[k] for k in ("mac", "ts", "name", "custom_name", "vendor", "ip", "guess", "random_mac")}, "ports": json.loads(r["ports"]), "new": json.loads(r["fresh"]), "alive": bool(r["alive"]), "holes": holes.get(r["mac"], 0)} for r in rows]
        out.sort(key=lambda r: (-r["holes"], -sum(bool(p["risk"]) for p in r["ports"]), -len(r["new"]), -len(r["ports"])))
        return {**self.settings(), "nuclei": bool(self.svc.nuclei), "targets": len(self.targets()), "devices": out, "runs": self.store.meta("census_runs") or [], "count": len(MANY),
                "running": n and {**{k: n[k] for k in ("ts", "total", "done", "phase", "deep")}, "who": sorted(n["who"])}}

    def risks(self):
        """Per la pagina Sicurezza: [(mac, servizio, porta, perche')]"""
        return [(r["mac"], p["name"], p["port"], p["risk"]) for r in self.store.rows("SELECT mac, ports FROM census") for p in json.loads(r["ports"]) if p["risk"]]

    def run(self):
        """Una volta alla settimana, di notte, se la persona l'ha scelto. Solo le porte."""
        while not self.svc.stop.wait(600):
            try:
                last = (self.store.meta("census_runs") or [{"ts": 0}])[-1]["ts"]
                if self.settings()["weekly"] and not self.now and time.time() - last > 6.5 * 86400 and datetime.now(self.svc.tz).hour in (3, 4): self.start_scan(who="orario")
            except RuleError: pass
            except Exception: log.exception("scansione settimanale")
