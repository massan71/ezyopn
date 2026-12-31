"""L'indirizzo di EzyOpn: si sceglie dall'app, lo cambia un servizio a parte. I link delle notifiche seguono sempre quello attuale."""
import ipaddress, json, logging, os, re, socket, threading, time
from urllib.parse import urlsplit
from .rules import RuleError

log = logging.getLogger("address")
FOLDER, STATE, UNIT, FILE = "/var/lib/ezyopn", "/run/ezyopn-net/state.json", "/etc/systemd/system/ezyopn-net.path", "/etc/network/interfaces"
DONE = ("done", "failed")


class Address(threading.Thread):
    def __init__(self, svc, tls, port, folder=FOLDER, state=STATE, unit=UNIT, file=FILE):
        super().__init__(daemon=True, name="address")
        self.svc, self.store, self.tls, self.port, self.folder, self.state, self.unit, self.file, self.seen = svc, svc.store, tls, port, folder, state, unit, file, 0

    def ip(self):
        """L'indirizzo con cui EzyOpn parla a OPNsense. Non invia niente."""
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect((self.svc.fw_ip, 9))
            return s.getsockname()[0]

    def url(self, ip=None): return f"http{'s' if self.tls else ''}://{ip or self.ip()}:{self.port}"

    def follow(self, url):
        """Il link delle notifiche: se punta a un IP di casa sulla porta dell'app, usa quello di adesso. Un nome (Cloudflare) resta."""
        try:
            u = urlsplit(url)
            if u.port == self.port and ipaddress.ip_address(u.hostname).is_private: return self.url() + u.path
        except (ValueError, OSError): pass
        return url

    def progress(self):
        try:
            with open(self.state) as f: return json.load(f)
        except (OSError, ValueError): return None

    def fixed(self):
        try:
            with open(self.file) as f: m = re.search(r"^iface eth0 inet (\w+)", f.read(), re.M)
            return m and m[1] == "static"
        except OSError: return None

    def _waiting(self): return os.path.exists(os.path.join(self.folder, "address-request"))

    def view(self):
        p = self.progress()
        if p and p["step"] == "trial" and time.time() > p["until"] + 30: p = None
        busy = self._waiting() or bool(p and p["step"] not in DONE and time.time() - p["ts"] < 600)
        ip = self.ip()
        return {"ip": ip, "url": self.url(ip), "port": self.port, "tls": self.tls, "fixed": self.fixed(), "ready": os.path.exists(self.unit), "busy": busy, "last": {"step": "check", "text": "In attesa di partire"} if self._waiting() else p,
                "log_port": self.svc.udp.getsockname()[1], "heard": self.svc.heard, "logs": None if busy else self.logs(), "ha": bool(self.svc.cfg.get("ha", {}).get("enabled")), "mcp": bool(self.svc.cfg.get("mcp", {}).get("enabled")), "siem": bool(self.svc.siem_on)}

    def _drop(self, name, text=""):
        """Scrive una richiesta tutta in una volta: il servizio parte appena vede il file."""
        path = os.path.join(self.folder, name)
        with open(path + ".tmp", "w") as f: f.write(text)
        os.replace(path + ".tmp", path)

    def save(self, b):
        if b.get("logs") is True: return self.svc.remote.save(self.ip())
        if b.get("confirm") is True or b.get("cancel") is True:
            p = self.progress()
            if not p or p["step"] != "trial": raise RuleError("Non c'è nessun indirizzo in prova.")
            self._drop("address-confirm" if b.get("confirm") is True else "address-cancel")
            return {"ok": True}
        if not os.path.exists(self.unit): raise RuleError("Manca il servizio che cambia l'indirizzo: aggiorna EzyOpn.")
        if self.view()["busy"]: raise RuleError("C'è già un cambio in corso.")
        text, now = str(b.get("ip", "")).strip(), self.ip()
        try: ip = ipaddress.IPv4Address(text)
        except ValueError: raise RuleError("Indirizzo non valido. Per esempio: 192.168.1.10") from None
        if not ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_unspecified: raise RuleError("Serve un indirizzo della rete di casa.")
        if str(ip) == now: raise RuleError("È già l'indirizzo di EzyOpn.")
        if str(ip) == self.svc.fw_ip: raise RuleError("È l'indirizzo di OPNsense.")
        d = self.store.one("SELECT name, custom_name, vendor FROM devices WHERE ip=? AND online=1", (str(ip),))
        if d: raise RuleError(f"Lo sta usando {d['custom_name'] or d['name'] or d['vendor'] or 'un altro dispositivo'}: scegline un altro.")
        self._drop("address-request", str(ip))
        self.svc.audit(f"Nuovo indirizzo di EzyOpn in prova: {ip}", "app")
        return {"ok": True}

    def logs(self): return self.svc.remote.view(self.ip()) if self.svc.control else None

    def tick(self):
        """Quando l'indirizzo cambia, da qui o dal router, lo dice sul telefono con il link giusto."""
        ip, old = self.ip(), self.store.meta("own_ip")
        if self.svc.control:
            self.svc.remote.follow(ip)
            self.svc.guard.follow(ip)
        if ip == old: return
        self.store.set_meta("own_ip", ip)
        if old:
            self.svc.audit(f"Indirizzo di EzyOpn: da {old} a {ip}", "app")
            self.svc.notify.push("health", "EzyOpn ha un nuovo indirizzo", f"Ora si apre da {self.url(ip)}", page="address", force=True)

    def run(self):
        while not self.svc.stop.wait(15):
            try: self.tick()
            except OSError: pass  # la rete sta cambiando
            except Exception: log.exception("indirizzo")
