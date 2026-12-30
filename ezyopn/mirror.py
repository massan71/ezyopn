"""Come ti vede Internet: cosa sa Shodan del tuo indirizzo pubblico. Spento finche' la persona non lo accende.

Usa InternetDB, il servizio gratuito e senza chiave di Shodan, per uso non commerciale. Legge cio' che Shodan ha gia': non chiede scansioni.
Esce solo l'indirizzo pubblico. I dati si rinnovano circa una volta alla settimana.
"""
import http.client, ipaddress, json, logging, re, socket, ssl, threading, time
from .doors import covers
from .inventory import plain
from .opnsense import FORWARDS, INCOMING, OpnError

log = logging.getLogger("da fuori")
DAY, STALE = 86400, 9 * 86400  # i dati di Shodan possono avere una settimana


def get(host, path):
    """(stato, testo). Sempre in IPv4: e' l'indirizzo che Shodan conosce."""
    ip = socket.getaddrinfo(host, 443, socket.AF_INET, socket.SOCK_STREAM)[0][4][0]
    c = http.client.HTTPSConnection(host, timeout=15)
    c.sock = ssl.create_default_context().wrap_socket(socket.create_connection((ip, 443), 15), server_hostname=host)
    try:
        c.request("GET", path, headers={"User-Agent": "EzyOpn", "Accept": "*/*"})
        r = c.getresponse()
        return r.status, r.read(500_000).decode("utf-8", "replace")
    finally: c.close()


class Mirror(threading.Thread):
    def __init__(self, svc):
        super().__init__(daemon=True, name="da-fuori")
        self.svc, self.store, self.get = svc, svc.store, get
        self.wake, self.lock, self.error = threading.Event(), threading.Lock(), None

    def on(self): return bool(self.store.meta("mirror_on"))

    def data(self): return self.store.meta("mirror") or {}

    def public(self):
        """L'indirizzo con cui la casa esce su Internet, letto da Cloudflare."""
        s, t = self.get("speed.cloudflare.com", "/cdn-cgi/trace")
        m = re.search(r"^ip=([\d.]+)$", t, re.M)
        if s != 200 or not m or not ipaddress.ip_address(m[1]).is_global: raise ValueError("Non riesco a sapere il tuo indirizzo pubblico")
        return m[1]

    def mine(self):
        """{porta aperta da EzyOpn}, (porte aperte a mano in OPNsense), si e' potuto leggere tutto?"""
        c, ours = self.svc.control, {int(x["out"]) for x in (self.store.meta("doors_open") or {}).values()}
        own = c.own_nats() if c else set()
        try:
            hand = [str(r.get("destination.port") or "") for r in self.svc.fw.table(FORWARDS) if str(r.get("disabled", "0")) != "1" and str(r.get("nordr", "0")) != "1" and not r.get("is_automatic") and r.get("uuid") not in own]
            hand += [str(r.get("destination_port") or "") for r in self.svc.fw.table(INCOMING + self.svc.cfg.get("control", {}).get("wan", "wan")) if r.get("uuid") not in own and str(r.get("enabled", "1")) == "1" and r.get("action") == "pass"
                     and str(r.get("direction", "in")) != "out" and r.get("interface") and str(r.get("interfacenot", "0")) != "1" and not r.get("is_automatic")]
        except OpnError: return ours, [], False
        return ours, hand, True

    def look(self):
        with self.lock:
            now, old = time.time(), self.data()
            ip = self.public()
            s, t = self.get("internetdb.shodan.io", "/" + ip)
            if s == 429: raise ValueError("Shodan chiede di aspettare: riprovo domani")
            if s not in (200, 404): raise ValueError(f"Shodan ha risposto {s}")
            r = json.loads(t) if s == 200 else {}
            same = old.get("ip") == ip
            ours, hand, sure = self.mine()
            past = {**({p: x for p, x in old.get("ours", {}).items() if x > now - STALE}), **{str(p): now for p in ours}}
            ports = []
            for p in sorted({int(p) for p in r.get("ports", []) if 0 < int(p) < 65536})[:200]:
                state = "open" if p in ours or any(covers(h, p) for h in hand) else "past" if str(p) in past else "strange" if sure else "unknown"
                ports.append({"port": p, "state": state})
            d = {"ip": ip, "since": old["since"] if same else now, "ts": now, "known": s == 200, "ports": ports, "ours": past, "told": old.get("told", []) if same else [],
                 "vulns": sorted((v for v in map(str, r.get("vulns", [])) if re.fullmatch(r"CVE-\d{4}-\d{4,7}", v)), reverse=True)[:100]}
            new = [p["port"] for p in ports if p["state"] == "strange" and p["port"] not in d["told"]]
            settled = now - d["since"] > STALE  # prima, la foto potrebbe essere di chi aveva l'indirizzo prima di te
            if settled: d["told"] += new
            if not self.on(): return  # spento mentre guardava
            self.store.set_meta("mirror", d)
            self.error = None
        if settled and new:
            say = ", ".join(map(str, new[:5]))
            self.svc.alarm("threat", None, f"Da Internet si vede aperta la porta {say}, che non risulta aperta da te" if len(new) == 1 else f"Da Internet si vedono aperte le porte {say}, che non risultano aperte da te", page="mirror")

    def save(self, b):
        if "on" in b:
            on = b["on"] is True
            self.store.set_meta("mirror_on", on)
            if not on: self.store.set_meta("mirror", None); self.error = None
            self.svc.audit("Controllo da fuori con Shodan " + ("acceso" if on else "spento"), "app")
        self.wake.set()
        return {"ok": True}

    def view(self):
        d = self.data()
        return {"on": self.on(), "error": self.error, "trap": bool(self.svc.trap), "fresh": bool(d) and time.time() - d["since"] < STALE, **{k: d.get(k) for k in ("ip", "ts", "known", "ports", "vulns")}}

    def run(self):
        while not self.svc.stop.is_set():
            if self.on() and (self.wake.is_set() or time.time() - self.data().get("ts", 0) > DAY):
                self.wake.clear()
                try: self.look()
                except Exception as e:
                    self.error = plain(e).rstrip(".")
                    log.warning("%s", e)
                    self.wake.wait(3600)
            self.wake.wait(60)
