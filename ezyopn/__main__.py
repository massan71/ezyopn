import argparse, getpass, logging, os, queue, signal, socket, sys, threading, time, tomllib
from . import api, auth, events, filterlog, inventory
from .opnsense import Opnsense, OpnError
from .siem import Sender
from .store import Store

log = logging.getLogger("ezyopn")
PASSWORD = "/etc/ezyopn/password"


def secret(name):
    v = os.environ.get(name, "")
    if len(v) < 16:
        sys.exit(f"{name} manca o e' troppo corta: impostala in /etc/ezyopn/secrets.env")
    return v


def client(p, key, key_secret):
    return Opnsense(p["url"], key, key_secret, p.get("dhcp", "none"), p.get("ca_file", ""), p.get("fingerprint", ""))


class Service:
    def __init__(self, cfg, key, key_secret, token):
        self.cfg, p = cfg, cfg["opnsense"]
        self.name = p.get("name", "opnsense")
        self.fw = client(p, key, key_secret)
        self.skip = p.get("skip_interfaces", ["WAN"])
        self.store = Store(cfg.get("database", "/var/lib/ezyopn/ezyopn.db"), cfg["siem"].get("max_queue", 200_000))
        self.stop, self.by_ip, self.inbox = threading.Event(), {}, queue.Queue(20_000)
        self.last_sync = self.fw_error = None
        self.system, self.blocked, self.lost = {}, 0, 0
        self.siem_on = cfg["siem"].get("enabled", True)
        self.sender = Sender(cfg["siem"], self.store, self.stop) if self.siem_on else None
        self.login = auth.Login(cfg.get("password_file", PASSWORD), self.store)
        reads = {"/api/status": lambda q: self.status(), "/api/home": self.home, "/api/devices": self.devices,
                 "/api/device": self.device, "/api/alarms": self.alarms}
        writes = {"/api/alarm": self.handle_alarm, "/api/device": self.rename}
        a, x = cfg.get("api", {}), cfg.get("access", {})
        self.web = [api.make(a.get("bind", "127.0.0.1"), a.get("port", 8787), token, self.login, reads, writes,
                             tls=(a["cert_file"], a["key_file"]) if a.get("cert_file") else None)]
        if x.get("enabled"):  # senza configurazione completa il servizio non parte: mai un tunnel senza controllo
            check = auth.Access(x.get("team", ""), x.get("aud", ""), x.get("emails", []))
            self.web.append(api.make("127.0.0.1", x.get("port", 8788), token, self.login, reads, writes, check))
        s = cfg["syslog"]
        self.allowed = set(s["allow_from"])
        self.passes = s.get("include_pass", False)
        self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.udp.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
        self.udp.bind((s.get("bind", "0.0.0.0"), int(s.get("port", 5514))))
        self.udp.settimeout(1)

    def status(self):
        return {"firewall": {"name": self.name, "connected": self.fw_error is None and self.last_sync is not None,
                            "error": self.fw_error, "last_sync": self.last_sync, "uptime": self.system.get("uptime"),
                            "loadavg": self.system.get("loadavg"), "mem_usage": self.system.get("mem_usage")},
                "blocked_since_start": self.blocked,
                "siem": {"enabled": False} if not self.siem_on else {
                         "enabled": True, "connected": self.sender.error is None and self.sender.last_ok is not None,
                         "error": self.sender.error, "sent": self.sender.sent, "last_ok": self.sender.last_ok,
                         "queued": self.store.queued(), "dropped": self.store.dropped + self.lost}}

    def home(self, q):
        now = int(time.time() // 3600)
        by = {r["hour"]: r["n"] for r in self.store.rows("SELECT hour, SUM(n) n FROM blocks WHERE hour>? GROUP BY hour", (now - 24,))}
        n = self.store.one("SELECT COUNT(*) total, COALESCE(SUM(online),0) online FROM devices")
        return {"status": self.status(), "devices": n,
                "alarms": self.store.one("SELECT COUNT(*) n FROM alarms WHERE handled=0")["n"],
                "hours": [{"t": h * 3600, "n": by.get(h, 0)} for h in range(now - 23, now + 1)]}

    DEVICE = ("SELECT d.*, COALESCE((SELECT SUM(n) FROM blocks b WHERE b.mac=d.mac AND b.hour>?),0) blocked FROM devices d ")

    def devices(self, q):
        return self.store.rows(self.DEVICE + "ORDER BY online DESC, blocked DESC, ip", (int(time.time() // 3600) - 24,))

    def device(self, q):
        h, mac = int(time.time() // 3600) - 24, q["mac"]
        d = self.store.one(self.DEVICE + "WHERE mac=?", (h, mac))
        return d and {**d, "destinations": self.store.rows(
            "SELECT dst, port, SUM(n) n FROM blocks WHERE mac=? AND hour>? GROUP BY dst, port ORDER BY n DESC LIMIT 12", (mac, h))}

    def alarms(self, q):
        return self.store.rows("SELECT a.*, d.ip, d.name, d.custom_name, d.vendor, d.random_mac FROM alarms a"
                               " LEFT JOIN devices d USING(mac) ORDER BY a.handled, a.id DESC LIMIT 100")

    def handle_alarm(self, b):
        return {"ok": True} if self.store.write("UPDATE alarms SET handled=1 WHERE id=?", (int(b["id"]),)) else None

    def rename(self, b):
        name = inventory.clean(b["name"], 40)
        if not self.store.write("UPDATE devices SET custom_name=? WHERE mac=?", (name, str(b["mac"]))): return None
        for d in list(self.by_ip.values()):
            if name and d["mac"] == b["mac"]: d["name"] = name
        return {"ok": True, "name": name}

    def sync(self):
        found, by_ip = inventory.merge(self.fw.leases(), self.fw.arp(), self.skip)
        new = self.store.sync(found)
        custom = {r["mac"]: r["custom_name"] for r in self.store.rows("SELECT mac, custom_name FROM devices WHERE custom_name<>''")}
        for d in found: d["name"] = custom.get(d["mac"], d["name"])
        self.by_ip = by_ip
        if new and self.siem_on:
            self.store.push([events.new_device(d, self.name) for d in new])
        self.last_sync = time.time()
        try: self.system = self.fw.status()
        except OpnError as e: log.debug("stato: %s", e)
        return found, new

    def poll(self):
        every = max(15, int(self.cfg["opnsense"].get("interval", 60)))
        while not self.stop.is_set():
            try:
                found, new = self.sync()
                if self.fw_error or new: log.info("%d dispositivi, %d nuovi", len(found), len(new))
                self.fw_error = None
            except Exception as e:
                if str(e) != self.fw_error: log.warning("OPNsense: %s", e)
                self.fw_error = str(e)
            self.stop.wait(every)

    def receive(self):
        while not self.stop.is_set():
            try: data, src = self.udp.recvfrom(65535)
            except TimeoutError: continue
            except OSError: return
            if src[0] in self.allowed:
                try: self.inbox.put_nowait(data)
                except queue.Full: self.lost += 1

    def process(self):
        while not self.stop.is_set() or not self.inbox.empty():
            try: batch = [self.inbox.get(timeout=0.5)]
            except queue.Empty: continue
            while len(batch) < 500:
                try: batch.append(self.inbox.get_nowait())
                except queue.Empty: break
            out, hits = [], []
            for raw in batch:
                e = filterlog.parse(raw.decode("utf-8", "replace"))
                if not e: continue
                denied = e["action"] in ("block", "reject")
                self.blocked += denied
                if denied:
                    dev = self.by_ip.get(e["src"]) or self.by_ip.get(e["dst"]) or {"mac": ""}
                    hits.append((dev["mac"], e["dst"], e.get("dport", 0)))
                if self.siem_on and (denied or self.passes): out.append(events.firewall(e, self.by_ip, self.name))
            if out or hits:
                try:
                    self.store.push(out)
                    self.store.count_blocks(hits)
                except Exception: self.lost += len(out); log.exception("coda non scrivibile")

    def run(self):
        work = [threading.Thread(target=t, daemon=True) for t in (self.poll, self.receive, self.process)]
        for t in work: t.start()
        if self.sender: self.sender.start()
        for w in self.web: threading.Thread(target=w.serve_forever, daemon=True).start()
        if not self.login.ready(): log.warning("password dell'app non impostata: usa --set-password")
        log.info("EzyOpn attivo, sola lettura")
        self.stop.wait()
        for w in self.web: w.shutdown(); w.server_close()
        for t in work[1:]: t.join(5)
        if self.sender: self.sender.join(12)
        self.udp.close()


def main():
    ap = argparse.ArgumentParser(prog="ezyopn")
    ap.add_argument("--config", default="/etc/ezyopn/ezyopn.toml")
    ap.add_argument("--check", action="store_true", help="prova la lettura da OPNsense e termina")
    ap.add_argument("--set-password", action="store_true", help="imposta la password dell'app e termina")
    ap.add_argument("--setup", action="store_true", help="configurazione guidata")
    a = ap.parse_args()
    if a.setup:
        from . import setup
        try: return setup.run(a.config)
        except (KeyboardInterrupt, EOFError): sys.exit("\nInterrotto, nessuna modifica.")
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    with open(a.config, "rb") as f: cfg = tomllib.load(f)
    if a.set_password:
        pw = getpass.getpass(f"Nuova password (almeno {auth.MIN_PASSWORD} caratteri): ")
        if len(pw) < auth.MIN_PASSWORD: sys.exit("Troppo corta.")
        if pw != getpass.getpass("Ripeti: "): sys.exit("Le due password sono diverse.")
        auth.write_password(cfg.get("password_file", PASSWORD), pw)
        return print("Password impostata. Chi era collegato deve rientrare.")
    key, key_secret = secret("EZYOPN_API_KEY"), secret("EZYOPN_API_SECRET")
    if a.check:
        p = cfg["opnsense"]
        fw = client(p, key, key_secret)
        try: found, _ = inventory.merge(fw.leases(), fw.arp(), p.get("skip_interfaces", ["WAN"]))
        except OpnError as e: sys.exit(f"Errore: {e}")
        for d in sorted(found, key=lambda d: -d["online"]):
            print(f"{'online ' if d['online'] else 'offline'} {d['ip']:<16} {d['mac']} {d['interface']:<10} {d['name'] or d['vendor']}")
        return print(f"{len(found)} dispositivi. Lettura riuscita.")
    s = Service(cfg, key, key_secret, secret("EZYOPN_APP_TOKEN"))
    for sig in (signal.SIGTERM, signal.SIGINT): signal.signal(sig, lambda *_: s.stop.set())
    s.run()


if __name__ == "__main__":
    main()
