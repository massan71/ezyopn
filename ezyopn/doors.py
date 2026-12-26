"""Porte aperte verso Internet, con una scadenza. Una deviazione e una regola per ogni porta: EzyOpn tocca solo le sue."""
import ipaddress, logging, re, threading, time
from datetime import datetime
from .inventory import clean
from .opnsense import FORWARDS, OpnError
from .rules import RuleError

log = logging.getLogger("doors")
MOST, TIMES, EVERY = 10, (0, 60, 240, 480, 1440, 10080), 20  # quante; per quanti minuti (0: senza scadenza); ogni quanti secondi si controlla
RISKY = {21: "FTP", 22: "SSH", 23: "Telnet", 135: "Windows", 139: "condivisione file", 445: "condivisione file", 1433: "un database", 3306: "un database", 3389: "Desktop remoto", 5432: "un database", 5900: "VNC", 6379: "un database", 8006: "Proxmox", 8123: "Home Assistant", 9200: "un database", 27017: "un database"}
NAMES = {"tcp": "TCP", "udp": "UDP", "tcp/udp": "TCP e UDP"}


def port(v, what):
    v = str(v).strip()
    if not v.isdigit() or not 0 < int(v) < 65536: raise RuleError(f"{what}: scrivi un numero da 1 a 65535.")
    return int(v)


def covers(text, n):
    """La porta n sta in «80», «80-90» o «80:90»? Un nome o un alias potrebbe comprenderla: nel dubbio si'."""
    m = re.fullmatch(r"(\d+)(?:[-:](\d+))?", str(text or "").strip())
    return int(m[1]) <= n <= int(m[2] or m[1]) if m else True


def ids(c): return {c._id(f"{kind}:door{n}"): n for n in range(1, MOST + 1) for kind in ("nat", "rule")}


def _drop(c, n):
    c.fw.save(f"/api/firewall/d_nat/del_rule/{c._id(f'nat:door{n}')}", {}, ok=("deleted", "not found"))
    c.fw.save("/api/firewall/d_nat/apply", {}, ok=None)
    c._drop(f"door{n}", [])


def turn_off(c):
    for n in c.store.meta("doors_open") or {}: _drop(c, n)
    c.store.set_meta("doors_open", {})


class Doors(threading.Thread):
    def __init__(self, svc):
        super().__init__(daemon=True, name="doors")
        self.svc, self.store, self.fw, self.error, self.count = svc, svc.store, svc.fw, None, 0

    def open_now(self): return self.store.meta("doors_open") or {}

    def _write(self, n, d):
        c = self.svc.control
        src, about = d["from"] or "any", f"porta {d['out']} aperta per {d['name']}"
        # prima la regola, poi la deviazione. Non «pass»: cosi' gli elenchi di indirizzi bloccati valgono anche qui
        c._rule(f"door{n}", {"action": "pass", "quick": "1", "interfacenot": "0", "interface": c.wan, "direction": "in", "ipprotocol": "inet", "protocol": d["proto"].upper(), "source_net": src, "source_not": "0", "destination_net": d["ip"], "destination_not": "0", "destination_port": str(d["in"]), "log": "1"}, 500 + int(n), about, True)
        self.fw.save(f"/api/firewall/d_nat/set_rule/{c._id(f'nat:door{n}')}", {"rule": {"disabled": "0", "sequence": str(100 + int(n)), "interface": c.wan, "ipprotocol": "inet", "protocol": d["proto"], "source": {"network": src, "not": "0"},
                     "destination": {"network": c.wan + "ip", "not": "0", "port": str(d["out"])}, "target": d["ip"], "local-port": str(d["in"]), "pass": "", "natreflection": "disable", "descr": "EzyOpn: " + about}})
        self.fw.save("/api/firewall/d_nat/apply", {}, ok=None)
        c._apply()

    def rows(self):
        """Le altre porte inoltrate, fatte a mano in OPNsense."""
        c = self.svc.control
        ours = {*c.own_nats(), *ids(c)}
        return [r for r in self.fw.table(FORWARDS) if str(r.get("disabled", "0")) != "1" and str(r.get("nordr", "0")) != "1" and not r.get("is_automatic") and r.get("uuid") not in ours]

    def open(self, b):
        c = self.svc.need()
        if not c.ready: raise RuleError("OPNsense non è ancora pronto: riprova tra poco.")
        with c.lock:
            w, mac, all_ = self.svc.world(), str(b.get("mac") or "").lower(), self.open_now()
            d = w.devices.get(mac)
            if not d: raise RuleError("Scegli un dispositivo.")
            if mac == w.my_mac: raise RuleError("È EzyOpn: non va mai aperto verso Internet. Per usarlo da fuori accendi Tailscale.")
            try: ip = ipaddress.IPv4Address(d["ip"])
            except ValueError: raise RuleError("Questo dispositivo adesso non ha un indirizzo IPv4.") from None
            if str(ip) == self.svc.fw_ip: raise RuleError("È OPNsense: la sua pagina non va mai aperta verso Internet.")
            if d.get("quarantine"): raise RuleError("È in quarantena: prima accettalo.")
            out = port(b.get("out"), "Porta da Internet")
            inn = port(b.get("in") or out, "Porta del dispositivo")
            proto, mins, src = b.get("proto"), b.get("minutes"), str(b.get("from") or "").strip()
            if proto not in NAMES: raise RuleError("Protocollo non valido.")
            if mins not in TIMES: raise RuleError("Durata non valida.")
            if src:
                try: s = ipaddress.ip_network(src, strict=False)
                except ValueError: raise RuleError("Indirizzo di chi può entrare non valido. Per esempio: 203.0.113.7") from None
                if s.version != 4 or s.prefixlen < 8: raise RuleError("Serve un indirizzo IPv4, o una rete non troppo grande.")
                src = str(s.network_address) if s.prefixlen == 32 else str(s)
            if len(all_) >= MOST: raise RuleError(f"Al massimo {MOST} porte: chiudine una.")
            clash = lambda p: p == "" or "tcp/udp" in (p, proto) or p == proto
            if any(x["out"] == out and clash(x["proto"]) for x in all_.values()): raise RuleError("Questa porta è già aperta da qui.")
            for r in self.rows():
                if covers(r.get("destination.port"), out) and clash(str(r.get("protocol") or "").lower()): raise RuleError(f"C'è già una regola in OPNsense che usa la porta {out}: «{clean(str(r.get('descr') or 'senza descrizione'), 60)}».")
            n = next(str(i) for i in range(1, MOST + 1) if str(i) not in all_)
            x = {"mac": mac, "ip": str(ip), "name": w.name(mac), "out": out, "in": inn, "proto": proto, "from": src, "since": time.time(), "until": time.time() + mins * 60 if mins else 0}
            self.store.set_meta("doors_open", {**all_, n: x})  # prima: se qualcosa si interrompe, resta scritto che c'e' da chiudere
            try:
                self._write(n, x)
                self.fw.arp()  # OPNsense risponde ancora?
                if not any(r.get("uuid") == c._id(f"nat:door{n}") for r in self.fw.table(FORWARDS)): raise OpnError("la porta non risulta aperta in OPNsense")
            except OpnError:
                try:
                    _drop(c, n)
                    self.store.set_meta("doors_open", all_)
                except OpnError as e:
                    log.error("porta %s non ripulita: %s", out, e)
                    self.store.set_meta("doors_open", {**all_, n: {**x, "until": 1}})  # la chiude tick()
                raise
        self.svc.audit(f"Porta {out} aperta da Internet per {x['name']}" + (f" fino al {self._when(x['until'])}" if mins else ", senza scadenza"), "app")
        return {"ok": True}

    def _when(self, t): return datetime.fromtimestamp(t, self.svc.tz).strftime("%d/%m alle %H:%M")

    def close(self, n, why="app"):
        c = self.svc.need()
        with c.lock:
            all_ = self.open_now()
            x = all_.get(str(n))
            if not x: raise RuleError("È già chiusa.")
            _drop(c, n)
            self.store.set_meta("doors_open", {k: v for k, v in all_.items() if k != str(n)})
            c._close([x["mac"]], self.svc.world())  # chi e' gia' dentro non deve restare
        self.svc.audit(f"Porta {x['out']} chiusa per {x['name']}", why)

    def save(self, b):
        if b.get("close") is None: return self.open(b)
        self.close(b["close"])
        return {"ok": True}

    def tick(self):
        c = self.svc.control
        if not c or not c.ready: return
        now, all_ = time.time(), self.open_now()
        for n, x in all_.items():
            if x["until"] and now >= x["until"]: self.close(n, "scadenza")
        w = self.svc.world()
        with c.lock:
            all_ = self.open_now()
            for n, x in all_.items():  # il dispositivo ha cambiato indirizzo: la porta lo segue, altrimenti finirebbe a un altro
                ip = w.devices.get(x["mac"], {}).get("ip")
                if ip and ip != x["ip"] and ":" not in ip:
                    self._write(n, {**x, "ip": ip})
                    self.store.set_meta("doors_open", all_ := {**all_, n: {**x, "ip": ip}})
            self.count += 1
            if self.count % 30 == 1:  # porte nostre di cui non sappiamo piu' nulla, per esempio dopo aver rimesso una copia
                known = {c._id(f"nat:door{n}"): str(n) for n in range(1, MOST + 1)}
                for n in {known[r["uuid"]] for r in self.fw.table(FORWARDS) if r.get("uuid") in known} - all_.keys():
                    _drop(c, n)
                    self.svc.audit("Chiusa una porta di EzyOpn rimasta aperta", "controllo")

    def view(self):
        self.svc.need()
        w, others, error = self.svc.world(), [], None
        by = {d["ip"]: m for m, d in w.devices.items() if d["ip"]}
        try: others = [{"port": str(r.get("destination.port") or "tutte"), "to": w.name(by[r["target"]]) if r.get("target") in by else str(r.get("target") or ""), "about": clean(str(r.get("descr") or ""), 80)} for r in self.rows()[:30]]
        except OpnError as e: error = str(e)
        return {"open": [{**x, "id": n, "name": w.name(x["mac"]) if x["mac"] in w.devices else x["name"], "proto": NAMES[x["proto"]]} for n, x in self.open_now().items()], "others": others, "denied": "403" in (error or ""), "error": self.error or error, "risky": {str(k): v for k, v in RISKY.items()},
                "devices": sorted(({"mac": m, "name": w.name(m), "ip": d["ip"]} for m, d in w.devices.items() if d["online"] and d["ip"] and ":" not in d["ip"] and m != w.my_mac and d["ip"] != self.svc.fw_ip), key=lambda x: x["name"].lower())}

    def run(self):
        while not self.svc.stop.wait(EVERY):
            try:
                self.tick()
                self.error = None
            except Exception as e:
                if str(e) != self.error:
                    log.warning("porte: %s", e)
                    if any(x["until"] and time.time() >= x["until"] for x in self.open_now().values()): self.svc.notify.push("port", "Una porta è rimasta aperta", "Non riesco a chiuderla alla scadenza: riprovo. Aprila in EzyOpn.", "doors")
                self.error = str(e)
