"""Impostori: chi, dentro casa, finge di essere un altro. Il router, un server DHCP, il proprietario di un indirizzo, un computer che non esiste.

Giudica cio' che sente ears.py. Avvisa e basta: non blocca nessuno. Cio' che la persona riconosce come suo non torna piu'.
"""
import collections, ipaddress, json, logging, os, re, shutil, socket, subprocess, threading, time
from .inventory import MAC, clean, plain
from .opnsense import OpnError
from .rules import RuleError

log = logging.getLogger("impostori")
HOUR, DAY, WEEK = 3600, 86400, 7 * 86400
# cosa si controlla: chiave, se e' certo o solo strano
KINDS = {"router": "threat", "names": "threat", "ipv6": "threat", "dhcp": "threat", "middle": "threat", "twin": "strange", "identity": "strange", "key": "threat", "wifi": "threat"}
SHARED = ("00:00:5e:00:0",)  # indirizzi condivisi apposta da due router (VRRP e CARP)
FLIP, TAKE = 1800, 600


def family(fp, vendor):
    """Che sistema e', da come chiede un indirizzo. Vuoto se non e' chiaro."""
    v = str(vendor).lower()
    for k, name in (("msft", "Windows"), ("android", "Android"), ("dhcpcd", "Linux"), ("udhcp", "Linux"), ("jetdirect", "stampante HP"), ("hewlett-packard", "stampante HP"), ("ubnt", "Ubiquiti"), ("cisco", "Cisco")):
        if k in v: return name
    if not v and str(fp).startswith("1,121,3,6,15"): return "Apple"
    if not v and str(fp).startswith(("1,2,6,12,15,26,28,121,3,33,", "1,28,2,3,15,6,", "1,28,2,121,15,6,12,")): return "Linux"
    return ""


def keys(ip, port):
    """Le impronte delle chiavi con cui un server SSH si fa riconoscere."""
    try: r = subprocess.run(["ssh-keyscan", "-T", "5", "-p", str(int(port)), str(ipaddress.ip_address(ip))], capture_output=True, text=True, timeout=40)
    except (OSError, subprocess.SubprocessError): return []
    return sorted({f"{x[1]} {x[2]}"[:800] for x in map(str.split, r.stdout.splitlines()) if len(x) == 3 and not x[0].startswith("#") and re.fullmatch(r"[\w@.-]{3,60}", x[1])})


class Impostors(threading.Thread):
    def __init__(self, svc, folder):
        super().__init__(daemon=True, name="impostori")
        self.svc, self.store, self.path, self.flag, self.keys = svc, svc.store, os.path.join(folder, "orecchie.sock"), os.path.join(folder, "orecchie.on"), keys
        self.lock, self.wake = threading.Lock(), threading.Event()
        self.own, self.error, self.pulse, self.asked, self.v6, self.on_at = {}, None, 0, 0, False, time.time()
        self.who, self.last, self.taken = {}, {}, collections.defaultdict(list)
        self.wifi_error, self.key_error, self.key_at, self.wifi_at, self.own_at = None, None, 0, 0, 0

    def on(self): return bool(self.store.meta("impostor_on"))
    def trusted(self): return self.store.meta("impostor_mine") or {}
    def found(self): return self.store.meta("impostor_found") or {}

    def name(self, mac, ip=""):
        w = self.svc.world()
        return w.name(mac) if mac in w.devices else ip or mac or "un dispositivo sconosciuto"

    def report(self, kind, mac, text, extra="", ip=""):
        """Lo scrive nella pagina e avvisa. Un nuovo avviso per la stessa cosa solo dopo una settimana di silenzio."""
        key, now = f"{kind}:{mac or ip}" + (f":{extra}" if extra else ""), time.time()
        with self.lock:
            if not self.on() or key in self.trusted(): return False
            all_ = self.found()
            old = all_.get(key)
            all_[key] = {"kind": kind, "mac": mac, "ip": ip, "text": text, "first": old["first"] if old else now, "last": now, "n": (old["n"] if old else 0) + 1}
            self.store.set_meta("impostor_found", dict(sorted(all_.items(), key=lambda x: -x[1]["last"])[:50]))
        if old and now - old["last"] < WEEK or f"impostor-{key}" in self.svc.house.settings()["mute"]: return False
        self.svc.alarm(KINDS[kind], mac if mac in self.svc.world().devices else None, text, page="impostors", mute=f"impostor-{key}")
        return True

    # --- giudizi
    def macs(self): return set(self.own.values())

    def hear(self, r):
        now, k, mac, ip = time.time(), r.get("k"), str(r.get("mac") or "")[:17].lower(), clean(r.get("ip"), 45)
        if k == "alive": self.pulse, self.v6 = now, r.get("v6") is True; return
        if k == "asked": self.asked = now; return
        if k == "name":
            mac = mac if MAC.match(mac) else next((d["mac"] for i, d in self.svc.by_ip.items() if i == ip), "")
            return self.report("names", mac, f"{self.name(mac, ip)} risponde a nomi di computer che non esistono, via {', '.join(clean(h, 10) for h in r['how'][:3])}. È così che si rubano le password di Windows", ip=ip)
        if not MAC.match(mac) or not self.own: return  # senza gli indirizzi veri di OPNsense non si giudica
        if k == "arp": return self.claim(ip, mac, now)
        if mac in self.macs(): return
        if k == "ra":
            if r.get("life") or r.get("managed") or r.get("dns"):  # gli hub di Matter e Thread si annunciano senza offrirsi come router: sono normali
                self.report("ipv6", mac, f"{self.name(mac, ip)} si presenta come router IPv6. Può leggere e deviare il traffico di chi lo ascolta", ip=ip)
        elif k == "dhcp6": self.report("ipv6", mac, f"{self.name(mac, ip)} distribuisce impostazioni IPv6 al posto di OPNsense. Può deviare il traffico di chi lo ascolta", ip=ip)
        elif k == "dhcp":
            way = [x for x in map(str, r.get("router") or []) if x not in self.own]
            self.report("dhcp", mac, f"{self.name(mac, ip)} distribuisce indirizzi al posto di OPNsense" + (f", e indica {clean(way[0], 45)} come router" if way else "") + ". Spesso è un vecchio router collegato alla rete", ip=ip)

    def claim(self, ip, mac, now):
        """Qualcuno dice «questo indirizzo e' mio»."""
        if mac.startswith(SHARED) or mac in self.macs(): return
        if ip in self.own: return self.report("router", mac, f"{self.name(mac)} dice di avere l'indirizzo di OPNsense, {ip}. Può leggere e deviare il traffico della casa", ip=ip)
        a = ipaddress.ip_address(ip)
        if not a.is_private or a.is_link_local: return
        past = [x for x in self.who.get(ip, []) if x[0] > now - FLIP]
        if not past or past[-1][1] != mac: past.append([now, mac])
        else: past[-1][0] = now
        self.who[ip] = past[-8:]
        if len(self.who) > 5000: self.who.clear()
        # serve un vero tira e molla (A, B, A, B): un indirizzo passato di mano una volta sola e' normale
        if len(past) < 4 or len({m for _, m in past[-4:]}) != 2 or self._apple(past[-1][1], past[-2][1]): return
        x, y = sorted((past[-1][1], past[-2][1]))
        self.report("twin", x, f"{self.name(x)} e {self.name(y)} usano lo stesso indirizzo, {ip}. Di solito uno dei due ha un indirizzo scritto a mano", y, ip)

    def _apple(self, *macs):
        """Apple TV e HomePod rispondono al posto dei Mac che dormono: e' voluto."""
        w = self.svc.world()
        return all("apple" in str((w.devices.get(m) or {}).get("vendor") or "").lower() for m in macs)

    def table(self, rows, now=None):
        """La tabella ARP di OPNsense, a ogni lettura: chi si prende gli indirizzi degli altri si mette tra loro e il router."""
        now, new = now or time.time(), {str(r["ip"]): str(r["mac"] or "").lower() for r in rows if r.get("ip") and MAC.match(str(r["mac"] or "").lower())}
        if not self.on(): self.last = {}; return
        for ip, m in new.items():
            old = self.last.get(ip)
            if old and old != m and m not in self.macs() and not self._apple(old, m): self.taken[m].append((now, ip))
        self.last = {**self.last, **new} if len(self.last) < 5000 else new
        for m, xs in list(self.taken.items()):
            self.taken[m] = xs = [x for x in xs if x[0] > now - TAKE]
            if not xs: del self.taken[m]
            elif len(got := {ip for _, ip in xs}) >= 3: self.report("middle", m, f"{self.name(m)} si è preso gli indirizzi di {len(got)} altri dispositivi in pochi minuti. Può mettersi tra loro e OPNsense")

    def identity(self, r):
        """Stesso MAC, ma chiede l'indirizzo come un altro sistema. Il primo e' quello che vale."""
        mac, f = str(r["mac"])[:17].lower(), family(r.get("fp"), r.get("vendor"))
        if not f or not self.on(): return
        with self.lock:
            all_ = self.store.meta("impostor_ident") or {}
            was = all_.get(mac)
            if was and f in was: return
            if not was:
                all_[mac] = [f]
                self.store.set_meta("impostor_ident", dict(list(all_.items())[-3000:]))
                return
        self.report("identity", mac, f"{self.name(mac)} si presenta come {f}, prima era {was[0]}. Se non l'hai reinstallato, un altro apparecchio potrebbe usare il suo MAC", f)

    def locks(self):
        """Le chiavi SSH di NAS, server e simili, alle porte trovate dall'ultima scansione della rete."""
        if not shutil.which("ssh-keyscan"): self.key_error = "Nel container manca il client SSH. Installalo con: apt install openssh-client"; return
        self.key_error, free, w = None, set(self.svc.census.settings()["free"]), self.svc.world()
        for r in self.store.rows("SELECT mac, ports FROM census"):
            d = w.devices.get(r["mac"])
            ports = [p["port"] for p in json.loads(r["ports"]) if p["name"] == "SSH"][:3]
            if not d or not d["online"] or not d["ip"] or r["mac"] in free or not ports or (self.svc.trap and r["mac"] == self.svc.trap.mac): continue
            for p in ports:
                if self.svc.stop.is_set(): return
                now = self.keys(d["ip"], p)
                if now: self.key(r["mac"], d["ip"], p, now)

    def key(self, mac, ip, port, now):
        with self.lock:
            all_ = self.store.meta("impostor_keys") or {}
            at = f"{mac} {port}"
            old = all_.get(at)
            if old and not set(old["keys"]) & set(now): changed = True
            else:
                changed = False
                all_[at] = {"ip": ip, "keys": sorted({*(old["keys"] if old else []), *now})[-8:], "new": []}
            if changed: all_[at]["new"] = now
            self.store.set_meta("impostor_keys", all_)
        if changed: self.report("key", mac, f"{self.name(mac)} ha cambiato la chiave SSH con cui si fa riconoscere. È normale solo se l'hai reinstallato: altrimenti non scrivere lì la tua password", str(port), ip)

    def twins(self):
        """Reti Wi-Fi con il tuo nome, trasmesse da un access point non tuo, tra quelle gia' viste da Omada. Non avvia scansioni: scollegherebbero tutti."""
        o = self.svc.omada
        if not o or not o.nets: return
        try: seen = o.ask(o.box.strangers)
        except Exception as e: self.wifi_error = plain(e).rstrip("."); return
        self.wifi_error = None
        for x in seen:
            if x["ssid"] in o.nets and x["seen"] > time.time() - DAY:
                self.report("wifi", x["bssid"], f"Una rete Wi-Fi si chiama «{x['ssid']}» come la tua, ma non viene da un tuo access point" + (", e non ha password" if x["open"] else "") + (f". La vede {x['near']}" if x["near"] else ""), x["ssid"])

    # --- app
    def save(self, b):
        if "on" in b:
            on = b["on"] is True
            self.store.set_meta("impostor_on", on)
            self.on_at, self.pulse = time.time(), 0
            if on: self._touch()
            else:
                self._quiet()
                for k in ("impostor_found", "impostor_ident", "impostor_keys"): self.store.set_meta(k, None)
                self.who, self.last, self.taken = {}, {}, collections.defaultdict(list)
            self.svc.audit("Controllo degli impostori " + ("acceso" if on else "spento"), "app")
        elif b.get("now") is True:
            if not self.on(): raise RuleError("Prima accendi il controllo.")
            self.key_at = self.wifi_at = 0
            self._touch()
        elif "mine" in b or "seen" in b:
            key = str(b.get("mine") or b.get("seen"))
            with self.lock:
                all_ = self.found()
                x = all_.pop(key, None)
                if not x: raise RuleError("Questo avviso non c'è più.")
                self.store.set_meta("impostor_found", all_)
                if "mine" in b:
                    if x["kind"] == "key":  # da adesso vale la chiave nuova; se cambia ancora si avvisa di nuovo
                        k = self.store.meta("impostor_keys") or {}
                        at = f"{x['mac']} {key.rsplit(':', 1)[1]}"
                        if k.get(at, {}).get("new"): k[at] = {**k[at], "keys": k[at]["new"], "new": []}; self.store.set_meta("impostor_keys", k)
                    elif x["kind"] == "identity":
                        i = self.store.meta("impostor_ident") or {}
                        i[x["mac"]] = sorted({*i.get(x["mac"], []), key.rsplit(":", 1)[1]}); self.store.set_meta("impostor_ident", i)
                    else: self.store.set_meta("impostor_mine", {**self.trusted(), key: {"text": x["text"], "ts": time.time()}})
            self.store.write("UPDATE alarms SET handled=1 WHERE mute=?", (f"impostor-{key}",))
            if "mine" in b: self.svc.audit("Riconosciuto come tuo: " + x["text"].split(". ")[0], "app")
        elif "forget" in b: self.store.set_meta("impostor_mine", {k: v for k, v in self.trusted().items() if k != str(b["forget"])})
        else: raise ValueError
        self.wake.set()
        return {"ok": True}

    def _touch(self):
        with open(self.flag, "w"): pass
        os.utime(self.flag)

    def _quiet(self):
        try: os.unlink(self.flag)
        except FileNotFoundError: pass

    def trouble(self):
        """Il motivo per cui l'ascolto non funziona, o None."""
        if not self.on(): return None
        if self.error: return self.error
        if time.time() - max(self.pulse, self.on_at) > 400: return "L'ascolto della rete non risponde. Nel container guarda: journalctl -u ezyopn-ears"

    def view(self):
        o, w = self.svc.omada, self.svc.world()
        k = self.store.meta("impostor_keys") or {}
        return {"on": self.on(), "error": self.trouble(), "asked": self.asked or None, "listening": bool(self.pulse), "v6": self.v6, "keys": len({x.split()[0] for x in k}), "key_error": self.key_error, "scanned": bool(self.store.meta("census_runs")),
                "wifi": None if not o else {"error": self.wifi_error, "nets": len(o.nets)}, "ident": len(self.store.meta("impostor_ident") or {}),
                "found": [{"key": i, **x, "device": x["mac"] if x["mac"] in w.devices else None} for i, x in self.found().items()], "mine": [{"key": i, **x} for i, x in self.trusted().items()]}

    def tick(self):
        now = time.time()
        if now - self.own_at > 600 or not self.own:
            try:
                self.own, self.own_at = self.svc.fw.own_arp(), now
                self.error = None if self.own else "OPNsense non dice quali sono i suoi indirizzi: alcuni controlli restano fermi"
            except OpnError as e: self.error = str(e)
        if now - self.wifi_at > HOUR: self.wifi_at = now; self.twins()
        if now - self.key_at > 6 * HOUR: self.key_at = now; self.locks()

    def slow(self):
        while not self.svc.stop.is_set():
            if self.on():
                try: self.tick()
                except Exception: log.exception("impostori")
            self.wake.wait(60)
            self.wake.clear()

    def run(self):
        if self.on(): self._touch()
        else: self._quiet()
        threading.Thread(target=self.slow, daemon=True, name="impostori-lenti").start()
        try: os.unlink(self.path)
        except FileNotFoundError: pass
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as s:
            s.bind(self.path)
            os.chmod(self.path, 0o600)
            s.settimeout(1)
            while not self.svc.stop.is_set():
                try: r = json.loads(s.recv(4096))
                except (TimeoutError, ValueError): continue
                if not self.on() or not isinstance(r, dict): continue
                try: self.hear(r)
                except (ValueError, KeyError, TypeError): pass
                except Exception: log.exception("ascolto")
