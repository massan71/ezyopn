"""Protezione: indirizzi pericolosi, comportamenti sospetti e avvisi di Suricata. Ogni parte si accende da sola."""
import ipaddress, json, logging, re, threading, time, urllib.error, urllib.request
from datetime import datetime
from .opnsense import OpnError
from .rules import RuleError
from .habits import RESOLVERS
from .signs import outside

log = logging.getLogger("protect")
# elenchi pubblici, scaricati da OPNsense: (nome, indirizzi, ogni quanti giorni)
REDPILL, SURE = "https://massan71.github.io/breach-monitor/api/iocs.json", 75
FEEDS = {"rp": ("Red Pill, server di malware e attacchi", [REDPILL], "0.25"), "drop": ("Reti in mano a criminali (Spamhaus)", ["https://www.spamhaus.org/drop/drop.txt", "https://www.spamhaus.org/drop/dropv6.txt"], "0.5"),
         "et": ("Indirizzi ostili noti (Emerging Threats)", ["https://rules.emergingthreats.net/fwrules/emerging-Block-IPs.txt"], "0.5")}
OLD = ("c2",)  # Feodo Tracker, fino alla 0.49: abuse.ch lo dichiara vuoto
NAMES = {**{k: v[0] for k, v in FEEDS.items()}, "crowd": "Segnalato da CrowdSec", "mine": "Bloccato da te", "shield": "Ha attaccato la tua trappola"}
# Red Pill pubblica un JSON: OPNsense ne estrae solo indirizzi con fiducia alta, senza le uscite di Tor. Gli indirizzi di casa si scartano anche se ci finissero per errore
MORE = {"rp": {"type": "urljson", "path_expression": f'.data[] | select((.type=="ip" or .type=="ip:port" or .type=="cidr") and (.confidence // 0) >= {SURE} and (.tor // false | not)) | select(.ioc | test("^(10|127|0|169[.]254|192[.]168|172[.](1[6-9]|2[0-9]|3[01]))[.]") | not) | if .type=="ip:port" then (.ioc | split(":")[0]) else .ioc end'}}
# gruppi di regole utili in casa, senza quelli che segnalano traffico normale
RULESETS = ["emerging-malware.rules", "emerging-mobile_malware.rules", "emerging-exploit.rules", "emerging-exploit_kit.rules", "emerging-attack_response.rules", "emerging-worm.rules",
            "emerging-coinminer.rules", "emerging-phishing.rules", "emerging-scan.rules", "botcc.rules", "compromised.rules", "threatview_CS_c2.rules",
            "abuse.ch.sslblacklist.rules"]
CATS = {"list": "Indirizzi pericolosi", "malware": "Malware", "exploit": "Attacchi", "scan": "Scansioni", "behave": "Comportamenti", "other": "Altri avvisi"}
# porte che un dispositivo di casa non ha motivo di cercare su molti indirizzi
PORTS = {21: "FTP", 22: "SSH", 23: "Telnet", 135: "RPC", 139: "NetBIOS", 445: "condivisione file", 1433: "SQL Server", 2323: "Telnet", 3306: "MySQL", 3389: "desktop remoto", 5432: "PostgreSQL",
         5555: "ADB", 5900: "VNC", 6379: "Redis", 7547: "TR-069", 8291: "Winbox", 37215: "router Huawei", 52869: "UPnP"}
TORRENT = ", probabile scambio BitTorrent"
WINDOW, WIDE, TALL, MAIL = 600, 20, 100, 10


def area(x):
    """Una rete di Internet che si puo' bloccare intera, scritta per bene. Altrimenti niente."""
    try: n = ipaddress.ip_network(str(x).strip(), False)
    except ValueError: return None
    if n.num_addresses == 1 or n.prefixlen < (20 if n.version == 4 else 32) or not n.is_global or n.is_multicast: return None
    return None if any(ipaddress.ip_address(r) in n for r in RESOLVERS) else str(n)


class RedPill:
    """Il contesto: di che minaccia si tratta, quanto e' sicura e chi l'ha segnalata. Il confronto avviene qui: nessun dato della rete esce."""
    def __init__(self): self.ips, self.etag, self.at, self.date, self.error = {}, None, 0, None, None

    @staticmethod
    def read(data):
        out = {}
        for r in data["data"]:
            t, v = str(r.get("type")), str(r.get("ioc"))
            if t not in ("ip", "ip:port") or r.get("tor"): continue
            if t == "ip:port": v = v.split(":")[0]
            try:
                if not ipaddress.ip_address(v).is_global: continue
            except ValueError: continue
            c = int(r.get("confidence") or 0)
            if v not in out or out[v][1] < c: out[v] = ("".join(x for x in str(r.get("malware") or "minaccia") if x.isprintable())[:80], c, str(r.get("source") or "")[:40])
        return out

    def refresh(self):
        if time.time() - self.at < 6 * 3600: return
        self.at = time.time() - 5.5 * 3600  # se non riesce, riprova tra mezz'ora
        q = urllib.request.Request(REDPILL, headers={"User-Agent": "EzyOpn", **({"If-None-Match": self.etag} if self.etag else {})})
        try:
            with urllib.request.urlopen(q, timeout=60) as r:
                d = json.loads(r.read(30_000_000))
                self.ips, self.date, self.etag = self.read(d), str(d.get("generated") or "")[:16], r.headers.get("ETag")
        except urllib.error.HTTPError as e:
            if e.code != 304: raise
        self.at = time.time()

    def about(self, ip):
        x = self.ips.get(ip)
        return x and f"{x[0]}, fiducia {x[1]}, segnalato da {x[2]}"


def classify(sig):
    """(categoria, spiegazione) dalla firma di Suricata."""
    s = sig.upper()
    if m := re.search(r"CVE[-_ ]?(\d{4})[-_ ](\d{3,7})", s): return "exploit", f"Attacco a una falla nota, CVE-{m[1]}-{m[2]}"
    if re.search(r"MALWARE|TROJAN|CNC|\bC2\b|FEODO|SSLBL|SSL BLACKLIST|BOTCC|COINMINER|WORM|COBALT", s): return "malware", "Traffico tipico di un malware"
    if re.search(r"\bSCAN\b", s): return "scan", "Scansione"
    if re.search(r"EXPLOIT|ATTACK_RESPONSE|SHELLCODE", s): return "exploit", "Tentativo di attacco"
    if "PHISH" in s: return "malware", "Pagina di phishing"
    if re.search(r"COMPROMISED|\bDROP\b|DSHIELD|CINS", s): return "list", "Indirizzo pericoloso"
    return "other", "Avviso"


def peer(port):
    """Porte tipiche di chi scambia con BitTorrent. Quelle dei siti e dei server di comando piu' comuni restano fuori."""
    p = int(port) if str(port or "").isdigit() else 0
    return 6881 <= p <= 6999 or p >= 10000


class Guard:
    """Ricorda per dieci minuti chi ha cercato cosa. Riceve i collegamenti in corso e quelli bloccati."""
    def __init__(self): self.seen, self.lock = {}, threading.Lock()

    def see(self, mac, dst, port):
        if not mac or not port: return
        with self.lock:
            if len(self.seen) < 200_000: self.seen[(mac, dst, int(port))] = time.monotonic()

    def suspects(self):
        """[(mac, testo, dettaglio)]"""
        old, wide, tall = time.monotonic() - WINDOW, {}, {}
        with self.lock:
            self.seen = {k: t for k, t in self.seen.items() if t > old}
            for mac, dst, port in self.seen:
                if port in PORTS or port == 25: wide.setdefault((mac, port), set()).add(dst)
                tall.setdefault((mac, dst), set()).add(port)
        out = [(m, "Cerca di spedire posta da solo, come fa lo spam" if p == 25 else f"Prova molti indirizzi sulla porta {p} ({PORTS[p]}), come una scansione", f"{len(d)} indirizzi") for (m, p), d in wide.items() if len(d) >= (MAIL if p == 25 else WIDE)]
        return out + [(m, "Prova molte porte dello stesso indirizzo, come una scansione", f"{len(p)} porte di {d}") for (m, d), p in tall.items() if len(p) >= TALL]


class Protect(threading.Thread):
    def __init__(self, svc):
        super().__init__(daemon=True, name="protect")
        self.svc, self.store, self.fw, self.guard = svc, svc.store, svc.fw, Guard()
        self.redpill = RedPill()
        self.wake, self.busy, self.errors, self.lock = threading.Event(), None, {}, threading.Lock()
        self.step, self.again, self.patience = "", {}, 240  # secondi concessi a Suricata per partire

    def settings(self): return {"lists": False, "crowd": False, "behave": False, "pause": False, "ids": False, "signs": False, "vt": False, "free": [], "blocked": [], **self.svc.house.settings()["protect"]}

    # --- eventi
    def record(self, cat, mac, other, text, detail="", n=1, about=None, mute="", port=0):
        s = self.settings()
        if mac in s["free"]: return
        now = time.time()
        with self.store.lock:
            # un'ondata non deve riempire il disco. La trappola ha un conto suo: chi la attacca non deve far perdere i dettagli di casa
            if self.store.one("SELECT COUNT(*) n FROM threats WHERE hour=? AND (mac=?)=?", (int(now // 3600), self.bait(), int((mac or "") == self.bait())))["n"] > 500: other, detail = "", ""
            self.store.write("INSERT INTO threats VALUES(?,?,?,?,?,?,?,?) ON CONFLICT DO UPDATE SET n=n+excluded.n, ts=excluded.ts", (int(now // 3600), cat, mac or "", text, other or "", detail, n, now))
        if cat == "other" or not mac: return
        if self.store.one("SELECT 1 FROM alarms WHERE kind='threat' AND mac=? AND message LIKE ? ESCAPE '!' AND ts>?", (mac, text.replace("!", "!!").replace("%", "!%").replace("_", "!_") + "%", now - 86400)): return
        if self.store.one("SELECT COUNT(*) n FROM alarms WHERE kind='threat' AND ts>?", (now - 3600,))["n"] >= 10: return
        self.svc.alarm("threat", mac, text + (f": {detail}" if detail else "") + (f", {other}" if other and other not in detail else "") + (f", porta {port}" if other and port else ""), about=about, mute=mute)

    def bait(self): return self.svc.trap.mac if self.svc.trap else "-"  # il MAC della trappola: i suoi eventi stanno nella sua pagina

    def blocked(self, items):
        """Collegamenti fermati dagli elenchi: (mac, destinazione, elenco, porta)."""
        for mac, dst, feed, *port in items:
            soft = feed not in ("mine", "shield") and self.torrent(mac, port and port[0])
            self.record("other" if soft else "list", mac, dst, "Ha cercato un indirizzo pericoloso", (self.redpill.about(dst) or NAMES[feed]) + (TORRENT if soft else ""), port=port[0] if port else 0)

    def torrent(self, mac, port):
        """Vero se la persona ha detto «Bittorrent OK» per questo dispositivo e la porta e' da scambio: si annota senza allarme. I blocchi restano."""
        return peer(port) and bool(self.store.one("SELECT 1 FROM devices WHERE mac=? AND p2p=1", (mac,)))

    def contact(self, mac, dst):
        """Collegamento in corso verso un indirizzo segnalato con fiducia piu' bassa: si annota, senza bloccare ne' allarmare."""
        x = self.redpill.ips.get(dst)
        if x and x[1] < SURE and self.settings()["lists"] and not self.store.one("SELECT 1 FROM threats WHERE hour>=? AND mac=? AND other=?", (int(time.time() // 3600) - 24, mac, dst)):
            self.record("other", mac, dst, "Collegato a un indirizzo sospetto, non bloccato", self.redpill.about(dst))

    def behave(self):
        s, c = self.settings(), self.svc.control
        found = self.guard.suspects()  # anche da spento: libera la memoria
        if not s["behave"]: return
        me = self.svc.world().my_mac if found else ""  # i controlli che lancia EzyOpn somigliano a una scansione
        for mac, text, detail in found:
            if mac == me or mac in s["free"] or self.store.one("SELECT 1 FROM threats WHERE cat='behave' AND mac=? AND text=? AND ts>?", (mac, text, time.time() - WINDOW)): continue
            self.record("behave", mac, "", text, detail)
            if s["pause"] and c and not self.store.one("SELECT 1 FROM holds WHERE mac=?", (mac,)):
                try: c.hold(mac, "pause", 60, "protezione")
                except (RuleError, OpnError) as e: log.warning("pausa di protezione: %s", e)

    # --- Suricata, solo avvisi
    def ids_on(self):
        self.step = "Leggo le impostazioni di Suricata"
        g = self.fw.ids()
        if g["enabled"] and not self.store.meta("ids_made"):  # lo usa gia' la persona: si leggono solo gli avvisi
            self.store.set_meta("ids_made", {"own": True})
            return
        if not self.store.meta("ids_made"): self.store.set_meta("ids_made", {"own": False, "mode": g["mode"], "interfaces": g["interfaces"], "sets": [r for r, on in self.fw.rulesets().items() if r in RULESETS and not on]})
        made = self.store.meta("ids_made")
        if made["own"]: return
        sets = [r for r in RULESETS if r in self.fw.rulesets()]
        if not sets: raise OpnError("OPNsense non elenca le regole di Suricata")
        self.step = f"Scelgo {len(sets)} gruppi di regole"
        self.fw.save(f"/api/ids/settings/toggle_ruleset/{','.join(sets)}/1", {}, ok=("1",))
        nets = ",".join(self.svc.control.nets())  # dal lato di casa si vede quale dispositivo e'
        self.fw.save("/api/ids/settings/set", {"ids": {"general": {"enabled": "1", "mode": "pcap", "interfaces": nets}}})
        self.step = "OPNsense scarica le regole, può servire qualche minuto"
        for i in range(5):  # OPNsense smette di aspettare dopo due minuti, ma lo scaricamento continua: "99" vuol dire ancora in corso
            got = str(self.fw.save("/api/ids/service/update_rules", {}, ok=None, timeout=600).get("status") or "").strip()
            if got and "99" not in got: break
            if self.svc.stop.wait(self.patience / 8): raise OpnError("interrotto")
        log.info("suricata, regole: %s", got or "nessuna risposta")
        self.step = "Avvio Suricata"
        self._restart()
        self.step = "Aspetto che Suricata carichi le regole"
        end = time.monotonic() + self.patience
        while not self.fw.ids_running():  # con molte regole impiega anche un minuto
            if time.monotonic() > end: raise OpnError("Suricata non è partito. In OPNsense guarda Services, Intrusion Detection, Log File" + (f" (regole: {got[:80]})" if got not in ("", "OK") else ""))
            if self.svc.stop.wait(min(5, self.patience / 10)): raise OpnError("interrotto")

    def _restart(self):
        got = str(self.fw.save("/api/ids/service/reconfigure", {}, ok=None, timeout=300).get("status", "")).strip()
        if "error" in got.lower() or got == "failed": raise OpnError(f"Suricata: {got[:150]}")

    def ids_off(self):
        made = self.store.meta("ids_made")
        if not made: return
        if not made["own"]:
            self.fw.save("/api/ids/settings/set", {"ids": {"general": {"enabled": "0", "mode": made["mode"], "interfaces": made["interfaces"] or "wan"}}})
            if made["sets"]: self.fw.save(f"/api/ids/settings/toggle_ruleset/{','.join(made['sets'])}/0", {}, ok=("0",))
            self._restart()
        self.store.set_meta("ids_made", None)

    def alerts(self):
        with self.lock: self._alerts()  # due letture insieme conterebbero doppio

    def _alerts(self):
        """Legge gli avvisi nuovi, dal piu' recente."""
        last, top = self.store.meta("ids_last") or time.time() - 3600, 0
        for r in self.fw.ids_alerts():
            try: t = datetime.strptime(r["timestamp"], "%Y-%m-%dT%H:%M:%S.%f%z").timestamp()
            except (KeyError, ValueError, TypeError): continue
            top = max(top, t)
            if t <= last: break
            src, dst, by = str(r.get("src_ip", "")), str(r.get("dest_ip", "")), self.svc.by_ip
            dev, other = (by[src], dst) if src in by else (by[dst], src) if dst in by else (None, src)
            sig = "".join(c for c in str(r.get("alert", "")) if c.isprintable())[:160]
            cat, text = classify(sig)
            if dev and self.svc.apps and cat != "other" and self.svc.apps.signs.twin(dev["mac"], other, True): continue  # gia' segnalato da ntopng
            ip = outside(other) if "53" not in (str(r.get("dest_port")), str(r.get("src_port"))) else None
            soft = cat == "list" and dev and self.torrent(dev["mac"], r.get("dest_port"))
            self.record("other" if soft else cat, dev and dev["mac"], other, text, sig + (TORRENT if soft else "") + (f" ({x})" if (x := self.redpill.about(other)) else ""), about={"ip": ip} if ip else None, port=r.get("dest_port") if str(r.get("dest_port")).isdigit() else 0)
        if top > last: self.store.set_meta("ids_last", top)

    # --- lavoro in secondo piano: Suricata impiega minuti a scaricare le regole
    def apply(self):
        with self.lock:
            s, c = self.settings(), self.svc.control
            want = {"lists": s["lists"], "crowd": s["crowd"], "ids": s["ids"]}
            have = {"lists": bool(self.store.meta("feeds_made")), "crowd": bool(self.store.meta("crowd_made")), "ids": bool(self.store.meta("ids_ready"))}
            if not want["ids"] and self.store.meta("ids_made"): have["ids"] = True  # acceso solo a meta': va comunque riportato com'era
            for part in want:
                if want[part] == have[part] or time.time() < self.again.get(part, 0): continue
                self.busy = part
                try:
                    if part == "lists": c.feeds(want[part], FEEDS, MORE)
                    elif part == "crowd": c.crowd(want[part])
                    elif want[part]:
                        self.ids_on()
                        self.store.set_meta("ids_last", time.time())
                        self.store.set_meta("ids_ready", True)
                    else:
                        self.ids_off()
                        self.store.set_meta("ids_ready", False)
                    self.errors.pop(part, None)
                except OpnError as e:
                    if str(e) != self.errors.get(part): log.warning("%s: %s", part, e)
                    self.errors[part] = str(e)
                    self.again[part] = time.time() + 1800  # riavviarlo ogni minuto farebbe solo danni
                finally: self.busy, self.step = None, ""

    def retire(self):
        """Toglie da OPNsense gli elenchi che non usiamo piu', una volta sola."""
        if self.store.meta("feeds_old") == list(OLD): return
        try:
            if self.store.meta("feeds_made"): self.svc.control.feeds_drop(OLD)
            self.store.set_meta("feeds_old", list(OLD))
        except OpnError as e: log.warning("elenchi vecchi: %s", e)

    def tick(self):
        c = self.svc.control
        if c and c.ready:
            self.retire()
            self.apply()
        self.behave()
        if self.settings()["lists"] or self.settings()["ids"]:
            try:
                self.redpill.refresh()
                self.redpill.error = None
            except (OSError, ValueError, KeyError, TypeError, AttributeError) as e:
                if str(e) != self.redpill.error: log.warning("Red Pill: %s", e)
                self.redpill.error = str(e)
        if self.settings()["ids"] and self.store.meta("ids_ready"):
            try:
                self.alerts()
                self.errors.pop("alerts", None)
            except OpnError as e: self.errors["alerts"] = str(e)

    def run(self):
        while not self.svc.stop.is_set():
            self.wake.wait(60)
            self.wake.clear()
            if self.svc.stop.is_set(): return
            try: self.tick()
            except Exception: log.exception("protezione")

    def save(self, b):
        self.svc.need()
        s = self.settings()
        if b.get("signs") is True:
            if not self.svc.apps: raise RuleError("Serve il plugin di ntopng: trovi il comando nella pagina App usate.")
            if not s["signs"]: self.store.set_meta("signs_last", None)
        if b.get("vt") is True and not self.svc.rep: raise RuleError("VirusTotal non è collegato. Nel container esegui: ezyopn --enable-virustotal")
        for k in ("lists", "crowd", "behave", "pause", "ids", "signs", "vt"):
            if k in b: s[k] = b[k] is True
        if "free" in b:
            free = sorted({str(m).lower() for m in b["free"]})
            if not set(free) <= {r["mac"] for r in self.store.rows("SELECT mac FROM devices")}: raise RuleError("Uno dei dispositivi non è conosciuto.")
            s["free"] = free
        if b.get("crowd") is True and not self.fw.has_crowdsec(): raise RuleError("In OPNsense non c'è ancora l'alias «crowdsec»: segui i passi qui sotto.")
        self.svc.house.change(protect=s)
        names = {"lists": "indirizzi pericolosi", "crowd": "CrowdSec", "behave": "comportamenti", "pause": "pausa automatica", "ids": "Suricata", "signs": "segnali di ntopng", "vt": "verifica automatica con VirusTotal"}
        self.svc.audit("Protezione: " + (", ".join(names[k] for k in names if s[k]) or "spenta"), "app")
        for k in ("lists", "crowd", "ids"):
            if k in b:
                self.errors.pop(k, None)
                self.again.pop(k, None)
        self.busy = next((k for k in ("lists", "crowd", "ids") if k in b), None)
        self.wake.set()
        if "signs" in b and self.svc.apps: self.svc.apps.wake.set()
        return self.view()

    def block(self, b):
        """Un indirizzo di Internet bloccato a mano per tutta la casa, in entrata e in uscita. Oppure tolto."""
        ip, s, c = str(b["ip"]).strip(), self.settings(), self.svc.need()
        net = "/" in ip
        if net: ip = area(ip) or (ip if b.get("on") is not True else "")
        have = [x for x in s["blocked"] if x["ip"] != ip]
        if b.get("on") is True:
            if net and not ip: raise RuleError("Rete non valida. Si scrive come 203.0.113.0/24: solo reti di Internet, da /20 in giù (/32 per IPv6), senza i DNS pubblici più usati.")
            if not net and outside(ip) != ip: raise RuleError("Si possono bloccare solo indirizzi di Internet, esclusi i DNS pubblici più usati.")
            if net and self.home(ip): raise RuleError("Questa rete contiene indirizzi di casa tua: non si può bloccare.")
            if b.get("sure") is not True and (name := self.svc.known.within(ip) if net else self.svc.known.service(ip)): return {"ask": name}
            if len(have) >= 500: raise RuleError("Al massimo 500 indirizzi: togline qualcuno.")
            have.append({"ip": ip, "ts": time.time()})
        elif len(have) == len(s["blocked"]): return {"ok": True}
        with c.lock:
            c.mine([x["ip"] for x in have], [x["ip"] for x in s["blocked"]], str(b.get("mac") or "") if b.get("on") is True else "")
            self.svc.house.change(protect={**self.settings(), "blocked": have})
        self.svc.audit((("Rete bloccata: " if net else "Indirizzo bloccato: ") if b.get("on") is True else "Rete di nuovo libera: " if net else "Indirizzo di nuovo libero: ") + ip, "app")
        return {"ok": True, "ip": ip}

    def home(self, net):
        """Gli indirizzi pubblici di casa (IPv6, di solito) non devono finire in un blocco."""
        n = ipaddress.ip_network(net)
        for x in [self.svc.fw_ip, *(d["ip"] for d in self.store.rows("SELECT ip FROM devices")), *(i for l in self.svc.v6.values() for i in l)]:
            try:
                if ipaddress.ip_address(str(x).split("%")[0]) in n: return True
            except ValueError: pass
        return False

    def view(self):
        step, n = 6, 28
        last = int(time.time() // 3600) // step
        by, start = {}, (last - n + 1) * step
        for r in self.store.rows("SELECT hour, cat, SUM(n) n FROM threats WHERE hour>=? AND mac<>? GROUP BY hour, cat", (start, self.bait())):
            if 0 <= (i := r["hour"] // step - last + n - 1) < n: by.setdefault(r["cat"], [0] * n)[i] += r["n"]
        made, feeds = self.store.meta("ids_made") or {}, []
        if self.store.meta("feeds_made"):
            try: feeds = [{"name": FEEDS[k][0], "count": v} for k, v in self.svc.control.feed_sizes(FEEDS).items()]
            except OpnError as e: self.errors["feeds"] = str(e)
        crowd = {"set": None, "count": None}
        try:
            crowd["set"] = self.fw.has_crowdsec()
            if self.store.meta("crowd_made"): crowd["count"] = self.svc.control.feed_sizes(["crowd"])["crowd"]
        except OpnError as e: log.debug("CrowdSec: %s", e)
        return {**self.settings(), "virustotal": self.svc.rep and self.svc.rep.view(), "plugin": bool(self.svc.apps), "signs_error": self.svc.apps and (self.svc.apps.signs_error or self.svc.apps.error), "crowdsec": crowd, "busy": self.busy, "errors": self.errors, "cats": CATS, "times": [(start // step + i) * step * 3600 for i in range(n)], "step": step * 3600, "by_cat": by, "feeds": feeds,
                "ids_ready": bool(self.store.meta("ids_ready")), "ids_own": bool(made.get("own")), "redpill": {"count": len(self.redpill.ips), "date": self.redpill.date, "error": self.redpill.error},
                "events": self.store.rows("SELECT t.cat, t.mac, t.text, t.detail, MAX(t.other) other, SUM(t.n) n, MAX(t.ts) ts, d.name, d.custom_name, d.vendor, d.ip FROM threats t LEFT JOIN devices d USING(mac)"
                                          " WHERE t.hour>=? AND t.mac<>? GROUP BY t.cat, t.mac, t.text, t.detail ORDER BY MAX(t.ts) DESC LIMIT 40", (start, self.bait())),
                "trap": self.store.one("SELECT COALESCE(SUM(n),0) n FROM threats WHERE hour>=? AND mac=?", (start, self.bait()))["n"] if self.svc.trap else None}
