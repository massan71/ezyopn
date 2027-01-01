"""MISP: gli attaccanti della trappola diventano indicatori, un evento al giorno. Gli indirizzi segnalati da MISP si confrontano qui con i collegamenti in corso,
che il firewall lascia passare senza scriverli, e arrivano a Splunk, che li confronta con il registro.

Verso MISP escono solo indirizzi di Internet che hanno attaccato, il giorno, le falle provate e quante password: niente su casa, e niente di scritto da chi attacca.
La chiave e' di un'utenza dedicata, senza poteri di amministratore: la trappola e' esposta, e chi la bucasse non deve trovare MISP aperto.
"""
import hashlib, http.client, ipaddress, json, logging, re, ssl, threading, time, uuid
from datetime import datetime, timezone
from urllib.parse import urlsplit
from . import events
from .apps import PluginError
from .inventory import clean
from .protect import TORRENT, outside
from .rules import RuleError
from .share import CVE, kinds
from .upkeep import MispKeep

log = logging.getLogger("misp")
DAY, EVERY, HOUR, PAGE, MOST, PART = 86400, 600, 3600, 10_000, 200_000, 20_000
TYPES = ("ip-dst", "ip-src", "ip-dst|port", "ip-src|port")


class MispError(Exception):
    def __init__(self, text, code=0):
        super().__init__(text)
        self.code = code


class Misp:
    def __init__(self, url, key, fingerprint):
        u = urlsplit(url)
        self.fp = fingerprint.replace(":", "").strip().lower()
        if u.scheme != "https" or not u.hostname or not re.fullmatch("[0-9a-f]{64}", self.fp): raise ValueError("MISP: servono un indirizzo https e l'impronta SHA-256 del certificato")
        self.url, self.host, self.port, self.key = f"https://{u.netloc}", u.hostname, u.port or 443, key

    def call(self, path, body=None, wait=120):
        c = http.client.HTTPSConnection(self.host, self.port, timeout=10, context=ssl._create_unverified_context())  # l'identita' si verifica con l'impronta, prima di inviare la chiave
        try:
            c.connect()
            c.sock.settimeout(wait)
            if hashlib.sha256(c.sock.getpeercert(True)).hexdigest() != self.fp: raise MispError("il certificato di MISP è cambiato: ripeti ezyopn --enable-misp")
            c.request("GET" if body is None else "POST", path, None if body is None else json.dumps(body), {"Authorization": self.key, "Accept": "application/json", "Content-Type": "application/json", "User-Agent": "EzyOpn"})
            r = c.getresponse()
            data = r.read(60_000_000)
        except (OSError, http.client.HTTPException) as e: raise MispError(f"MISP non risponde: {str(e)[:80]}") from None
        finally: c.close()
        try: x = json.loads(data)
        except ValueError: raise MispError(f"risposta di MISP non leggibile ({r.status})", r.status) from None
        if r.status == 200: return x
        why = clean(json.dumps(x.get("errors") or x.get("message") or "") if isinstance(x, dict) else "", 150)
        raise MispError("la chiave di MISP non è valida" if r.status == 401 or "Authentication failed" in why else f"MISP risponde con errore {r.status}: {why}", r.status)

    def check(self):
        """La versione. Rifiuta una chiave di amministratore: qui non serve."""
        role = self.call("/users/view/me")["Role"]
        if role.get("perm_site_admin"): raise MispError("questa è la chiave di un amministratore: creane una per EzyOpn")
        if not role.get("perm_add"): raise MispError("questa utenza non può aggiungere eventi")
        return clean(self.call("/servers/getVersion")["version"], 20)

    def threats(self, mine):
        """{indirizzo: da quali eventi}. Solo eventi aggiornati da sei mesi a questa parte: gli indirizzi vecchi cambiano padrone."""
        out = {}
        for page in range(1, MOST // PAGE + 1):
            rows = self.call("/attributes/restSearch", {"returnFormat": "json", "type": list(TYPES), "to_ids": 1, "event_timestamp": "180d", "limit": PAGE, "page": page})["response"]["Attribute"]
            for a in rows:
                if a.get("event_uuid") in mine or (a.get("Event") or {}).get("uuid") in mine: continue
                try: ip = str(ipaddress.ip_address(str(a["value"]).split("|")[0]))
                except ValueError: continue  # le reti intere restano fuori
                name = clean((a.get("Event") or {}).get("info"), 80).removesuffix(" feed")
                if outside(ip) == ip and name not in (have := out.setdefault(ip, [])) and len(have) < 3: have.append(name)
            if len(rows) < PAGE: break
        return out


def said(e):
    """La spiegazione accanto a un indirizzo, in inglese come il resto di MISP."""
    return "EzyOpn trap: " + ", ".join(filter(None, ("AI agent" if "ai-agent" in e["kinds"] else "", ("tried " + ", ".join(e["cve"]) if e["cve"] else "looked for flaws") if "exploit" in e["kinds"] else "", f"{e['logins']} passwords tried" if "password-guessing" in e["kinds"] else "")))


class Bridge(threading.Thread):
    def __init__(self, svc, misp):
        super().__init__(daemon=True, name="misp")
        self.svc, self.store, self.misp, self.error, self.splunk_error, self.due = svc, svc.store, misp, None, None, 0
        self.upkeep, self.version = MispKeep(svc.store, self.said), svc.store.meta("misp_version")
        self.list, self.sent, self.bad, self.met = [], True, {}, {}  # bad: {indirizzo: chi lo segnala}; met: chi si e' gia' collegato, e quando

    def root(self):
        if not (s := self.store.meta("misp_root")): self.store.set_meta("misp_root", s := str(uuid.uuid4()))
        return uuid.UUID(s)

    def event(self, day): return str(uuid.uuid5(self.root(), day))

    def gather(self, t):
        """{giorno: {indirizzo: cosa ha fatto}}, gli ultimi due giorni. Stessi criteri della lista nera: chi bussa soltanto, chi studia Internet e chi usa un'esca restano fuori."""
        out, free = {}, set(self.svc.shield.settings()["free"])
        for r in self.store.rows("SELECT ip, first, last, verdict, data FROM trap WHERE inside=0 AND last>? ORDER BY last", (t - 2 * DAY,)):
            if outside(r["ip"]) != r["ip"] or r["ip"] in free or self.svc.known.find(r["ip"]): continue
            x = json.loads(r["data"])
            if not (k := kinds(r["verdict"], x)): continue
            e = out.setdefault(datetime.fromtimestamp(r["last"], timezone.utc).strftime("%Y-%m-%d"), {}).setdefault(r["ip"], {"kinds": [], "cve": [], "logins": 0, "first": r["first"], "last": r["last"]})
            e["kinds"] = sorted({*e["kinds"], *k})
            e["cve"] = sorted({*e["cve"], *(f["cve"] for f in x.get("flaws") or [] if CVE.fullmatch(str(f.get("cve"))))})[:10]
            e["logins"] += int(x.get("logins") or 0)
            e["first"], e["last"] = min(e["first"], r["first"]), max(e["last"], r["last"])
        return out

    def rows(self, day, found):
        """Gli attributi dell'evento di un giorno: {codice: attributo}. I codici sono sempre gli stessi, cosi' ripetere non crea doppioni."""
        base, iso = uuid.UUID(self.event(day)), lambda x: datetime.fromtimestamp(int(x), timezone.utc).isoformat()
        out = {}
        for ip, e in found.items():
            i = str(uuid.uuid5(base, ip))
            out[i] = {"uuid": i, "type": "ip-src", "category": "Network activity", "value": ip, "to_ids": True, "distribution": "5", "comment": said(e), "first_seen": iso(e["first"]), "last_seen": iso(e["last"])}
        for cve in sorted({c for e in found.values() for c in e["cve"]}):
            i = str(uuid.uuid5(base, cve))
            out[i] = {"uuid": i, "type": "vulnerability", "category": "External analysis", "value": cve, "to_ids": False, "distribution": "5", "comment": "Tried against the trap"}
        return out

    def send(self, t=None):
        t = t or time.time()
        sent, done = self.store.meta("misp_sent") or {}, self.store.meta("misp_last") or {}
        try:
            for day, found in self.gather(t).items():
                rows, have = self.rows(day, found), sent.setdefault(day, {})
                new = {i: a for i, a in rows.items() if have.get(i) != a["comment"]}
                if not new or have.get("gone"): continue
                if len(have) == 0:
                    try: self.misp.call("/events/view/" + self.event(day))
                    except MispError as e:
                        if e.code != 404: raise
                        self.misp.call("/events/add", {"Event": {"uuid": self.event(day), "info": f"EzyOpn trap, {day}", "date": day, "distribution": "0", "threat_level_id": "3", "analysis": "1", "Attribute": list(new.values())}})
                        have |= {i: a["comment"] for i, a in new.items()}
                        new = {}
                for i, a in new.items():
                    try:
                        if i in have: self.misp.call("/attributes/edit/" + i, {"Attribute": a})
                        else:
                            try: self.misp.call("/attributes/add/" + self.event(day), {"Attribute": a})
                            except MispError as e:
                                if e.code != 403: raise
                                self.misp.call("/attributes/edit/" + i, {"Attribute": a})  # c'era gia': una risposta persa a meta'
                        have[i] = a["comment"]
                    except MispError as e:
                        if e.code != 404: raise
                        have["gone"] = True  # l'evento, o l'indirizzo, lo ha cancellato la persona in MISP: non si rimette
                        break
                done = {"ts": t, "day": day, "n": len(found)}
        finally:
            edge = datetime.fromtimestamp(t - 4 * DAY, timezone.utc).strftime("%Y-%m-%d")
            self.store.set_meta("misp_sent", {d: x for d, x in sent.items() if d >= edge})
            self.store.set_meta("misp_last", done)

    def mine(self, t):
        """I nostri eventi degli ultimi mesi: Splunk ha gia' quelle visite, confrontarle con se stesse non dice nulla."""
        return {self.event(datetime.fromtimestamp(t - d * DAY, timezone.utc).strftime("%Y-%m-%d")) for d in range(-1, 200)}

    def fetch(self, t=None):
        """Gli indirizzi segnalati, senza i servizi usati da tutti."""
        t, same = t or time.time(), {}
        self.list = [[ip, same.setdefault(x := "; ".join(names), x)] for ip, names in sorted(self.misp.threats(self.mine(t)).items()) if not self.svc.known.service(ip)]
        self.bad, self.sent = dict(self.list), False
        self.store.set_meta("misp_threats", {**(self.store.meta("misp_threats") or {}), "n": len(self.list)})

    def pass_on(self, t=None):
        """Da qui a Splunk. Con il registro leggero, o senza registro, non serve."""
        if self.sent or not self.svc.logs or not self.svc.feed or self.svc.feed.level < 4: return
        rows = self.list
        parts = [rows[i:i + PART] for i in range(0, len(rows), PART)] or [[]]
        for i, x in enumerate(parts): self.svc.logs.call("/threats", {"part": i, "last": i == len(parts) - 1, "rows": x})
        self.store.set_meta("misp_threats", {"ts": t or time.time(), "n": len(rows)})
        self.sent = True

    def touch(self, dev, ip, r):
        """Un collegamento in corso, aperto da un dispositivo di casa. Una volta al giorno per dispositivo, indirizzo e porta: avviso e riga nel registro, tra i consentiti."""
        if not (who := self.bad.get(ip)): return
        try: self._touch(dev, ip, r, who)
        except Exception: log.exception("misp")  # la misura del traffico non si ferma per questo

    def _touch(self, dev, ip, r, who):
        P, mac, now, port = self.svc.protect, dev["mac"], time.time(), int(r["dst_port"]) if str(r.get("dst_port")).isdigit() else 0
        key = f"{mac} {ip} {port}"
        if now - self.met.get(key, 0) < DAY or mac in P.settings()["free"] or mac == P.bait(): return
        if not self.met: self.met = self.store.meta("misp_met") or {}  # dopo un riavvio non si ripete
        if now - self.met.get(key, 0) < DAY: return
        self.met = {k: x for k, x in [*self.met.items(), (key, now)][-2000:] if now - x < DAY}
        self.store.set_meta("misp_met", self.met)
        soft = P.torrent(mac, port)
        P.record("other" if soft else "list", mac, ip, "Collegato a un indirizzo segnalato da MISP, non bloccato", f"«{who}»" + (TORRENT if soft else ""), about={"ip": ip}, port=port)
        if self.svc.siem_on and not soft:
            e = {"src": dev["ip"], "sport": int(r["src_port"]) if str(r.get("src_port")).isdigit() else None, "dst": ip, "dport": port, "action": "pass", "proto": clean(r.get("proto"), 10) or "ip", "direction": "in", "interface": clean(r.get("interface"), 30), "tracker": "ezyopn-misp", "rule": "", "ipver": "6" if ":" in ip else "4"}
            self.store.push([events.firewall(e, self.svc.by_ip, self.svc.name)])

    def said(self, text, push=False):
        self.svc.audit(text, "app")
        if push: self.svc.notify.push("health", "Aggiornamenti", text, page="misp")

    def mind(self, t=None):
        """La versione di MISP, e una volta al giorno se ce n'e' una nuova."""
        v = clean(self.misp.call("/servers/getVersion").get("version"), 20)
        if v and v != self.version: self.version = v; self.store.set_meta("misp_version", v)
        self.upkeep.mind(v, t or time.time())

    def save(self, b):
        """Cerca adesso."""
        self.store.set_meta("misp_new_at", 0)
        try: self.mind()
        except MispError as e: raise RuleError(str(e)[:1].upper() + str(e)[1:]) from None
        return self.view()

    def view(self):
        a, b = self.store.meta("misp_last") or {}, self.store.meta("misp_threats") or {}
        return {"linked": True, "keep": self.upkeep.view(self.version), "url": self.misp.url, "error": self.error, "ts": a.get("ts"), "day": a.get("day"), "n": a.get("n", 0),
                "bad": len(self.bad), "splunk": bool(self.svc.logs and self.svc.feed and self.svc.feed.level >= 3), "old": bool(self.svc.feed and self.svc.feed.level == 3), "splunk_error": self.splunk_error, "threats": b.get("n"), "threats_ts": b.get("ts")}

    def run(self):
        self.svc.stop.wait(45)
        while not self.svc.stop.is_set():
            try:
                if self.svc.trap: self.send()
                if time.time() >= self.due:
                    self.fetch()
                    self.due = time.time() + HOUR
                    self.mind()
                try: self.pass_on(); self.splunk_error = None
                except PluginError as e: self.splunk_error = str(e)[:200]
                self.error = None
            except MispError as e:
                if str(e) != self.error: log.warning("%s", e)
                self.error = str(e)[:200]
            except Exception as e: self.error = str(e)[:200]; log.exception("misp")
            self.svc.stop.wait(EVERY)
