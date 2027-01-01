"""Wi-Fi e switch Omada di TP-Link: legge dal controller di casa dove si trova ogni dispositivo e se access point e switch sono accesi. Le poche modifiche possibili sono qui sotto, una funzione ciascuna."""
import hashlib, http.client, json, logging, re, ssl, threading, time
from urllib.parse import urlencode
from .inventory import clean
from .phone import address
from .rules import RuleError
from .wifi import BUSY, VIEWER, WEAK, Wifi

log = logging.getLogger("omada")
PORT, EVERY, REFUSED, BADLY, LIMIT, PAGES, DIARY, TALE, PAST = 8043, 60, 900, 3, 8_000_000, 20, 3, 10, 100
STALE = (-44112, -44113)  # chiave temporanea scaduta o non valida
BANDS = {0: "2,4 GHz", 1: "5 GHz", 2: "5 GHz", 3: "6 GHz"}
RADIOS = {"wp2g": "2,4 GHz", "wp5g": "5 GHz", "wp5g2": "5 GHz (2)", "wp6g": "6 GHz"}
MODES = {0: "802.11a", 1: "802.11b", 2: "802.11g", 3: "Wi-Fi 4", 4: "Wi-Fi 4", 5: "Wi-Fi 5", 6: "Wi-Fi 6", 7: "Wi-Fi 6", 8: "Wi-Fi 7", 9: "Wi-Fi 7"}
TYPES = {"ap": "ap", "switch": "switch", "gateway": "gateway"}


class OmadaError(Exception):
    def __init__(self, text, code=None):
        super().__init__(text)
        self.code = code
class Refused(OmadaError): """Credenziali non accettate: inutile insistere ogni minuto."""


MAC = re.compile(r"(?<![0-9A-Fa-f])(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}(?![0-9A-Fa-f])")


def mac(v):
    m = re.sub(r"[^0-9a-f]", "", str(v or "").lower())
    return ":".join(re.findall("..", m)) if len(m) == 12 else ""


def share(x):
    """Quanto e' occupato un canale. Secondo la versione Omada manda il totale o solo le parti, come numero o come testo."""
    def one(k):
        m = re.fullmatch(r"\s*(\d{1,3})(?:\.\d+)?\s*%?\s*", str(x.get(k) if x.get(k) is not None else ""))
        return int(m[1]) if m and int(m[1]) <= 100 else None
    parts = [v for v in map(one, ("txUtil", "rxUtil", "interUtil")) if v is not None]
    return one("busyUtil") if one("busyUtil") is not None else min(100, sum(parts)) if parts else None


def number(v, lo, hi): return int(v) if isinstance(v, (int, float)) and not isinstance(v, bool) and lo <= v <= hi else None


def state(d):
    """ok, bad, busy (si aggiorna o riavvia), unknown."""
    x = d.get("detailStatus")
    if isinstance(x, int): return "ok" if 14 <= x <= 17 else "busy" if 10 <= x <= 13 or x == 50 else "bad" if x in (0, 1) or 30 <= x <= 41 else "unknown"
    x = d.get("statusCategory", d.get("status"))
    return {0: "bad", 1: "ok", 3: "bad", 4: "bad", 14: "ok", 15: "ok", 16: "ok", 17: "ok"}.get(x, "unknown")


class Controller:
    def __init__(self, host, port, fingerprint, cid="", client="", secret="", site=""):
        self.host, self.port, self.fp, self.cid, self.client, self.secret, self.site = host, port, fingerprint, cid, client, secret, site
        self.token, self.old = "", False
        self.ctx = ssl.create_default_context()  # il certificato e' fatto in casa: vale solo se l'impronta e' quella confermata
        self.ctx.check_hostname, self.ctx.verify_mode = False, ssl.CERT_NONE

    def _send(self, method, path, body=None, headers=None):
        c = http.client.HTTPSConnection(self.host, self.port, timeout=15, context=self.ctx)
        try:
            c.connect()
            if hashlib.sha256(c.sock.getpeercert(binary_form=True)).hexdigest() != self.fp: raise OmadaError("il certificato del controller è cambiato. Se l'hai rinnovato tu, ripeti ezyopn --enable-omada")
            c.request(method, path, None if body is None else json.dumps(body), {"Accept": "application/json", **({} if method == "GET" else {"Content-Type": "application/json"}), **(headers or {})})
            r = c.getresponse()
            raw = r.read(LIMIT + 1)
            if r.status == 401: return {"errorCode": STALE[0], "msg": "accesso negato"}
            if r.status == 403: raise OmadaError("al client manca il permesso", 403)
            if r.status != 200: raise OmadaError(f"il controller ha risposto con l'errore {r.status}", r.status)
            if len(raw) > LIMIT: raise ValueError
            x = json.loads(raw)
            if not isinstance(x, dict): raise ValueError
            return x
        except (OSError, http.client.HTTPException) as e:
            log.debug("omada: %r", e)
            raise OmadaError("il controller non risponde") from None
        except ValueError: raise OmadaError("risposta non valida") from None
        finally: c.close()

    def info(self):
        """Identificativo del controller: si legge senza accesso."""
        r = self._send("GET", "/api/info").get("result") or {}
        if not re.fullmatch(r"[0-9a-zA-Z]{8,64}", str(r.get("omadacId") or "")): raise OmadaError("non sembra un controller Omada")
        self.cid = r["omadacId"]
        return {"version": clean(str(r.get("controllerVer") or ""), 40)}

    def login(self):
        r = self._send("POST", "/openapi/authorize/token?grant_type=client_credentials", {"omadacId": self.cid, "client_id": self.client, "client_secret": self.secret})
        t = (r.get("result") or {}).get("accessToken") if r.get("errorCode") == 0 else None
        if not t or not re.fullmatch(r"[\x21-\x7e]{8,4000}", str(t)): raise Refused("Client ID o Client Secret non accettati")
        self.token = str(t)

    def call(self, method, path, body=None, more=None):
        for again in (True, False):
            if not self.token: self.login()
            r = self._send(method, path, body, {"Authorization": f"AccessToken={self.token}", **(more or {})})
            code = r.get("errorCode")
            if code == 0: return r.get("result")
            if code in STALE:
                self.token = ""
                if again: continue
                raise Refused("il controller non accetta la chiave")
            raise OmadaError(f"Omada: {clean(str(r.get('msg') or ''), 160) or 'errore'} ({code})", code)

    def rows(self, method, path, body=None):
        out = []
        for page in range(1, PAGES + 1):
            q = {"page": page, "pageSize": 200}
            r = self.call(method, path + ("?" + urlencode(q) if body is None else ""), None if body is None else {**q, **body})
            got = r.get("data") if isinstance(r, dict) else None
            if not isinstance(got, list): raise OmadaError("risposta non valida")
            out += [x for x in got if isinstance(x, dict)]
            if len(got) < 200 or len(out) >= (r.get("totalRows") or 0): break
        return out

    def diary(self, start, end, of=None):
        """Gli eventi scritti dal controller, dal piu' recente: [{ts, text, alert}]. Quelli di access point e switch, oppure quelli del dispositivo collegato of. Solo lettura."""
        seen, full, wrong = {}, False, None
        for what in ("alerts", "events"):
            try:
                for page in range(1, (TALE if of else DIARY) + 1):
                    q = {"page": page, "pageSize": 100, "filters.timeStart": int(start * 1000), "filters.timeEnd": int(end * 1000), "filters.module": "Client" if of else "Device"}
                    r = self.call("GET", f"{self.base()}/logs/{what}?" + urlencode(q), more={"api-version": "v2"} if what == "events" else None)
                    got = r.get("data") if isinstance(r, dict) else None
                    if not isinstance(got, list): raise OmadaError("risposta non valida")
                    for x in got:
                        if isinstance(x, dict) and (t := number(x.get("time"), 1, 10**14)) and (said := clean(str(x.get("content") or ""), 400)) and (not of or of in map(mac, MAC.findall(said))): seen.setdefault((t // 1000, said), {"ts": t // 1000, "text": said, "alert": what == "alerts"})  # un avviso sta in tutti e due gli elenchi
                    if len(got) < 100: break
                else: full = True
            except Refused: raise
            except OmadaError as e:  # le versioni vecchie possono avere solo uno dei due
                if wrong: raise
                wrong = e; log.debug("eventi, %s: %s", what, e)
        return sorted(seen.values(), key=lambda x: -x["ts"]), full, wrong is not None

    def base(self, v=1): return f"/openapi/v{v}/{self.cid}/sites/{self.site}"
    def sites(self): return [(str(s.get("siteId")), clean(str(s.get("name") or ""), 60)) for s in self.rows("GET", f"/openapi/v1/{self.cid}/sites") if re.fullmatch(r"[0-9a-zA-Z]{4,64}", str(s.get("siteId") or ""))]

    def devices(self):
        return [{"mac": mac(d.get("mac")), "name": clean(str(d.get("name") or d.get("model") or "Senza nome"), 60), "model": clean(str(d.get("model") or ""), 60), "version": clean(str(d.get("firmwareVersion") or ""), 60), "type": TYPES.get(str(d.get("type") or "").lower(), "other"), "state": state(d), "clients": number(d.get("clientNum"), 0, 100000)}
                for d in self.rows("GET", self.base() + "/devices") if mac(d.get("mac"))]

    def clients(self):
        """{mac: dove si trova}. Le versioni nuove hanno un elenco, le vecchie un altro."""
        r = None
        if not self.old:
            try: r = self.rows("POST", self.base(2) + "/clients", {"scope": 1, "filters": {}})
            except Refused: raise
            except OmadaError as e:
                if e.code is None: raise
        if r is None:
            r = self.rows("GET", self.base() + "/clients")
            self.old = True
        out = {}
        for c in r:
            m = mac(c.get("mac"))
            if not m or c.get("active") is False: continue
            if c.get("wireless"): out[m] = {"wifi": True, "ssid": clean(str(c.get("ssid") or ""), 40), "at": clean(str(c.get("apName") or ""), 60), "node": mac(c.get("apMac")), "rssi": number(c.get("rssi"), -120, -1), "band": BANDS.get(c.get("radioId"), "") if isinstance(c.get("radioId"), int) else "", "channel": number(c.get("channel"), 1, 300)}
            else: out[m] = {"wifi": False, "at": clean(str(c.get("switchName") or c.get("gatewayName") or ""), 60), "node": mac(c.get("switchMac") or c.get("gatewayMac")), "port": number(c.get("port"), 1, 1000)}
        return out

    def link(self, m):
        """Tutto quello che il controller sa adesso del collegamento di un dispositivo, oppure None se non e' collegato."""
        c = self.call("GET", self._at("clients", m))
        if not isinstance(c, dict): raise OmadaError("risposta non valida")
        if c.get("active") is not True: return None
        mbps = lambda k: round(c[k] / 1000, 1) if number(c.get(k), 1, 10**9) else None
        out = {"wifi": bool(c.get("wireless")), "up": number(c.get("uptime"), 0, 10**9), "down": number(c.get("trafficDown"), 0, 10**16), "sent": number(c.get("trafficUp"), 0, 10**16)}
        if not out["wifi"]: return {**out, "at": clean(str(c.get("switchName") or c.get("gatewayName") or ""), 60), "port": number(c.get("port"), 1, 1000)}
        return {**out, "ssid": clean(str(c.get("ssid") or ""), 40), "at": clean(str(c.get("apName") or ""), 60), "node": mac(c.get("apMac")), "band": BANDS.get(number(c.get("radioId"), 0, 3), ""), "channel": number(c.get("channel"), 1, 300), "mode": MODES.get(number(c.get("wifiMode"), 0, 9), ""),
                "rssi": number(c.get("rssi"), -120, -1), "snr": number(c.get("snr"), 0, 120), "rx": mbps("rxRate"), "tx": mbps("txRate"), "saving": c["powerSave"] if isinstance(c.get("powerSave"), bool) else None}

    def past(self, m, since):
        """I collegamenti finiti di un dispositivo, dal piu' recente: [{start, end, ssid, at, why}], e com'e' andata la lettura di ogni elenco. Il motivo lo danno solo le versioni nuove."""
        q, tale, wrong, fine = {"page": 1, "pageSize": PAST}, [], None, False
        for what, path in (("client-history", self._at("clients", m) + "/client-history?" + urlencode({**q, "sorts.end": "desc"})),
                           ("past-connection", self.base() + "/insight/past-connection?" + urlencode({**q, "sorts.lastSeen": "desc", "searchKey": m.upper().replace(":", "-")}))):
            try:
                r = self.call("GET", path); got = r.get("data") if isinstance(r, dict) else None
                if not isinstance(got, list): raise OmadaError("risposta non valida", 0)
            except Refused: raise
            except OmadaError as e:
                if e.code is None: raise
                wrong = e; tale.append({"list": what, "error": str(e)}); continue
            fine, out, n = True, [], {"other": 0, "undated": 0, "old": 0}
            for x in got:
                x = x if isinstance(x, dict) else {}
                # il primo elenco e' gia' di un solo dispositivo: il MAC puo' mancare, ma non essere di un altro
                if mac(x.get("mac")) != m and (x.get("mac") or what != "client-history"): n["other"] += 1; continue
                end = number(x.get("lastSeen"), 1, 10**14)
                if not end: n["undated"] += 1; continue
                if end / 1000 < since: n["old"] += 1; continue
                long = number(x.get("duration"), 0, 10**9)
                out.append({"start": end // 1000 - long if long is not None else None, "end": end // 1000, "ssid": clean(str(x.get("ssid") or ""), 40), "at": clean(str(x.get("deviceName") or ""), 60), "why": clean(str(x.get("reason") or ""), 300)})
            # solo i nomi dei campi, mai i valori
            keys = sorted({k for x in got if isinstance(x, dict) for k in x if re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{0,30}", k)})[:40]
            tale.append({"list": what, "total": number(r.get("totalRows"), 0, 10**9), "got": len(got), **n, "keys": keys})
            if out: return sorted(out, key=lambda x: -x["end"]), tale
        if not fine: raise wrong
        return [], tale

    def keeps(self):
        """Se il controller conserva lo storico dei dispositivi; None se non lo dice."""
        try: r = self.call("GET", self.base().split("/sites/")[0] + "/controller/client/history-enable")
        except OmadaError: return None
        v = r.get("clientsDataEnable") if isinstance(r, dict) else None
        return v if isinstance(v, bool) else None

    def block(self, m, on):
        self.call("POST", f"{self.base()}/clients/{m.upper().replace(':', '-')}/{'block' if on else 'unblock'}")

    def _at(self, kind, m): return f"{self.base()}/{kind}/{m.upper().replace(':', '-')}"
    def reconnect(self, m): self.call("POST", self._at("clients", m) + "/reconnect")
    def reboot(self, m): self.call("POST", self._at("devices", m) + "/reboot")
    def upgrade(self, m): self.call("POST", self._at("devices", m) + "/start-online-upgrade")
    def tune(self): self.call("POST", self.base() + "/cmd/rfPlanning/rrmOptimization", {"optimizationStrategy": 0})

    def tuned(self):
        r = self.call("GET", self.base() + "/rfPlanning/result")
        r = r if isinstance(r, dict) else {}
        return {"status": number(r.get("status"), 0, 9), "before": number(r.get("beforeIndex"), 0, 100), "after": number(r.get("afterIndex"), 0, 100)}

    def firmware(self, m):
        r = self.call("GET", self._at("devices", m) + "/latest-firmware-info")
        r = r if isinstance(r, dict) else {}
        return {"now": clean(str(r.get("curFwVer") or ""), 60), "last": clean(str(r.get("lastFwVer") or ""), 60), "notes": [x for x in (clean(l, 300) for l in str(r.get("fwReleaseLog") or "").splitlines()) if x][:60]}

    def _override(self, m): return f"/openapi/v2/{self.cid}/sites/{self.site}/aps/{m.upper().replace(':', '-')}/override"

    def _ssids(self, m):
        r = self.call("GET", self._override(m))
        rows = r.get("ssidOverrides") if isinstance(r, dict) else None
        if not isinstance(rows, list): raise OmadaError("elenco delle reti non leggibile", 0)
        return [x for x in rows if isinstance(x, dict) and isinstance(x.get("ssidEntryId"), int)]

    def ssids(self, m):
        """Le reti di un access point. special: nome, password o VLAN diversi solo li'."""
        return [{"name": clean(str(x.get("ssidName") or ""), 60), "on": x.get("ssidEnable") is not False, "special": bool(x.get("overrideSsidEnable") or x.get("overrideVlanEnable"))} for x in self._ssids(m)]

    def set_ssid(self, m, name, on):
        """Accende o spegne una rete su un access point, e rilegge. Omada vuole l'elenco intero: se una rete li' ha impostazioni sue, rimandarlo le cancellerebbe."""
        rows = self._ssids(m)
        if any(x.get("overrideSsidEnable") or x.get("overrideVlanEnable") for x in rows): raise OmadaError("questo access point ha nome, password o VLAN diversi dagli altri: accendi e spegni la rete da Omada, altrimenti li perderesti", 0)
        if not any(clean(str(x.get("ssidName") or ""), 60) == name for x in rows): raise OmadaError("la rete non è su questo access point", 0)
        self.call("PATCH", self._override(m), {"ssidOverrides": [{"ssidEntryId": x["ssidEntryId"], "overrideSsidEnable": False, "overrideVlanEnable": False, "ssidEnable": on if clean(str(x.get("ssidName") or ""), 60) == name else x.get("ssidEnable") is not False} for x in rows]})
        if next((x["on"] for x in self.ssids(m) if x["name"] == name), None) is not on: raise OmadaError("Omada ha accettato la richiesta, ma la rete non è cambiata", 0)

    def guests(self):
        """{rete: isolata come rete ospiti?}, se questa versione di Omada lo dice."""
        out, groups = {}, self.call("GET", self.base() + "/wireless-network/wlans")
        for g in groups if isinstance(groups, list) else []:
            if not re.fullmatch(r"[0-9a-zA-Z]{4,64}", str(g.get("wlanId") or "")): continue
            for x in self.rows("GET", f"{self.base()}/wireless-network/wlans/{g['wlanId']}/ssids"):
                if isinstance(x.get("guestNetEnable"), bool): out[clean(str(x.get("name") or ""), 60)] = x["guestNetEnable"]
        return out

    def blocked(self):
        """I dispositivi esclusi, chiunque li abbia esclusi."""
        return {mac(c.get("mac")) for c in self.rows("GET", self.base() + "/insight/clients") if c.get("block") is True} - {""}

    def strangers(self):
        """Le reti Wi-Fi dei vicini gia' viste dagli access point: [{ssid, bssid, open, near, seen}]. Solo lettura dell'ultima scansione."""
        return [{"ssid": clean(str(x.get("ssid") or ""), 60), "bssid": mac(x.get("bssid")), "open": x.get("security") == 0, "near": clean(str(x.get("nearestAp") or ""), 60), "seen": (number(x.get("lastSeen"), 0, 10**14) or 0) / 1000}
                for x in self.rows("GET", self.base() + "/insight/rogueaps") if mac(x.get("bssid"))]

    def radios(self, m):
        """[{band, channel, busy}] di un access point."""
        r = self.call("GET", f"{self.base()}/aps/{m.upper().replace(':', '-')}/radios")
        out = []
        for k, band in RADIOS.items():
            x = r.get(k) if isinstance(r, dict) else None
            if isinstance(x, dict) and str(x.get("actualChannel") or ""): out.append({"band": band, "channel": clean(str(x["actualChannel"]), 20).split("/")[0].strip(), "busy": share(x)})
        return out


def tell(text, name):
    """Gli apparecchi, che Omada scrive come [ap:Nome:MAC], con il nome che hanno in casa. name: {mac: nome}.get"""
    def one(m):
        x = mac(MAC.search(m[0])[0]) if MAC.search(m[0]) else ""
        said = [p for p in MAC.sub("", m[1]).split(":") if p.strip()][1:]
        return "«" + (name(x) or (said[0].strip() if said else "") or "apparecchio") + "»"
    return MAC.sub(lambda m: "«" + (name(mac(m[0])) or "apparecchio") + "»", re.sub(r"\[([^\[\]]{1,160})\]", lambda m: one(m) if ":" in m[1] else m[0], text))


class Omada(threading.Thread, Wifi):
    def __init__(self, box, store, stop, tell, said=None, tz=None):
        super().__init__(daemon=True, name="omada")
        self.box, self.store, self.stop, self.tell = box, store, stop, tell
        self.devices, self.where, self.air, self.bad = [], {}, {}, {}
        self.out, self.lock, self.pause = set(), threading.Lock(), 1  # out: esclusi secondo Omada
        self.error, self.partial, self.at, self.refused, self.turn = None, None, None, False, 0
        self.setup(said, tz)

    def step(self, now=None):
        now = now or time.time()
        try: found = self.box.devices()
        except OmadaError as e:  # il controller spento non dice nulla sugli access point: continuano a lavorare da soli
            if str(e) != self.error: log.warning("omada: %s", e)
            self.error, self.refused, self.where = str(e), isinstance(e, Refused), {}
            self.devices, self.bad = [{**d, "state": "unknown"} for d in self.devices], {}
            return
        self.error, self.refused, self.partial, self.at, self.devices = None, False, None, now, found
        try: self.where = self.box.clients()
        except OmadaError as e: self.where, self.partial = {}, f"Non leggo chi è collegato: {e}"
        else:
            for d in found:
                if d["clients"] is None and d["type"] in ("ap", "switch"): d["clients"] = sum(w["node"] == d["mac"] for w in self.where.values())  # alcune versioni non danno il conteggio
        slow = self.turn % 5 == 0
        if slow:
            air = {}
            for d in found:
                if d["type"] != "ap" or d["state"] != "ok" or self.stop.is_set(): continue
                try: air[d["mac"]] = self.box.radios(d["mac"])
                except OmadaError as e: log.debug("canali di %s: %s", d["mac"], e)
            self.air = air
            with self.lock:
                try:
                    self.out = self.box.blocked()
                    ours = self.store.meta("omada_out") or {}
                    if ours.keys() - self.out: self.store.set_meta("omada_out", {m: t for m, t in ours.items() if m in self.out})  # riammessi a mano in Omada
                except OmadaError as e: log.debug("esclusi: %s", e)
        self.turn += 1
        self.judge(now)
        self.extra_step(now, slow)

    def exclude(self, m, on, safe):
        """Esclude dal Wi-Fi, o riammette, e controlla che Omada l'abbia fatto davvero."""
        with self.lock:
            ours = self.store.meta("omada_out") or {}
            if on:
                if m in ours: return
                if m in safe | {d["mac"] for d in self.devices}: raise RuleError("Escluderlo ti farebbe perdere il controllo della rete.")
                if not self.where.get(m, {}).get("wifi"): raise RuleError("Adesso non è sul Wi-Fi di Omada.")
            elif m not in ours: raise RuleError("Non l'ha escluso EzyOpn: riammettilo da Omada." if m in self.out else "Non è escluso.")
            if on: self.store.set_meta("omada_out", {**ours, m: time.time()})  # prima: se qualcosa si interrompe, resta il modo di riammetterlo
            try: self.box.block(m, on)
            except OmadaError as e:
                if on and e.code is not None: self.store.set_meta("omada_out", ours)
                if e.code in VIEWER: raise RuleError("La chiave di Omada può solo leggere. In Omada, Settings, Platform Integration, Open API, dai all'app di EzyOpn il ruolo Administrator, solo per il sito di casa.") from None
                raise
            sure = False
            for _ in range(4):
                try: self.out, sure = self.box.blocked(), True
                except OmadaError as e: log.info("verifica: %s", e); break
                if (m in self.out) == on: break
                if self.stop.wait(self.pause): break
            if sure and (m in self.out) != on: raise OmadaError("Omada ha accettato la richiesta, ma il dispositivo non risulta " + ("escluso. Riprova tra un minuto" if on else "riammesso. Riprova tra un minuto, o fallo da Omada"))
            if not on: self.store.set_meta("omada_out", {k: t for k, t in ours.items() if k != m})
            else: self.where.pop(m, None)

    def banned(self, m):
        """Quando l'ha escluso EzyOpn; True se l'ha escluso qualcun altro; altrimenti None."""
        return (self.store.meta("omada_out") or {}).get(m) or (True if m in self.out else None)

    def judge(self, now):
        """Avvisa quando un apparecchio manca da tre letture e quando torna. Piu' apparecchi insieme fanno un avviso solo."""
        down, seen = self.store.meta("omada_down") or {}, {d["mac"]: d for d in self.devices}
        gone, back = [], []
        for m, d in seen.items():
            if d["state"] == "bad" and self.grace.get(m, 0) > now: continue  # lo stiamo riavviando noi
            if d["state"] == "bad" and m not in down:
                first, n = self.bad.get(m, (now, 0))
                self.bad[m] = (first, n + 1)
                if n + 1 >= BADLY: down[m] = first; gone.append(d)
            elif d["state"] == "ok":
                self.bad.pop(m, None)
                if m in down: back.append((d, down.pop(m)))
        self.bad = {m: x for m, x in self.bad.items() if m in seen and m not in down}
        self.store.set_meta("omada_down", {m: t for m, t in down.items() if m in seen})
        if gone: self.tell(gone, None)
        for d, since in back: self.tell([d], since)

    def run(self):
        while not self.stop.is_set():
            try: self.step()
            except Exception: log.exception("omada")
            self.stop.wait(REFUSED if self.refused else EVERY)

    def spot(self, m):
        """Dove si trova un dispositivo, oppure None."""
        w = self.where.get(m)
        if not w: return None
        busy = next((r["busy"] for r in self.air.get(w["node"], []) if w.get("channel") and r["channel"] == str(w["channel"])), None)
        return {**w, "weak": bool(w.get("rssi") and w["rssi"] < WEAK), "busy": busy if busy is not None and busy >= BUSY else None}

    def view(self, name=lambda m: m):
        down = self.store.meta("omada_down") or {}
        weak = sorted(((m, w) for m, w in self.where.items() if w.get("rssi") and w["rssi"] < WEAK), key=lambda x: x[1]["rssi"])
        return {"error": self.error, "partial": self.partial, "at": self.at, "devices": [{**d, **({"state": "busy"} if d["state"] == "bad" and self.grace.get(d["mac"], 0) > time.time() else {}), "since": down.get(d["mac"]), "users": [{"mac": m, "name": name(m), "rssi": w.get("rssi")} for m, w in self.where.items() if w["node"] == d["mac"]][:60], "air": self.air.get(d["mac"], []) if d["state"] == "ok" else []} for d in self.devices],
                "weak": [{"mac": m, "name": name(m), "at": w["at"], "rssi": w["rssi"]} for m, w in weak[:20]], "out": [{"mac": m, "name": name(m), "since": t} for m, t in (self.store.meta("omada_out") or {}).items()], "wifi": sum(w["wifi"] for w in self.where.values()), "wired": sum(not w["wifi"] for w in self.where.values()), "crowded": BUSY, **self.extras()}
