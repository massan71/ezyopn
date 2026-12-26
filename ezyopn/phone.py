"""Linea telefonica: chiede a un FRITZ!Box, con TR-064 e in sola lettura, se i numeri VoIP sono registrati presso l'operatore."""
import hashlib, http.client, ipaddress, logging, re, threading, time, urllib.error, urllib.request
import xml.etree.ElementTree as ET

log = logging.getLogger("phone")
PORT, EVERY, REFUSED, BADLY, LIMIT = 49000, 60, 900, 3, 500_000
SERVICE, PATH = "urn:dslforum-org:service:X_VoIP:1", "/upnp/control/x_voip"
STATES = {"registered": "ok", "connected": "call", "not registered": "bad", "disabled": "off"}  # il resto e' «unknown»


class PhoneError(Exception): pass
class Refused(PhoneError): """Accesso negato: insistere farebbe solo allungare l'attesa imposta dal box."""


def address(v):
    """Solo un IPv4 di casa: nome utente e richieste non devono uscire su Internet."""
    try: ip = ipaddress.IPv4Address(str(v).strip())
    except ValueError: raise PhoneError("scrivi l'indirizzo IP del FRITZ!Box, per esempio 192.168.1.20") from None
    if not any(ip in ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")): raise PhoneError("l'indirizzo deve essere della rete di casa")
    return str(ip)


def tree(text):
    if "<!DOCTYPE" in text or "<!ENTITY" in text: raise PhoneError("risposta non valida")
    try: return ET.fromstring(text)
    except ET.ParseError: raise PhoneError("risposta non valida") from None


def pick(node, name):
    """Il testo del primo elemento con quel nome, qualunque sia il suo spazio dei nomi."""
    return next(((e.text or "").strip() for e in node.iter() if e.tag.rsplit("}", 1)[-1] == name), "")


def masked(number): return "…" + number[-4:] if len(number) > 4 else "…"


class Digest(urllib.request.HTTPDigestAuthHandler):
    """Quello di Python accetta solo password senza accenti."""
    def get_algorithm_impls(self, algorithm):
        make = {"MD5": hashlib.md5, "SHA": hashlib.sha1, "SHA-256": hashlib.sha256}.get(algorithm)
        if not make: raise ValueError("autenticazione non supportata")
        h = lambda x: make(x.encode()).hexdigest()
        return h, lambda secret, data: h(f"{secret}:{data}")


class Fritz:
    def __init__(self, host, user, password, port=PORT):
        self.base = f"http://{host}:{port}"
        keys = urllib.request.HTTPPasswordMgrWithDefaultRealm()
        keys.add_password(None, self.base, user, password)
        # digest: la password non viaggia mai. Nessun proxy: il box e' in casa
        self.web = urllib.request.build_opener(urllib.request.ProxyHandler({}), Digest(keys))

    def call(self, action, **args):
        body = ('<?xml version="1.0" encoding="utf-8"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body>'
                f'<u:{action} xmlns:u="{SERVICE}">' + "".join(f"<{k}>{int(v)}</{k}>" for k, v in args.items()) + f"</u:{action}></s:Body></s:Envelope>")
        q = urllib.request.Request(self.base + PATH, body.encode(), {"Content-Type": 'text/xml; charset="utf-8"', "SOAPAction": f'"{SERVICE}#{action}"'})
        try:
            with self.web.open(q, timeout=10) as r: raw = r.read(LIMIT + 1)
        except urllib.error.HTTPError as e:
            with e: text = e.read(LIMIT).decode("utf-8", "replace")
            m = re.search(r"<errorCode>\s*(\d+)", text)
            code = int(m[1]) if m else 0
            if e.code == 401: raise Refused("nome utente o password non accettati") from None
            if code == 606: raise Refused("all'utente manca il permesso per la telefonia") from None
            if e.code == 404: raise PhoneError("l'accesso per le applicazioni è spento, oppure il box non gestisce la telefonia") from None
            raise PhoneError(f"il FRITZ!Box ha risposto con l'errore {code or e.code}") from None
        except (OSError, http.client.HTTPException, ValueError) as e:
            log.debug("fritz: %r", e)
            raise PhoneError("il FRITZ!Box non risponde") from None
        if len(raw) > LIMIT: raise PhoneError("risposta non valida")
        return tree(raw.decode("utf-8", "replace"))

    def numbers(self):
        """[{number, provider, state}]. L'elenco porta anche nome utente SIP e proxy: qui non si leggono."""
        listed = pick(self.call("X_AVM-DE_GetVoIPAccounts"), "NewX_AVM-DE_VoIPAccountList")
        out = {}
        for a in tree(listed).iter("Account") if listed else ():
            number, i = re.sub(r"[^\d+*#]", "", pick(a, "VoIPNumber"))[:32], pick(a, "VoIPAccountIndex")
            if not number: continue  # posto libero
            # nell'elenco i box veri scrivono lo stato come numero («2»), senza spiegarlo: il testo lo da' solo la domanda sul singolo numero
            said = "" if not i.isdigit() else pick(self.call("X_AVM-DE_GetVoIPStatus", NewVoIPAccountIndex=i), "NewX_AVM-DE_VoIPStatus")
            out[number] = {"number": number, "provider": "".join(c for c in pick(a, "VoIPRegistrar") if c.isprintable())[:80], "state": STATES.get(said.lower(), "unknown")}
        return list(out.values())


class Phone(threading.Thread):
    def __init__(self, box, store, stop, tell, offline=lambda: False):
        super().__init__(daemon=True, name="phone")
        self.box, self.store, self.stop, self.tell, self.offline = box, store, stop, tell, offline
        self.now, self.bad, self.error, self.at, self.refused = [], {}, None, None, False

    def open(self): return {r["number"]: r for r in self.store.rows("SELECT * FROM phone WHERE stop IS NULL")}

    def step(self, now=None):
        now = now or time.time()
        try: found = self.box.numbers()
        except PhoneError as e:  # il box che non risponde non dice nulla sulla linea: i guasti aperti restano aperti
            if str(e) != self.error: log.warning("telefono: %s", e)
            self.error, self.refused, self.now = str(e), isinstance(e, Refused), [{**n, "state": "unknown"} for n in self.now]
            return
        self.error, self.refused, self.at, self.now = None, False, now, found
        down, states = self.open(), {n["number"]: n["state"] for n in found}
        for number, state in states.items():
            if state == "bad":
                if number in down or self.offline(): continue  # senza Internet cade anche il telefono, e quell'avviso c'e' gia'
                first, n = self.bad.get(number, (now, 0))
                self.bad[number] = (first, n + 1)
                if n + 1 >= BADLY:
                    self.store.insert("INSERT INTO phone(number,start) VALUES(?,?)", (number, first))
                    self.tell(number, first, None)
            elif state != "unknown":
                self.bad.pop(number, None)
                if o := down.get(number): self.close(o, now, state in ("ok", "call"))
        self.bad = {k: v for k, v in self.bad.items() if k in states}
        for number, o in down.items():
            if number not in states: self.close(o, now, False)  # tolto dal box

    def close(self, o, now, back):
        self.store.write("UPDATE phone SET stop=? WHERE id=?", (now, o["id"]))
        if back: self.tell(o["number"], o["start"], now)

    def run(self):
        self.store.write("DELETE FROM phone WHERE stop<?", (time.time() - 365 * 86400,))
        while not self.stop.is_set():
            try: self.step()
            except Exception: log.exception("telefono")
            self.stop.wait(REFUSED if self.refused else EVERY)

    def brief(self):
        """ok, bad, wait, off: com'e' il telefono nel suo insieme."""
        s = [n["state"] for n in self.now]
        lost = s.count("bad")
        state = "wait" if self.error or not self.at or "unknown" in s and not lost else "bad" if lost else "ok" if "ok" in s or "call" in s else "off"
        return {"state": state, "error": self.error, "total": len(s), "lost": lost, "off": s.count("off"), "call": "call" in s, "at": self.at}

    def view(self):
        down = self.open()
        return {**self.brief(), "numbers": [{**n, "since": (down.get(n["number"]) or {}).get("start")} for n in self.now], "outages": self.store.rows("SELECT number, start, stop FROM phone ORDER BY id DESC LIMIT 20")}
