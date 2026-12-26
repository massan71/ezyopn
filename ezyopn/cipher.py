"""DNS cifrato: Unbound manda le richieste a un fornitore con DNS over TLS. Prima si prova il fornitore, poi si cambia, e se la casa non risolve piu' si torna indietro."""
import ipaddress, logging, os, socket, ssl, struct, threading, time
from .opnsense import DNS_SETUP, OpnError
from .rules import RuleError
from .sites import NAME

log = logging.getLogger("cipher")
# chiave: (nome, a chi si affida, indirizzi, nome sul certificato). Indirizzi dai siti dei fornitori, dicembre 2026
PROVIDERS = {
    "quad9": ("Quad9", "Fondazione svizzera, ferma i siti pericolosi noti", ["9.9.9.9", "149.112.112.112"], "dns.quad9.net"),
    "dns4eu": ("DNS4EU", "Servizio dell'Unione europea, ferma i siti pericolosi noti", ["86.54.11.1", "86.54.11.201"], "protective.joindns4.eu"),
    "dns4eu-free": ("DNS4EU senza filtri", "Lo stesso servizio, senza blocchi", ["86.54.11.100", "86.54.11.200"], "unfiltered.joindns4.eu"),
    "cloudflare": ("Cloudflare", "Azienda americana, senza filtri", ["1.1.1.1", "1.0.0.1"], "one.one.one.one"),
    "google": ("Google", "Azienda americana, senza filtri", ["8.8.8.8", "8.8.4.4"], "dns.google"),
}
PORT, TRY, EVERY = 853, ("example.com", "wikipedia.org", "debian.org"), 1800


def question(name):
    """Una domanda DNS di tipo A."""
    return os.urandom(2) + struct.pack("!HHHHH", 0x0100, 1, 0, 0, 0) + b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0" + struct.pack("!HH", 1, 1)


def answered(q, a): return len(a) >= 12 and a[:2] == q[:2] and a[2] & 0x80 and not a[3] & 0x0F and struct.unpack("!H", a[6:8])[0] > 0


def probe(ip, name, ctx=None, port=PORT):
    """Millisecondi per una risposta cifrata, con il certificato verificato. Altrimenti OSError."""
    q, t = question(TRY[0]), time.monotonic()
    with socket.create_connection((ip, port), 5) as raw, (ctx or ssl.create_default_context()).wrap_socket(raw, server_hostname=name) as s:
        s.settimeout(5)
        s.sendall(struct.pack("!H", len(q)) + q)
        data = b""
        while len(data) < 2 or len(data) < 2 + struct.unpack("!H", data[:2])[0]:
            if not (b := s.recv(4096)): raise OSError("risposta interrotta")
            data += b
    if not answered(q, data[2:]): raise OSError("non risponde alle richieste")
    return round((time.monotonic() - t) * 1000)


def lookup(server, name, wait=3, port=53):
    """Vero se il DNS di casa risolve un nome."""
    q = question(name)
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(wait)
            s.connect((server, port))
            s.send(q)
            return bool(answered(q, s.recv(2000)))
    except OSError: return False


def _value(x): return next((k for k, v in x.items() if isinstance(v, dict) and str(v.get("selected")) == "1"), "") if isinstance(x, dict) else str(x or "")


def conflict(fw, ours):
    """Impostazioni gia' presenti in OPNsense che farebbero a pugni con le nostre. Unbound non partirebbe, o ne userebbe due insieme."""
    x = fw.get(DNS_SETUP).get("unbound") or {}
    if _value((x.get("forwarding") or {}).get("enabled")) == "1": return "In OPNsense è acceso «Use System Nameservers». Spegnilo in Services, Unbound DNS, Query Forwarding, premi Apply e riprova."
    dots = (x.get("dots") or {}).get("dot") or {}
    if any(_value(d.get("enabled")) == "1" and not _value(d.get("domain")) and k not in ours for k, d in (dots.items() if isinstance(dots, dict) else ())):
        return "In OPNsense c'è già un DNS cifrato o un inoltro creato a mano per tutti i siti. Toglilo in Services, Unbound DNS, poi riprova."


def _nat_off(fw, store, _id, tag):
    if not store.meta("dot_nat"): return
    fw.save(f"/api/firewall/d_nat/del_rule/{_id('nat:dnsall')}", {}, ok=("deleted", "not found"))
    fw.save("/api/firewall/d_nat/apply", {}, ok=None)
    fw.save(f"/api/firewall/alias/del_item/{_id('alias:' + tag + '_dnsfree')}", {}, ok=("deleted", "not found"))
    fw.save("/api/firewall/alias/reconfigure", {}, ok=("ok",))
    store.set_meta("dot_nat", False)


def safesearch(fw, store, on):
    """La ricerca sicura di Unbound. Si ricorda com'era, per rimetterla uguale."""
    g = (fw.get(DNS_SETUP).get("unbound") or {}).get("general") or {}
    was = store.meta("safe_was")
    if "safesearch_providers" in g:
        x = g["safesearch_providers"]
        now = ",".join(k for k, v in x.items() if str(v.get("selected")) == "1") if isinstance(x, dict) else str(x or "")
        key, value = "safesearch_providers", ",".join(dict.fromkeys([*filter(None, now.split(",")), *(list(x) if isinstance(x, dict) else ["google", "youtube", "bing", "duckduckgo"])]))
    elif "safesearch" in g: key, now, value = "safesearch", _value(g["safesearch"]) or "0", "1"  # OPNsense meno recente
    else: raise OpnError("questa versione di OPNsense non ha la ricerca sicura: aggiornala")
    if on and was is None: store.set_meta("safe_was", now)
    if not on: value = "" if was is None else was
    fw.save("/api/unbound/settings/set", {"unbound": {"general": {key: value}}})
    fw.save("/api/unbound/service/reconfigure", {}, ok=("ok",), timeout=120)
    if not on: store.set_meta("safe_was", None)


def turn_off(fw, store, _id, tag):
    """Toglie da OPNsense cio' che abbiamo creato."""
    if store.meta("safe_was") is not None: safesearch(fw, store, False)
    _nat_off(fw, store, _id, tag)
    made = store.meta("dot_made") or []
    for n in made: fw.save(f"/api/unbound/settings/del_dot/{_id(n)}", {}, ok=("deleted", "not found"))
    if made: fw.save("/api/unbound/service/reconfigure", {}, ok=("ok",), timeout=120)
    store.set_meta("dot_made", [])


class Cipher(threading.Thread):
    def __init__(self, svc):
        super().__init__(daemon=True, name="cipher")
        self.svc, self.store, self.fw = svc, svc.store, svc.fw
        self.lock, self.step, self.error, self.ms, self.down = threading.Lock(), "", None, None, None
        self.probe, self.lookup, self.patience = probe, lookup, 45

    def settings(self): return {"on": False, "provider": "quad9", "servers": [], "name": "", "fallback": True, "catch": False, "safe": False, **self.svc.house.settings()["cipher"]}

    @staticmethod
    def server(s): return (s["servers"], s["name"]) if s["provider"] == "own" else PROVIDERS[s["provider"]][2:]

    def save(self, b):
        c, s = self.svc.need(), self.settings()
        if self.step: raise RuleError("Sto già applicando un cambio: aspetta qualche secondo.")
        if "provider" in b:
            s["provider"] = b["provider"]
            if s["provider"] not in (*PROVIDERS, "own"): raise RuleError("Fornitore non valido.")
        if s["provider"] == "own" and ("servers" in b or "name" in b):
            s["name"] = str(b.get("name") or "").strip().lower().rstrip(".")
            if not NAME.fullmatch(s["name"]): raise RuleError("Scrivi il nome del server, come dns.esempio.it. Serve a riconoscerlo dal certificato.")
            try: ips = list(dict.fromkeys(str(ipaddress.IPv4Address(x)) for x in str(b.get("servers") or "").replace(",", " ").split()))
            except ValueError: raise RuleError("Indirizzo non valido: servono uno o due IPv4, come 9.9.9.9.") from None
            if not 1 <= len(ips) <= 4 or not all(ipaddress.ip_address(x).is_global for x in ips): raise RuleError("Servono da uno a quattro indirizzi di Internet.")
            s["servers"] = ips
        if s["provider"] == "own" and not s["servers"]: raise RuleError("Scrivi indirizzo e nome del server.")
        for k in ("on", "fallback", "catch", "safe"):
            if k in b: s[k] = b[k] is True
        if not c.ready: raise RuleError("OPNsense non è ancora pronto: riprova tra poco.")
        self.step, self.error = "Comincio", None
        threading.Thread(target=self._go, args=(s,), daemon=True, name="cipher-go").start()
        return {"ok": True}

    def _go(self, s):
        try:
            with self.lock, self.svc.filters.lock: self.apply(s)
            self.down = None
        except (OpnError, RuleError) as e: self.error = str(e)
        except Exception as e:
            log.exception("DNS cifrato")
            self.error = str(e)
        finally: self.step = ""

    def _id(self, n): return self.svc.control._id(n)

    def _write(self, s):
        """Scrive i server scelti e toglie quelli in piu'."""
        ips, name = self.server(s) if s["on"] else ([], "")
        want, made = [f"dot{i}" for i in range(len(ips))], self.store.meta("dot_made") or []
        self.store.set_meta("dot_made", sorted(set(made) | set(want)))
        for n, ip in zip(want, ips):
            self.fw.save(f"/api/unbound/settings/set_dot/{self._id(n)}", {"dot": {"enabled": "1", "domain": "", "server": ip, "port": str(PORT), "verify": name, "forward_first": str(int(s["fallback"])), "description": "EzyOpn: DNS cifrato"}})
        for n in made:
            if n not in want: self.fw.save(f"/api/unbound/settings/del_dot/{self._id(n)}", {}, ok=("deleted", "not found"))
        if want or made: self.fw.save("/api/unbound/service/reconfigure", {}, ok=("ok",), timeout=120)
        self.store.set_meta("dot_made", want)

    def _answers(self): return any(self.lookup(self.svc.fw_ip, n) for n in TRY)

    def _alive(self):
        """La casa risolve ancora? Unbound impiega qualche secondo a ripartire."""
        end = time.monotonic() + self.patience
        while time.monotonic() < end:
            if self._answers(): return True
            if self.svc.stop.wait(min(1, self.patience / 10)): break
        return False

    def apply(self, s):
        old = self.settings()
        if s["on"] and any(s[k] != old[k] for k in ("on", "provider", "servers", "name", "fallback")):
            if why := conflict(self.fw, {self._id(f"dot{i}") for i in range(4)}): raise RuleError(why)
            self.step = "Provo il fornitore"
            ips, name = self.server(s)
            self.ms = self._best(ips, name)
            if self.ms is None: raise RuleError("Il fornitore non risponde sulla porta 853, o il suo certificato non è valido. Niente è cambiato. Prova un altro fornitore: qualche operatore blocca quella porta.")
        keys = ("on", "provider", "servers", "name", "fallback")
        if any(s[k] != old[k] for k in keys):
            before = self._answers()
            if s["on"] and not old["on"] and not before: raise RuleError("Unbound non risponde a EzyOpn, quindi non potrei accorgermi di un problema. Controlla che in OPNsense Unbound DNS sia acceso e risponda alla rete del container.")
            self.step = "OPNsense riavvia il DNS"
            try:
                self._write(s)
                self.step = "Controllo che la casa navighi"
                if before and not self._alive(): raise OpnError("il DNS di casa non rispondeva più")
            except OpnError as e:
                self.step = "Torno alle impostazioni di prima"
                try: self._write(old)
                except OpnError as x: log.error("DNS cifrato non ripristinato: %s", x)
                raise OpnError(f"Tornato tutto come prima: {e}") from None
            old = {**s, "catch": old["catch"], "safe": old["safe"]}
            self.svc.house.change(cipher=old)
            self.svc.audit("DNS cifrato " + (f"con {self.title(s)}" if s["on"] else "spento"), "app")
        if s["safe"] != old["safe"]:
            self.step = "OPNsense riavvia il DNS"
            before = self._answers()
            safesearch(self.fw, self.store, s["safe"])
            if before and not self._alive():
                safesearch(self.fw, self.store, old["safe"])
                raise OpnError("Tornato tutto come prima: il DNS di casa non rispondeva più")
            old = {**old, "safe": s["safe"]}
            self.svc.house.change(cipher=old)
            self.svc.audit("Ricerca sicura " + ("accesa" if s["safe"] else "spenta"), "app")
        if s["catch"] != old["catch"]:
            self.step = "Aggiorno le regole"
            self.catch(s["catch"])
            self.svc.house.change(cipher=s)
            self.svc.audit("Richieste ad altri DNS " + ("portate a quello di casa" if s["catch"] else "lasciate passare"), "app")

    def catch(self, on):
        """Chi chiede a un DNS di Internet, senza cifratura, riceve la risposta da quello di casa: valgono i filtri e il DNS cifrato."""
        c = self.svc.control
        with c.lock:
            if not on: return _nat_off(self.fw, self.store, self._id, c.tag)
            name = c.tag + "_dnsfree"
            self.store.set_meta("dot_nat", True)
            try:
                c._alias(name, "mac", sorted({self.svc.world().my_mac, c.plug_mac} - {""}) or ["02:00:00:00:00:00"], "possono usare un altro DNS")
                c._reload()
                self.fw.save(f"/api/firewall/d_nat/set_rule/{self._id('nat:dnsall')}", {"rule": {"disabled": "0", "sequence": "2", "interface": ",".join(c.nets()), "ipprotocol": "inet", "protocol": "tcp/udp", "source": {"network": name, "not": "1"},
                             "destination": {"network": c.tag + "_local", "not": "1", "port": "53"}, "target": self.svc.fw_ip, "local-port": "53", "pass": "pass", "natreflection": "disable", "descr": "EzyOpn: DNS di casa per tutti"}})
                self.fw.save("/api/firewall/d_nat/apply", {}, ok=None)
                self.fw.arp()  # OPNsense risponde ancora?
            except OpnError:
                try: _nat_off(self.fw, self.store, self._id, c.tag)
                except OpnError as e: log.error("regola del DNS non ripulita: %s", e)
                raise

    def title(self, s): return s["name"] if s["provider"] == "own" else PROVIDERS[s["provider"]][0]

    def _best(self, ips, name):
        out = []
        for ip in ips:
            try: out.append(self.probe(ip, name))
            except (OSError, ValueError) as e: log.info("DNS cifrato, %s: %s", ip, e)  # ssl.SSLError e' un OSError
        return min(out) if out else None

    def check(self):
        """Il fornitore risponde ancora? Con il ripiego la casa naviga lo stesso, ma senza cifratura: va detto."""
        s = self.settings()
        if not s["on"] or self.step: return
        self.ms = self._best(*self.server(s))
        if self.ms is None and self.svc.line and self.svc.line.view().get("down"): return  # manca Internet, non il fornitore
        was, self.down = self.down, (self.down or time.time()) if self.ms is None else None
        if self.down and was and time.time() - was > EVERY / 2:  # due volte di fila
            self.svc.habits.tell("cipher", None, f"{self.title(s)} non risponde: " + ("le richieste DNS passano senza cifratura" if s["fallback"] else "i siti possono non aprirsi. Cambia fornitore in DNS cifrato"), kind="health")

    def view(self):
        s = self.settings()
        return {**s, "servers": ", ".join(s["servers"]), "providers": [{"key": k, "name": v[0], "about": v[1]} for k, v in PROVIDERS.items()], "title": self.title(s) if s["on"] else "", "step": self.step, "error": self.error, "ms": self.ms, "down": bool(self.down),
                "bypass": "bypass" in self.svc.house.settings()["filters"].get("all", [])}

    def run(self):
        if self.svc.stop.wait(40): return
        while True:
            try: self.check()
            except Exception: log.exception("DNS cifrato")
            if self.svc.stop.wait(EVERY): return
