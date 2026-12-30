"""Il nome con cui un dispositivo si presenta: dai suoi annunci DHCP e, se la persona vuole, dall'elenco DHCP di OPNsense.
Il nome scelto nell'app vince sempre. I nomi li decide il dispositivo: sono testo non fidato, e non provano chi e'."""
import json, logging, os, re, socket, threading, time
from .inventory import MAC, clean
from .opnsense import LEASES, OpnError
from .rules import RuleError

log = logging.getLogger("nomi")
PERMIT = {"kea": "Services: DHCP: Kea(v4)", "dnsmasq": "Services: Dnsmasq DNS/DHCP: Settings"}
EVERY = 300
# nomi di fabbrica che non dicono niente: meglio la marca
VOID = re.compile(r"(localhost|unknown|none|null|undefined|default|host|device|android|linux|openwrt|espressif|lwip\d*|udhcpc?|dhcpcd.*|(wlan|eth|en|wl)\d*"
                  r"|(esp|esp32|esp8266)[-_]?[0-9a-f]*|[0-9a-f]{12}|([0-9a-f]{2}[-_]){5}[0-9a-f]{2}|[\d_-]+|[a-z]+[-_](?=[0-9a-f]*\d)[0-9a-f]{6,})", re.I)


def useful(name):
    """Il nome senza dominio, oppure vuoto se non aiuta nessuno."""
    n = clean(name, 253).split(".")[0].strip()[:40].strip()
    return "" if not re.search(r"[^\W\d_]", n) or VOID.fullmatch(n) else n


# nomi di fabbrica che si riconoscono: (nome, marca o "", come si legge). \\1 e' un pezzo del nome; le ultime quattro cifre distinguono i gemelli
MODEL = {"plus": "Plus ", "pro": "Pro ", "mini": "Mini ", "": ""}
KNOWN = [(re.compile(a, re.I), v, b) for a, v, b in (
    (r"LGwebOSTV", "", "TV LG"), (r"LG_Smart_Laundry.*", "", "Lavatrice LG"), (r"LG_Smart_(Fridge|REF).*", "", "Frigorifero LG"), (r"LG_Smart_Dish.*", "", "Lavastoviglie LG"),
    (r"blink-sync-module", "", "Modulo Blink"), (r"T?C\d{2,3}[A-Z]?", "tp-link", "Telecamera Tapo"), (r"(HS|KP|P)1\d\d[A-Z]?", "tp-link", "Presa TP-Link"), (r"rk\d+_robot.*|roborock.*|roomba.*", "", "Robot aspirapolvere"),
    (r"SM-[LR]\d+\w*", "", "Galaxy Watch"), (r"SM-[TXP]\d+\w*", "", "Tablet Samsung"), (r"SM-[SAFGNM]\d+\w*", "", "Telefono Samsung"),
    (r"ezyopn-(\w+)", "", r"EzyOpn, \1"), (r"omada", "", "Controller Omada"))]


def friendly(name, vendor=""):
    """Un nome di fabbrica come lo direbbe una persona. Cio' che non si riconosce resta com'e'."""
    if m := re.fullmatch(r"shelly(plus|pro|mini|)([a-z0-9]+?)(?:g\d)?-([0-9a-f]{6,12})", name, re.I): return f"Shelly {MODEL[m[1].lower()]}{m[2].upper()} {m[3][-4:].upper()}"
    for rx, v, to in KNOWN:
        if v in vendor.lower() and (m := rx.fullmatch(name)): return m.expand(to)
    return name.replace("-", " ") if re.search(r"-(di|de|of)-|-s-", name) else name


class Names(threading.Thread):
    def __init__(self, svc, folder):
        super().__init__(daemon=True, name="nomi")
        self.svc, self.store, self.path = svc, svc.store, os.path.join(folder, "dhcp.sock")
        self.error, self.at, self.listed = None, 0, {}

    # --- annunci in arrivo dal processo che ascolta
    def hear(self, r):
        mac, name = str(r["mac"])[:17].lower(), useful(r.get("host"))
        if not MAC.match(mac): return
        self.store.set_meta("dhcp_heard", time.time())
        if name:
            if self.store.one("SELECT COUNT(*) n FROM hosts")["n"] > 2000: self.store.write("DELETE FROM hosts WHERE mac NOT IN (SELECT mac FROM devices)")  # MAC inventati a raffica
            self.store.write("INSERT INTO hosts VALUES(?,?,?) ON CONFLICT DO UPDATE SET name=excluded.name, ts=excluded.ts", (mac, name, time.time()))
        if self.svc.finger: self.svc.finger.hear(r)
        self.svc.impostors.identity(r)

    def run(self):
        try: os.unlink(self.path)
        except FileNotFoundError: pass
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as s:
            s.bind(self.path)
            os.chmod(self.path, 0o600)
            s.settimeout(1)
            while not self.svc.stop.is_set():
                try: self.hear(json.loads(s.recv(4096)))
                except TimeoutError: pass
                except (ValueError, KeyError, TypeError): pass
                except Exception: log.exception("annuncio DHCP")

    # --- elenco di OPNsense
    def read(self, kind): return {str(r["mac"] or "").lower(): n for r in self.svc.fw.leases(kind) if (n := useful(r["name"]))}

    def table(self, leases):
        """{mac: nome} dall'elenco DHCP. Un guasto qui non ferma la lettura dei dispositivi: valgono i nomi di prima."""
        if self.svc.fw.dhcp != "none": return {str(r["mac"] or "").lower(): n for r in leases if (n := useful(r["name"]))}
        kind = self.store.meta("names_list")
        if not kind: return {}
        if time.time() - self.at >= EVERY:
            self.at = time.time()
            try: self.listed, self.error = self.read(kind), None
            except OpnError as e:
                if str(e) != self.error: log.warning("elenco DHCP: %s", e)
                self.error = str(e)
        return self.listed

    def apply(self, found, leases):
        """Sceglie il nome di ognuno: elenco DHCP, poi l'annuncio, poi il DNS di OPNsense."""
        listed, said = self.table(leases), {r["mac"]: r["name"] for r in self.store.rows("SELECT mac, name FROM hosts")}
        for d in found:
            m = d["mac"]
            d["name"], d["name_from"] = (listed[m], "list") if m in listed else (said[m], "said") if m in said else (d["name"], "dns") if useful(d["name"]) else ("", "")
            d["called"] = d["name"]
            if d["name_from"] in ("list", "said"): d["name"] = friendly(d["name"], d["vendor"])

    def save(self, b):
        on = b["list"] is True
        if self.svc.fw.dhcp != "none": raise RuleError("La lettura dell'elenco è già decisa nel file di configurazione.")
        if not on:
            self.store.set_meta("names_list", None)
            self.listed, self.error, self.at = {}, None, 0
            self.store.write("UPDATE devices SET name='', name_from='' WHERE name_from='list'")
        else:
            best, denied = (None, {}), []
            for k in LEASES:
                try: t = self.read(k)
                except OpnError as e:
                    if "403" in str(e): denied.append(PERMIT[k])
                    continue
                if len(t) > len(best[1]): best = (k, t)
            if not best[0]:
                raise RuleError("In OPNsense aggiungi all'utente ezyopn il permesso «" + "» (Kea) oppure «".join(denied) + "»" + (" (Dnsmasq)" if len(denied) > 1 else "") + ", poi riprova." if denied
                                else "Nell'elenco DHCP di OPNsense non trovo nomi. Leggo solo Kea e Dnsmasq.")
            self.store.set_meta("names_list", best[0])
            self.listed, self.error, self.at = best[1], None, time.time()
            for d in self.store.rows("SELECT mac, vendor FROM devices"):
                if n := best[1].get(d["mac"]): self.store.write("UPDATE devices SET name=?, called=?, name_from='list' WHERE mac=?", (friendly(n, d["vendor"]), n, d["mac"]))  # subito, senza aspettare la prossima lettura
        self.svc.audit("Nomi dall'elenco DHCP di OPNsense " + ("accesi" if on else "spenti"), "app")
        return {"ok": True}

    def view(self):
        n = self.store.one("SELECT COUNT(*) total, COALESCE(SUM(name_from IN ('list','said')),0) dhcp FROM devices")
        return {**n, "heard": self.store.meta("dhcp_heard"), "fixed": self.svc.fw.dhcp != "none", "list": self.svc.fw.dhcp != "none" or bool(self.store.meta("names_list")), "error": self.error}
