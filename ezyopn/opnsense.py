"""Client OPNsense: conosce solo questi percorsi. Le scritture servono solo se [control] e' attivo."""
import base64, hashlib, http.client, json, re, ssl
from urllib.parse import urlsplit

ARP = "/api/diagnostics/interface/get_arp?resolve=yes"
LEASES = {"kea": "/api/kea/leases4/search", "dnsmasq": "/api/dnsmasq/leases/search"}
TIME = "/api/diagnostics/system/system_time"
RES = "/api/diagnostics/system/system_resources"
NETS = "/api/firewall/filter/get_interface_list"
RULES = "/api/firewall/filter/search_rule?rowCount=-1&searchPhrase=EzyOpn"
NDP = "/api/diagnostics/interface/get_ndp"
SYSTEM = "/api/diagnostics/system/system_information"
STATS = "/api/firewall/filter_util/rule_stats"
TEMPLATE = "/api/firewall/filter/get_rule"
FORWARDS = "/api/firewall/d_nat/search_rule?rowCount=-1"
OURS = "/api/firewall/alias/search_item?rowCount=-1&searchPhrase=ezyopn_"
IDS, IDS_SETS, IDS_STATUS = "/api/ids/settings/get", "/api/ids/settings/list_rulesets?rowCount=-1", "/api/ids/service/status"
GEO = "/api/firewall/alias/get_geo_i_p"
FILTERS = "/api/unbound/settings/search_dnsbl"
DNS_ON, DNS_LOG, DNS_WHO = "/api/unbound/overview/is_enabled", "/api/unbound/overview/search_queries", "/api/unbound/overview/rolling/1/1"
DNS_HOURS, DNS_ACTIVE, DNS_TOP, DNS_STATE = "/api/unbound/overview/rolling/24", "/api/unbound/overview/rolling/24/1", "/api/unbound/overview/totals/10", "/api/unbound/diagnostics/stats"
CROWD = "/api/firewall/alias/get_alias_u_u_i_d/crowdsec"  # dice solo se esiste: le credenziali che contiene non si leggono
TAIL, TAIL_STATUS = "/api/tailscale/settings/get", "/api/tailscale/status/status"
PORTS, ASSIGNED, PENDING = "/api/interfaces/assignment/get_item", "/api/interfaces/assignment/search_item?rowCount=-1", "/api/interfaces/assignment/pending"
INCOMING = "/api/firewall/filter/search_rule?rowCount=-1&interface="
STATES = "/api/diagnostics/firewall/query_states"
DNS_SETUP = "/api/unbound/settings/get"
SHAPE_PIPES, SHAPE_QUEUES, SHAPE_RULES = (f"/api/trafficshaper/settings/search_{k}?rowCount=-1" for k in ("pipes", "queues", "rules"))
DHCP_RESERVED = {"kea": "/api/kea/dhcpv4/search_reservation?rowCount=-1", "dnsmasq": "/api/dnsmasq/settings/search_host?rowCount=-1"}
DHCP_RANGES = {"kea": "/api/kea/dhcpv4/search_subnet?rowCount=-1", "dnsmasq": "/api/dnsmasq/settings/search_range?rowCount=-1"}
DHCP_RUNS = {"kea": "/api/kea/service/status", "dnsmasq": "/api/dnsmasq/service/status"}
FW_STATUS, FW_RUN, FW_LOG = "/api/core/firmware/status", "/api/core/firmware/running", "/api/core/firmware/upgradestatus"
SNAPS, SNAPS_OK = "/api/core/snapshots/search?rowCount=-1", "/api/core/snapshots/is_supported"
SYSLOG = "/api/syslog/settings/search_destinations?rowCount=-1"
BACKUP = "/api/core/backup/download/this"
ALLOWED = {ARP, TIME, RES, NETS, RULES, NDP, SYSTEM, STATS, TEMPLATE, FORWARDS, FILTERS, GEO, OURS, IDS, IDS_SETS, IDS_STATUS, DNS_ON, DNS_LOG, DNS_WHO, DNS_HOURS, DNS_ACTIVE, DNS_TOP, DNS_STATE, DNS_SETUP, *DHCP_RESERVED.values(), *DHCP_RANGES.values(), *DHCP_RUNS.values(), FW_STATUS, FW_RUN, FW_LOG, SNAPS, SNAPS_OK, SYSLOG, SHAPE_PIPES, SHAPE_QUEUES, SHAPE_RULES, CROWD, TAIL, TAIL_STATUS, PORTS, ASSIGNED, PENDING, *LEASES.values()}
_ID = "[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}"
WRITES = re.compile(f"/api/(firewall/(alias/(set_item|del_item)/{_ID}|alias/reconfigure|filter/(set_rule|del_rule)/{_ID}"
                    f"|filter/toggle_rule/{_ID}/[01]|filter/apply)|diagnostics/firewall/kill_states"
                    f"|unbound/(settings/(set_dnsbl|del_dnsbl|set_dot|del_dot)/{_ID}|settings/set|service/(dnsbl|reconfigure))"
                    f"|interfaces/assignment/(add_item|del_item/opt\\d{{1,3}}|reconfigure)|routing/settings/((set_gateway|del_gateway)/{_ID}|reconfigure)"
                    f"|kea/(dhcpv4/(set|del)_reservation/{_ID}|service/reconfigure)|dnsmasq/(settings/(set|del)_host/{_ID}|service/reconfigure)"
                    r"|core/(firmware/(check|update|changelog/[\d.]{4,12})|snapshots/(add|del/[0-9a-f-]{36}))"
                    f"|trafficshaper/(settings/(set|del)_(pipe|queue|rule)/{_ID}|service/reconfigure)"
                    f"|firewall/d_nat/((set_rule|del_rule)/{_ID}|apply)"
                    f"|syslog/(settings/(?:set|del)_destination/{_ID}|service/reconfigure)"
                    f"|tailscale/(settings/(set|set_subnet/{_ID}|del_subnet/{_ID})|service/reconfigure)"
                    r"|ids/(settings/(set|toggle_ruleset/[\w.,-]+/[01])|service/(update_rules|reconfigure)))")
MAX_BODY = 20_000_000


class OpnError(Exception):
    pass


class Opnsense:
    def __init__(self, url, key, secret, dhcp="none", ca_file="", fingerprint="", timeout=30):
        u = urlsplit(url)
        if u.scheme != "https" or not u.hostname:
            raise ValueError("opnsense.url deve iniziare con https://")
        if dhcp not in ("none", *LEASES):
            raise ValueError("opnsense.dhcp deve essere none, kea o dnsmasq")
        self.host, self.port, self.dhcp, self.timeout = u.hostname, u.port or 443, dhcp, timeout
        self.auth = "Basic " + base64.b64encode(f"{key}:{secret}".encode()).decode()
        self.fp = fingerprint.replace(":", "").strip().lower()
        if self.fp and len(self.fp) != 64:
            raise ValueError("opnsense.fingerprint deve essere uno SHA-256 (64 cifre esadecimali)")
        self.ctx = ssl.create_default_context(cafile=ca_file or None)
        if self.fp:  # l'identita' e' verificata con l'impronta, prima di inviare la chiave
            self.ctx.check_hostname = False
            self.ctx.verify_mode = ssl.CERT_NONE

    def get(self, path):
        if path not in ALLOWED and not re.fullmatch(re.escape(INCOMING) + r"\w{1,32}", path):
            raise OpnError(f"percorso non consentito: {path}")
        return self._send("GET", path)

    def save(self, path, body, ok=("saved",), timeout=None):
        """Scrive e pretende una risposta positiva. ok=None: basta che la chiamata riesca."""
        if not WRITES.fullmatch(path):
            raise OpnError(f"modifica non consentita: {path}")
        r = self._send("POST", path, body or {"ezyopn": "1"}, timeout)
        got = (r.get("result") or r.get("status")) if isinstance(r, dict) else None
        if ok is None and got not in ("failed", "error"): return r
        if not ok or got not in ok:
            why = r.get("validations") if isinstance(r, dict) else None
            step = "/".join(path.split("/")[3:5])
            raise OpnError(f"{step}: " + ("; ".join(f"{k}: {v}" for k, v in why.items()) if isinstance(why, dict) and why else f"modifica rifiutata ({got})"))
        return r

    def config(self):
        """La configurazione di OPNsense, per la copia di sicurezza. Contiene chiavi e password: si cifra subito e non si mostra."""
        x = self._send("GET", BACKUP, timeout=60, raw=True)
        if b"<opnsense" not in x[:4000]: raise OpnError("la configurazione ricevuta non è leggibile")
        return x

    def networks(self):
        r = self.get(NETS)
        try: return {i["value"]: i["label"] for i in r["interfaces"]["items"]}
        except (KeyError, TypeError): raise OpnError("elenco delle reti non leggibile") from None

    def our_rules(self):
        r = self.get(RULES)
        return {x.get("uuid") for x in r.get("rows", [])} if isinstance(r, dict) else set()

    def states(self):
        """I collegamenti in corso, con i byte di andata e ritorno. E' una lettura, anche se OPNsense la vuole in POST."""
        r = self._send("POST", STATES, {"current": 1, "rowCount": 50000})
        if not isinstance(r, dict) or not isinstance(r.get("rows"), list): raise OpnError("collegamenti non leggibili")
        return r["rows"]

    def neighbours(self):
        """Indirizzi IPv6 dei dispositivi: (mac, ip, rete)."""
        r = self.get(NDP)
        return [(str(x.get("mac", "")).lower(), str(x.get("ip", "")).split("%")[0], x.get("intf_description") or x.get("intf") or "") for x in r] if isinstance(r, list) else []

    def gateways(self):
        try: g = self.get(TEMPLATE)["rule"]["gateway"]
        except (KeyError, TypeError): raise OpnError("elenco dei gateway non leggibile") from None
        return {k: str(v.get("value", k)) for k, v in g.items() if k} if isinstance(g, dict) else {}

    def ports(self):
        """Le schede di OPNsense: {dispositivo: descrizione con il MAC}."""
        try: return {k: str(v.get("value", "")) for k, v in self.get(PORTS)["interface"]["if"].items() if k}
        except (KeyError, TypeError, AttributeError): raise OpnError("elenco delle schede non leggibile") from None

    def assignments(self): return self.table(ASSIGNED)

    def assign_pending(self):
        r = self.get(PENDING)
        return not isinstance(r, dict) or r.get("status") != "ok"

    def countries(self):
        """Quanti indirizzi per paese ha OPNsense, e di quando. L'indirizzo di scaricamento contiene la chiave dell'utente: non esce da qui."""
        try: g = self.get(GEO)["alias"]["geoip"]
        except (KeyError, TypeError): raise OpnError("dati dei paesi non leggibili") from None
        return {"count": int(g.get("address_count") or 0), "date": str(g.get("timestamp") or "")[:10], "set": bool(g.get("url"))}

    def ids(self):
        """Impostazioni di Suricata: acceso, modo, interfacce."""
        try: g = self.get(IDS)["ids"]["general"]
        except (KeyError, TypeError): raise OpnError("impostazioni di Suricata non leggibili") from None
        pick = lambda v: ",".join(k for k, x in v.items() if isinstance(x, dict) and str(x.get("selected")) in ("1", "True") and k) if isinstance(v, dict) else str(v or "")
        return {"enabled": str(g.get("enabled")) == "1", "mode": pick(g.get("mode")) or "pcap", "interfaces": pick(g.get("interfaces"))}

    def rulesets(self): return {str(r.get("filename")): str(r.get("enabled")) == "1" for r in self.table(IDS_SETS)}

    def ids_running(self):
        r = self.get(IDS_STATUS)
        return isinstance(r, dict) and r.get("status") == "running"

    def ids_alerts(self, n=300):
        """Gli ultimi avvisi, dal piu' recente. E' una lettura, anche se OPNsense la vuole in POST."""
        r = self._send("POST", "/api/ids/service/query_alerts", {"current": 1, "rowCount": n})
        return r.get("rows") or [] if isinstance(r, dict) else []

    def dns_stats(self):
        r = self.get(DNS_ON)
        return isinstance(r, dict) and str(r.get("enabled")) in ("1", "True")

    def dns_queries(self):
        """Le ultime mille richieste DNS, dalla piu' recente."""
        r = self.get(DNS_LOG)
        return r["rows"] if isinstance(r, dict) and isinstance(r.get("rows"), list) else []

    def dns_clients(self):
        """[(indirizzo, nome)] dei dispositivi che hanno usato il DNS nell'ultima ora."""
        r = self.get(DNS_WHO)
        return {(str(ip), str(x.get("hostname") or "")) for part in (r.values() if isinstance(r, dict) else ()) if isinstance(part, dict) for ip, x in part.items() if isinstance(x, dict)}

    def _dict(self, path):
        r = self.get(path)
        return r if isinstance(r, dict) else {}

    def dns_hours(self): return self._dict(DNS_HOURS)  # {inizio dei dieci minuti: conteggi}
    def dns_active(self): return self._dict(DNS_ACTIVE)  # {inizio dei dieci minuti: {indirizzo: ...}}
    def dns_totals(self): return self._dict(DNS_TOP)

    def dns_speed(self):
        """Secondi che Unbound impiega in media quando deve chiedere fuori."""
        try: return self._dict(DNS_STATE)["data"]["total"]["recursion"]["time"]["avg"]
        except (KeyError, TypeError): return None

    def has_crowdsec(self):
        r = self.get(CROWD)
        return isinstance(r, dict) and bool(r.get("uuid"))

    def tail_settings(self):
        """Impostazioni del plugin Tailscale. La chiave di accesso sta in un'altra pagina, che EzyOpn non legge."""
        try: s = self.get(TAIL)["settings"]
        except (KeyError, TypeError): raise OpnError("impostazioni di Tailscale non leggibili") from None
        nets = (s.get("subnets") or {}).get("subnet4") if isinstance(s.get("subnets"), dict) else None
        return {"on": str(s.get("enabled")) == "1", "dns": str(s.get("acceptDNS") or "0"), "exit": str(s.get("advertiseExitNode")) == "1",
                "nets": {k: str(v.get("subnet")) for k, v in nets.items()} if isinstance(nets, dict) else {}}

    def tail_status(self): return self.get(TAIL_STATUS)

    def rule_stats(self):
        r = self.get(STATS)
        x = r.get("stats") if isinstance(r, dict) else None
        return x if isinstance(x, dict) else {}

    def table(self, path):
        r = self.get(path)
        if not isinstance(r, dict) or not isinstance(r.get("rows"), list): raise OpnError("elenco non leggibile")
        return r["rows"]

    def _send(self, method, path, body=None, timeout=None, raw=False):
        c = http.client.HTTPSConnection(self.host, self.port, timeout=timeout or self.timeout, context=self.ctx)
        try:
            c.connect()
            if self.fp:
                got = hashlib.sha256(c.sock.getpeercert(binary_form=True)).hexdigest()
                if got != self.fp:
                    raise OpnError(f"certificato diverso da quello atteso (impronta {got})")
            head = {"Authorization": self.auth, "Accept": "application/json", **({"Content-Type": "application/json"} if body else {})}
            c.request(method, path, json.dumps(body) if body else None, head)
            r = c.getresponse()
            data = r.read(MAX_BODY)
            if r.status != 200:
                hint = {401: "chiave API non valida", 403: "permesso mancante per l'utente"}.get(r.status, "")
                try:
                    j = json.loads(data)
                    hint = hint or str(j.get("errorMessage") or j.get("message") or "")[:300]
                except (ValueError, AttributeError): pass
                raise OpnError(f"HTTP {r.status} su {path.split('?')[0]} {hint}".strip())
            return data if raw else json.loads(data)
        except (OSError, http.client.HTTPException, ValueError) as e:
            raise OpnError(f"{path}: {e}") from e
        finally:
            c.close()

    def arp(self):
        r = self.get(ARP)
        if not isinstance(r, list):  # mai scambiare una risposta anomala per "nessun dispositivo"
            raise OpnError("tabella ARP non leggibile")
        return [dict(mac=a.get("mac"), ip=a.get("ip"), name=a.get("hostname"), vendor=a.get("manufacturer"),
                     interface=a.get("intf_description") or a.get("intf"))
                for a in r if not a.get("permanent") and not a.get("expired")]

    def own_arp(self):
        """{indirizzo: MAC} di OPNsense stesso, detto da lui: sono le righe permanenti della sua tabella."""
        r = self.get(ARP)
        return {str(a["ip"]): str(a["mac"]).lower() for a in r if a.get("permanent") and a.get("ip") and a.get("mac")} if isinstance(r, list) else {}

    def leases(self, kind=None):
        kind = kind or self.dhcp
        if kind == "none":
            return []
        r = self.get(LEASES[kind])
        rows = r.get("rows") if isinstance(r, dict) else None
        if not isinstance(rows, list):
            raise OpnError("lease DHCP non leggibili")
        return [dict(mac=l.get("hwaddr"), ip=l.get("address"), name=l.get("hostname"), vendor=l.get("mac_info"),
                     interface=l.get("if_descr"))
                for l in rows if kind != "kea" or l.get("state") == 0]

    def status(self):
        t, m = self.get(TIME), (self.get(RES) or {}).get("memory") or {}
        total = float(m.get("total") or 0)
        return {"uptime": t.get("uptime"), "loadavg": t.get("loadavg"),
                "mem_usage": round(100 * float(m.get("used") or 0) / total, 1) if total else None}
