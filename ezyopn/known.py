"""Indirizzi noti che non sono attaccanti qualsiasi: servizi usati da mezzo mondo, uscite condivise da molte persone, chi studia Internet.

Gli elenchi sono le «warning list» di MISP (CC0). Si scaricano una volta alla settimana e si consultano qui: nessun indirizzo esce per essere cercato.
"""
import bisect, ipaddress, json, logging, os, threading, time
from . import lookout
from .inventory import plain

log = logging.getLogger("indirizzi noti")
URL = "https://raw.githubusercontent.com/MISP/misp-warninglists/main/lists/%s/list.json"
WEEK, HOUR, MOST = 7 * 86400, 3600, 60_000
# servizi: bloccarli fermerebbe siti e app di casa. Fuori Google, Amazon, Hetzner e gli altri cloud: li' chiunque affitta un server, anche chi attacca
SERVICE = {"cloudflare": "Cloudflare", "akamai": "Akamai", "fastly": "Fastly", "cdn77": "CDN77", "bunny-net": "Bunny.net", "imperva": "Imperva", "sucuri": "Sucuri", "google-gmail-sending-ips": "Gmail", "googlebot": "Google",
           "microsoft-office365-ip": "Microsoft 365", "apple": "Apple", "apple-ipv4": "Apple", "apple-ipv6": "Apple", "wikimedia": "Wikipedia", "telegram-ips": "Telegram", "smtp-receiving-ips": "un servizio di posta", "crl-ip": "un servizio di certificati", "salesforce": "Salesforce"}
SHARED = {"icloud-private-relay": "iCloud Private Relay", "google-vpn": "VPN di Google", "tor-exit-nodes": "rete Tor"}
STUDY = {**{f"{k}-scanning": v for k, v in {"academyforinternetresearch": "Academy for Internet Research", "alphastrike": "Alpha Strike Labs", "bitsight": "BitSight", "censys": "Censys", "cert_pl-artemis": "CERT Polska", "circl-security": "CIRCL", "criminalip": "Criminal IP",
         "crowdstrikefalconsurface": "CrowdStrike", "cybergreen": "CyberGreen", "cyberresilience": "CyberResilience", "cypex": "Cypex", "dataplane": "Dataplane", "deepfield": "Nokia Deepfield", "detectify": "Detectify", "edgewatch": "Edgewatch", "eset": "ESET", "fofa": "FOFA",
         "groupib": "Group-IB", "hadrian": "Hadrian", "hunter": "Hunter", "infrawatch": "Infrawatch", "internetmeasurementresearch": "Internet Measurement Research", "intrinsec": "Intrinsec", "intruder": "Intruder", "ipinfo": "IPinfo", "ipip": "IPIP", "leakix": "LeakIX", "mandiantasm": "Mandiant",
         "netlas": "Netlas", "netscout": "NETSCOUT", "odin": "Cyble ODIN", "onlyscans": "ONLYSCANS", "probethenet": "ProbeTheNet", "quake": "360 Quake", "rapid7": "Rapid7", "recordedfuture": "Recorded Future", "recyber": "Recyber", "shodan": "Shodan", "stretchoid": "Stretchoid", "tenableasm": "Tenable",
         "university": "un'università", "visionheight": "VisionHeight", "xmco": "XMCO", "zoomeye": "ZoomEye"}.items()}, "shadowserver": "Shadowserver", "driftnet": "Driftnet", "modat-scanner": "Modat", "onyphe-scanner": "Onyphe", "internetcleanup-scanner": "Internet Cleanup Foundation"}
RENT = {"linode": ""}  # Akamai possiede Linode, che affitta server a chiunque: si toglie dai servizi
KINDS = (("service", SERVICE), ("study", STUDY), ("shared", SHARED), ("rent", RENT))


def read(raw):
    """Le reti di un elenco. Una rete larghissima, o troppe righe, vogliono dire che l'elenco e' sbagliato."""
    out = []
    for x in json.loads(raw)["list"]:
        try: n = ipaddress.ip_network(str(x).strip(), False)
        except ValueError: continue
        if n.prefixlen < (8 if n.version == 4 else 24): raise ValueError("una rete è troppo larga")
        out.append(n)
    if not out: raise ValueError("è vuoto")
    if len(out) > MOST: raise ValueError("è troppo lungo")
    return [str(n) for v in (4, 6) for n in ipaddress.collapse_addresses(n for n in out if n.version == v)]


class Known(threading.Thread):
    def __init__(self, svc, folder):
        super().__init__(daemon=True, name="indirizzi-noti")
        self.svc, self.path, self.fetch = svc, os.path.join(folder, "noti.json"), lookout.fetch
        self.wake, self.error, self.at, self.index = threading.Event(), None, 0, {}

    def build(self, lists):
        index = {}
        for kind, names in KINDS:
            for v in (4, 6): index[kind, v] = []
            for name, label in names.items():
                for x in lists.get(name) or []:
                    n = ipaddress.ip_network(x)
                    index[kind, n.version].append((int(n[0]), int(n[-1]), label))
        for k, rows in index.items():
            rows.sort()
            top, tops = 0, []
            for r in rows: top = max(top, r[1]); tops.append(top)
            index[k] = ([r[0] for r in rows], rows, tops)
        self.index = index

    def _in(self, kind, a):
        starts, rows, tops = self.index.get((kind, a.version), ([], [], []))
        i = bisect.bisect_right(starts, int(a)) - 1
        while i >= 0 and tops[i] >= int(a):  # le reti possono stare una dentro l'altra
            if rows[i][1] >= int(a): return rows[i][2] or True
            i -= 1
        return None

    def find(self, ip):
        """{"kind", "name"} oppure None."""
        try: a = ipaddress.ip_address(str(ip))
        except ValueError: return None
        for kind in ("service", "study", "shared"):
            if (name := self._in(kind, a)) and not (kind == "service" and self._in("rent", a)): return {"kind": kind, "name": name}
        return None

    def service(self, ip): return x["name"] if (x := self.find(ip)) and x["kind"] == "service" else None

    def within(self, net):
        """Il primo servizio usato da tutti che ha indirizzi dentro questa rete."""
        n = ipaddress.ip_network(net)
        if x := self.service(n[0]): return x
        return next((r[2] for r in self.index.get(("service", n.version), ([], [], []))[1] if r[0] <= int(n[-1]) and r[1] >= int(n[0]) and not self._in("rent", ipaddress.ip_address(max(r[0], int(n[0]))))), None)

    def load(self):
        try:
            with open(self.path, encoding="utf-8") as f: d = json.load(f)
            self.build(d["lists"])
            self.at = d["ts"]
            return d["lists"]
        except FileNotFoundError: return {}
        except (OSError, ValueError, KeyError, TypeError):
            log.warning("elenchi illeggibili: li riscarico")
            return {}

    def download(self):
        """Un elenco che non arriva o non torna lascia al suo posto quello di prima."""
        lists, bad = self.load(), []
        for _, names in KINDS:
            for name in names:
                if self.svc.stop.is_set(): return
                try: lists[name] = read("".join(self.fetch(URL % name)))
                except Exception as e:
                    bad.append(name)
                    log.warning("elenco %s: %s", name, e)
                    last = plain(e).rstrip(".")
        need = [n for n in (*SERVICE, *RENT) if n not in lists]
        if len(bad) > 10 or need: self.error = f"{len(bad)} elenchi su {sum(len(x) for _, x in KINDS)} non scaricati: {last}"
        else: self.error = None
        if "linode" not in lists: lists.pop("akamai", None)  # senza la parte da togliere, meglio non usarlo
        with open(self.path + ".nuovo", "w", encoding="utf-8") as f: json.dump({"ts": time.time() if not self.error else 0, "lists": lists}, f, separators=(",", ":"))
        os.replace(self.path + ".nuovo", self.path)
        self.load()

    def run(self):
        self.load()
        while not self.svc.stop.is_set():
            if time.time() - self.at > WEEK:
                try: self.download()
                except Exception as e:
                    self.error = plain(e).rstrip(".")
                    log.warning("%s", e)
            self.wake.wait(HOUR)
            self.wake.clear()
