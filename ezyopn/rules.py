"""Regole semplici: controllo a regole fisse, descrizione e traduzione per OPNsense.

Ogni regola passa da check(), che arrivi dall'app o da Ettore. Nessuna eccezione.
"""
import ipaddress, re, socket
from datetime import timedelta

DAYS = ["lun", "mar", "mer", "gio", "ven", "sab", "dom"]
PORTS = {"all": [], "web": ["80", "443"], "dns": ["53", "853"]}
LOCAL = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16", "224.0.0.0/4",
         "255.255.255.255/32", "fc00::/7", "fe80::/10", "ff00::/8"]
MAC = re.compile(r"([0-9a-f]{2}:){5}[0-9a-f]{2}")
HOST = re.compile(r"(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}")
TIME = re.compile(r"([01]\d|2[0-3]):[0-5]\d")


class RuleError(Exception):
    """Messaggio per l'utente."""


class World:
    """Cio' che serve per giudicare una regola: dispositivi, reti e indirizzi da proteggere."""
    def __init__(self, devices, nets, firewall_ip, my_mac="", my_net="", resolve=None, v6=None, lists=None):
        self.devices = {d["mac"]: d for d in devices}
        self.v6, self.lists = v6 or {}, lists or {}  # elenchi: {chiave: {name, sites, nets, ports}}
        self.nets, self.firewall_ip, self.my_mac, self.my_net = nets, firewall_ip, my_mac, my_net
        self.resolve = resolve or (lambda h: {a[4][0] for a in socket.getaddrinfo(h, None)})

    def name(self, mac):
        d = self.devices[mac]
        return d.get("custom_name") or d.get("name") or d.get("vendor") or d.get("ip") or mac


def _ports(v):
    if v in PORTS: return v
    m = re.fullmatch(r"(\d{1,5})(?:-(\d{1,5}))?", str(v or ""))
    a, b = (int(m[1]), int(m[2] or m[1])) if m else (0, 0)
    if not 1 <= a <= b <= 65535: raise RuleError("Porta non valida: usa un numero, oppure un intervallo come 5000-5010.")
    return str(a) if a == b else f"{a}-{b}"


def _addresses(items, block, w):
    if not isinstance(items, list) or not 1 <= len(items) <= 20: raise RuleError("Indica da 1 a 20 indirizzi.")
    nets, hosts = [], []
    for raw in items:
        s = str(raw).strip().lower().rstrip(".")
        try: net = ipaddress.ip_network(s, strict=False)
        except ValueError: net = None
        if net is not None:
            if net.prefixlen == 0: raise RuleError("Per tutto Internet scegli «Internet», non un indirizzo.")
            nets.append(net)
        elif HOST.fullmatch(s):
            try: found = [ipaddress.ip_network(a.split("%")[0]) for a in w.resolve(s)]
            except (OSError, ValueError): raise RuleError(f"Non trovo il sito «{s}».") from None
            hosts.append(s)
            if block: _spare(found, w)
        else: raise RuleError(f"Indirizzo non valido: «{s[:60]}».")
    if block: _spare(nets, w)
    if hosts and any(n.num_addresses > 1 for n in nets): raise RuleError("Siti e intere reti vanno in regole separate.")
    return [str(n.network_address) if n.num_addresses == 1 else str(n) for n in nets] + hosts


def _spare(nets, w):
    fw = ipaddress.ip_address(w.firewall_ip)
    if any(n.version == fw.version and fw in n for n in nets):
        raise RuleError("Questi indirizzi comprendono OPNsense: bloccarli toglierebbe DNS e gestione.")


def check(spec, w):
    """Restituisce la regola in forma normale, oppure solleva RuleError."""
    try:
        block = {"block": True, "pass": False}[spec["action"]]
        who, what, when = spec["who"], spec["what"], spec.get("when")
        if who["type"] == "devices":
            macs = sorted({str(m).lower() for m in who["macs"]})
            if not 1 <= len(macs) <= 50: raise RuleError("Scegli almeno un dispositivo.")
            if any(m not in w.devices for m in macs): raise RuleError("Uno dei dispositivi non è conosciuto.")
            if any(w.devices[m]["ip"] == w.firewall_ip for m in macs): raise RuleError("OPNsense non può essere il dispositivo di una regola.")
            if block and w.my_mac in macs: raise RuleError("Bloccare il container di EzyOpn ti farebbe perdere il controllo.")
            if block and (s := [w.name(m) for m in macs if w.devices[m].get("safe")]): raise RuleError(f"{s[0]} è intoccabile: toglilo dalla regola, o spegni «Intoccabile» nella sua pagina.")
            who = {"type": "devices", "macs": macs}
        elif who["type"] == "network":
            if who["net"] not in w.nets: raise RuleError("Rete non trovata.")
            who = {"type": "network", "net": who["net"]}
        else: raise RuleError("Scegli a chi si applica la regola.")
        if what["type"] == "internet": what = {"type": "internet"}
        elif what["type"] == "network":
            if what["net"] not in w.nets: raise RuleError("Rete di destinazione non trovata.")
            if who.get("net") == what["net"]: raise RuleError("Il traffico dentro la stessa rete non passa da OPNsense: scegli un'altra rete.")
            if block and who["type"] == "devices" and {w.devices[m].get("interface") for m in who["macs"]} == {w.nets[what["net"]]}:
                raise RuleError("Questi dispositivi sono già in quella rete: il loro traffico interno non passa da OPNsense.")
            what = {"type": "network", "net": what["net"]}
        elif what["type"] == "address": what = {"type": "address", "list": _addresses(what["list"], block, w)}
        elif what["type"] == "list":
            if not block: raise RuleError("Con un elenco si può solo bloccare. Per lasciar passare un sito usa «Consenti» in Siti visitati.")
            if what["list"] not in w.lists: raise RuleError("Elenco non trovato.")
            what, spec = {"type": "list", "list": what["list"]}, {**spec, "ports": "all"}  # le porte le decide l'elenco
        else: raise RuleError("Scegli la destinazione.")
        if when:
            days = sorted({int(d) for d in when["days"]})
            if not days or not set(days) <= set(range(7)): raise RuleError("Scegli almeno un giorno.")
            if not TIME.fullmatch(when["from"]) or not TIME.fullmatch(when["to"]) or when["from"] == when["to"]:
                raise RuleError("Orario non valido.")
            when = {"days": days, "from": when["from"], "to": when["to"]}
        return {"action": "block" if block else "pass", "who": who, "what": what, "ports": _ports(spec.get("ports", "all")), "when": when or None}
    except (KeyError, TypeError, ValueError, AttributeError):
        raise RuleError("Regola incompleta.") from None


def in_window(when, now):
    """L'orario puo' superare la mezzanotte: conta il giorno in cui comincia."""
    if not when: return True
    t = now.strftime("%H:%M")
    if when["from"] < when["to"]: return now.weekday() in when["days"] and when["from"] <= t < when["to"]
    return (now.weekday() in when["days"] and t >= when["from"]) or ((now - timedelta(days=1)).weekday() in when["days"] and t < when["to"])


def sentence(s, w):
    names = [w.name(m) if m in w.devices else m for m in s["who"].get("macs", [])]
    who = f"la rete {w.nets.get(s['who']['net'], s['who']['net'])}" if s["who"]["type"] == "network" else \
        ", ".join(names[:3]) + (f" e altri {len(names) - 3}" if len(names) > 3 else "")
    x = s["what"]
    what = "Internet" if x["type"] == "internet" else f"la rete {w.nets.get(x['net'], x['net'])}" if x["type"] == "network" else f"«{w.lists.get(x['list'], {}).get('name', 'elenco eliminato')}»" if x["type"] == "list" else \
        ", ".join(x["list"][:2]) + (f" e altri {len(x['list']) - 2}" if len(x["list"]) > 2 else "")
    p = {"all": "", "web": " (solo web)", "dns": " (solo DNS)"}.get(s["ports"], f" (porta {s['ports']})")
    d = s["when"]
    if not d: when = ""
    else:
        k = d["days"]
        day = "ogni giorno" if len(k) == 7 else "lun-ven" if k == [0, 1, 2, 3, 4] else "sab e dom" if k == [5, 6] else ", ".join(DAYS[i] for i in k)
        when = f", {day} {d['from']}–{d['to']}"
    return f"{'Blocca' if s['action'] == 'block' else 'Consenti'} {what}{p} per {who}{when}"


def build(s, prefix, wan):
    """Alias e regola da scrivere in OPNsense."""
    aliases, src, x = [], s["who"].get("net"), s["what"]
    if s["who"]["type"] == "devices":
        src = f"{prefix}_src"
        aliases.append((src, "mac", s["who"]["macs"]))
    dst, neg = x.get("net"), "0"
    if x["type"] == "internet": dst, neg = None, "1"  # tutto cio' che non e' locale
    elif x["type"] == "address":
        dst = f"{prefix}_dst"
        aliases.append((dst, "network" if any("/" in a for a in x["list"]) else "host", x["list"]))
    port = ""
    if s["ports"] != "all":
        port = f"{prefix}_port"
        aliases.append((port, "port", PORTS.get(s["ports"]) or [s["ports"].replace("-", ":")]))
    return aliases, {"action": s["action"], "quick": "1", "interfacenot": "1", "interface": wan, "direction": "in", "ipprotocol": "inet46",
                     "protocol": "TCP/UDP" if port else "any", "source_net": src, "source_not": "0", "destination_net": dst,
                     "destination_not": neg, "destination_port": port, "log": "1" if s["action"] == "block" else "0"}


def effects(s, w):
    out = []
    n = len(s["who"].get("macs", []))
    if n: out.append(f"Un elenco con {n} dispositiv{'o' if n == 1 else 'i'}, riconosciut{'o' if n == 1 else 'i'} dal MAC")
    if s["what"]["type"] == "address": out.append("Un elenco con " + ", ".join(s["what"]["list"][:4]))
    if s["what"]["type"] == "list":
        x = w.lists.get(s["what"]["list"], {})
        if x.get("sites"): out.append("Un filtro DNS solo per chi hai scelto: vale per i siti e i loro sottodomini, e cambia entro un paio di minuti")
        if x.get("nets"): out.append(f"Una regola che ferma {len(x['nets'])} indirizz{'o' if len(x['nets']) == 1 else 'i'}" + (", porte " + ", ".join(x["ports"]) if x.get("ports") else ""))
        if s["when"]: out.append("EzyOpn accende e spegne il blocco agli orari scelti")
        if x.get("sites"): out.append("Chi usa un DNS diverso da OPNsense lo aggira: blocca anche «Aggiramento»")
        return out
    if s["ports"] != "all": out.append("Porte " + ", ".join(PORTS.get(s["ports"]) or [s["ports"]]) + ", TCP e UDP")
    out.append(("Una regola di blocco" if s["action"] == "block" else "Una regola che consente") + ", valutata prima di quelle delle singole reti")
    if s["when"]: out.append("EzyOpn la accende e la spegne agli orari scelti")
    if any(re.search("[a-z]", a) and ":" not in a for a in s["what"].get("list", [])):
        out.append("I siti con molti indirizzi, come social e video, possono sfuggire")
    return out
