"""Unisce lease DHCP e tabella ARP in un elenco di dispositivi, uno per MAC."""
import re

MAC = re.compile(r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$")


def clean(s, n=80):
    """I nomi host li sceglie il dispositivo: vanno trattati come testo non fidato."""
    s = "".join(ch for ch in str(s or "") if ch.isprintable()).strip()[:n]
    return "" if s in ("?", "*") else s


def read_names(text):
    """{mac: nome} da un elenco, un dispositivo per riga: MAC e nome in qualsiasi ordine."""
    out = {}
    for line in str(text).splitlines()[:500]:
        if m := re.search(r"(?i)(?<![0-9a-f])[0-9a-f]{2}([:-][0-9a-f]{2}){5}(?![0-9a-f])", line):
            if name := clean((line[:m.start()] + " " + line[m.end():]).strip(" \t,;|=\"'"), 40): out[m[0].lower().replace("-", ":")] = name
    return out


def is_random(mac):
    return bool(int(mac[:2], 16) & 2)


def merge(leases, arp, skip=("WAN",)):
    skip, out, by_ip = {s.lower() for s in skip}, {}, {}

    def put(r, online):
        mac, iface, ip = str(r["mac"] or "").lower(), clean(r["interface"]), clean(r["ip"], 45)
        if not MAC.match(mac) or mac == "ff:ff:ff:ff:ff:ff" or iface.lower() in skip:
            return
        d = out.setdefault(mac, dict(mac=mac, ip="", name="", vendor="", interface="", online=0,
                                     random_mac=int(is_random(mac))))
        if ip and (online or not d["ip"]):
            d["ip"] = ip
        d["name"] = d["name"] or clean(r["name"])
        d["vendor"] = d["vendor"] or clean(r["vendor"])
        d["interface"] = iface or d["interface"]
        d["online"] = max(d["online"], online)
        if ip and (online or ip not in by_ip):
            by_ip[ip] = d

    for l in leases: put(l, 0)
    for a in arp: put(a, 1)
    return list(out.values()), by_ip
