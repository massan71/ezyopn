"""Unisce lease DHCP e tabella ARP in un elenco di dispositivi, uno per MAC."""
import re

MAC = re.compile(r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$")


def clean(s, n=80):
    """I nomi host li sceglie il dispositivo: vanno trattati come testo non fidato."""
    s = "".join(ch for ch in str(s or "") if ch.isprintable()).strip()[:n]
    return "" if s in ("?", "*") else s


def order(ip):
    """Per ordinare gli indirizzi come numeri: .9 prima di .10. Chi non ne ha uno va in fondo."""
    p = str(ip or "").split(".")
    return (0, *map(int, p)) if len(p) == 4 and all(x.isdecimal() for x in p) else (1,)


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
