"""Interpreta le righe filterlog di OPNsense (syslog BSD e RFC 5424)."""
import ipaddress, re

LINE = re.compile(r"\bfilterlog(?:\[\d+\]:|:|\s+\S+\s+\S+\s+\S+)\s*(\S.*)$")


def leftover(e):
    """Un pacchetto TCP che non apre un collegamento: di solito e' la coda di uno gia' finito, per esempio un telefono che si risveglia."""
    return bool(e.get("flags")) and "S" not in e["flags"]


def parse(raw):
    m = LINE.search(raw)
    if not m:
        return None
    f = m.group(1).strip().split(",")
    try:
        e = dict(rule=f[0], tracker=f[3], interface=f[4], reason=f[5], action=f[6], direction=f[7], ipver=int(f[8]))
        if e["ipver"] == 4:
            e["proto"], i = f[16].lower(), 17
        elif e["ipver"] == 6:
            e["proto"], i = f[12].lower(), 14
        else:
            return None
        e["src"], e["dst"] = str(ipaddress.ip_address(f[i + 1])), str(ipaddress.ip_address(f[i + 2]))
        if e["proto"] in ("tcp", "udp"):
            e["sport"], e["dport"] = int(f[i + 3]), int(f[i + 4])
        if e["proto"] == "tcp" and len(f) > i + 6: e["flags"] = f[i + 6]
        return e
    except (IndexError, ValueError):
        return None
