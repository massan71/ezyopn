"""Ascolta gli annunci DHCP dei dispositivi, per il loro nome e il loro tipo, senza mai rispondere. Processo a parte: legge pacchetti non fidati e gli serve solo la porta 67."""
import collections, json, socket, sys, time, tomllib

CONFIG = "/etc/ezyopn/ezyopn.toml"


def parse(p):
    """{mac, fp, vendor, host} di una richiesta DHCP, oppure None. fp: le opzioni che il dispositivo chiede, nel suo ordine."""
    if len(p) < 241 or p[0] != 1 or p[1] != 1 or p[2] != 6 or p[236:240] != b"\x63\x82\x53\x63": return None
    i, kind, fp, vendor, host = 240, 0, [], "", ""
    while i < len(p) and p[i] != 255:
        if p[i] == 0:
            i += 1
            continue
        if i + 1 >= len(p) or i + 2 + p[i + 1] > len(p): return None
        k, v = p[i], p[i + 2:i + 2 + p[i + 1]]
        i += 2 + len(v)
        if k == 53 and len(v) == 1: kind = v[0]
        elif k == 12: host = "".join(c for c in v.decode("utf-8", "ignore") if c.isprintable())[:120]
        elif k == 55: fp = list(v)
        elif k == 60: vendor = "".join(c for c in v.decode("ascii", "ignore") if c.isprintable())[:120]
    if kind not in (1, 3) or not fp: return None  # chi cerca o chiede un indirizzo
    return {"mac": ":".join(f"{b:02x}" for b in p[28:34]), "fp": ",".join(map(str, fp)), "vendor": vendor, "host": host}


def listen(sock, target, keep=lambda: True):
    """Inoltra a EzyOpn, senza ripetere lo stesso annuncio e senza farsi sommergere."""
    out, seen, burst = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM), collections.OrderedDict(), collections.deque(maxlen=50)
    out.setblocking(False)
    while keep():
        try: r = parse(sock.recv(4096))
        except TimeoutError: continue
        now = time.monotonic()
        if not r or (len(burst) == 50 and burst[0] > now - 10): continue
        k = tuple(r.values())
        if seen.get(k, -1e9) > now - 600: continue
        burst.append(now)
        try: out.sendto(json.dumps(r).encode(), target)
        except OSError: continue  # EzyOpn si sta riavviando: il dispositivo si annuncera' ancora
        seen[k] = now
        if len(seen) > 1000: seen.popitem(last=False)


def main():
    with open(sys.argv[1] if len(sys.argv) > 1 else CONFIG, "rb") as f: db = tomllib.load(f).get("database", "/var/lib/ezyopn/ezyopn.db")
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    s.bind(("0.0.0.0", 67))
    print("in ascolto degli annunci DHCP", flush=True)
    listen(s, db.rsplit("/", 1)[0] + "/dhcp.sock")


if __name__ == "__main__": main()
