"""Orecchie sulla rete di casa: ascolta gli annunci di chi si presenta come router, server o proprietario di un indirizzo, e ogni tanto fa domande innocue a cui dovrebbe rispondere solo OPNsense, o nessuno.

Processo a parte, perche' legge pacchetti non fidati: ha soltanto CAP_NET_RAW e non sa chi e' chi. Racconta cio' che sente a EzyOpn, che giudica.
Dorme finche' la persona non accende la funzione: lo dice il file «orecchie.on». Non risponde mai a nessuno e non si spaccia per altri.
"""
import collections, ctypes, fcntl, ipaddress, json, os, random, secrets, select, socket, struct, sys, time, tomllib
from urllib.parse import urlsplit

CONFIG = "/etc/ezyopn/ezyopn.toml"
EVERY, PULSE = 1800, 120  # secondi tra un giro di domande e l'altro; tra un segno di vita e l'altro
WORDS = ("FILESRV", "NAS", "PRINT", "BACKUP", "SRV", "PC")


# --- filtro nel kernel: arrivano fin qui solo ARP, annunci di router IPv6 e risposte DHCP
def program():
    ld, ldb, jeq, jset, msh, ind, ret = 0x28, 0x30, 0x15, 0x45, 0xB1, 0x48, 0x06
    src = [(ld, 12), (jeq, 0x0806, "si", None), (jeq, 0x0800, "v4", None), (jeq, 0x86DD, "v6", "no"),
           "v4", (ldb, 23), (jeq, 17, None, "no"), (ld, 20), (jset, 0x1FFF, "no", None), (msh, 14), (ind, 16), (jeq, 68, "si", "no"),
           "v6", (ldb, 20), (jeq, 58, "icmp", None), (jeq, 17, None, "no"), (ld, 56), (jeq, 546, "si", "no"),
           "icmp", (ldb, 54), (jeq, 134, "si", "no"), "si", (ret, 0xFFFF), "no", (ret, 0)]
    at, code = {}, []
    for x in src:
        if isinstance(x, str): at[x] = len(code)
        else: code.append(x)
    jump = lambda i, x: at[x] - i - 1 if x else 0
    return b"".join(struct.pack("HBBI", c[0], *((jump(i, c[2]), jump(i, c[3])) if len(c) == 4 else (0, 0)), c[1]) for i, c in enumerate(code))


def ear(iface):
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, 0)  # muto finche' il filtro non c'e'
    p = program()
    buf = ctypes.create_string_buffer(p)
    s.setsockopt(socket.SOL_SOCKET, 26, struct.pack("HL", len(p) // 8, ctypes.addressof(buf)))  # SO_ATTACH_FILTER
    s.bind((iface, 0x0003))
    s.setblocking(False)
    return s


# --- lettura
def hexmac(b): return ":".join(f"{x:02x}" for x in b)


def options(p, i):
    """Le opzioni DHCP, {numero: contenuto}."""
    out = {}
    while i < len(p) and p[i] != 255:
        if p[i] == 0: i += 1; continue
        if i + 1 >= len(p) or i + 2 + p[i + 1] > len(p): break
        out.setdefault(p[i], p[i + 2:i + 2 + p[i + 1]])
        i += 2 + p[i + 1]
    return out


def ips(b): return [str(ipaddress.IPv4Address(b[i:i + 4])) for i in range(0, len(b) - 3, 4)][:4]


def parse(f, own=b""):
    """Cio' che dice un pacchetto, oppure None. own: il nostro MAC, da ignorare."""
    if len(f) < 42 or f[6:12] == own: return None
    mac, kind = hexmac(f[6:12]), f[12:14]
    if kind == b"\x08\x06":
        if f[14:20] != b"\0\x01\x08\0\x06\x04": return None
        ip = str(ipaddress.IPv4Address(f[28:32]))
        return None if ip == "0.0.0.0" else {"k": "arp", "mac": hexmac(f[22:28]), "from": mac, "ip": ip}
    if kind == b"\x08\0":
        p = f[14 + 4 * (f[14] & 15) + 8:]
        if len(p) < 241 or p[0] != 2 or p[236:240] != b"\x63\x82\x53\x63": return None
        o = options(p, 240)
        if o.get(53) not in (b"\x02", b"\x05"): return None
        return {"k": "dhcp", "mac": mac, "ip": (ips(o.get(54, b"")) or [str(ipaddress.IPv4Address(f[26:30]))])[0], "router": ips(o.get(3, b"")), "dns": ips(o.get(6, b""))}
    if kind != b"\x86\xdd" or len(f) < 62: return None
    src = str(ipaddress.IPv6Address(f[22:38]))
    if f[20] == 17: return {"k": "dhcp6", "mac": mac, "ip": src} if f[62] in (2, 7) else None  # Advertise o Reply
    if len(f) < 70 or f[54] != 134 or f[21] != 255: return None  # il limite di salti prova che viene da questa rete
    dns, i = False, 70
    while i + 2 <= len(f) and f[i + 1]:
        dns = dns or f[i] in (25, 31)
        i += 8 * f[i + 1]
    return {"k": "ra", "mac": mac, "ip": src, "life": struct.unpack("!H", f[60:62])[0], "managed": bool(f[59] & 0x80), "dns": dns}


# --- domande
def total(b):
    b += b"\0" * (len(b) % 2)
    n = sum(struct.unpack(f"!{len(b) // 2}H", b))
    while n >> 16: n = (n & 0xFFFF) + (n >> 16)
    return ~n & 0xFFFF


def discover(mac):
    """«C'e' un server DHCP?» Senza l'elenco delle opzioni: cosi' il nostro stesso ascolto dei nomi la ignora. Nessuno viene mai accettato."""
    b = struct.pack("!BBBBIHH", 1, 1, 6, 0, random.getrandbits(32), 0, 0x8000) + bytes(16) + mac + bytes(10 + 192) + b"\x63\x82\x53\x63" + b"\x35\x01\x01\xff"
    b += bytes(300 - len(b))
    h = struct.pack("!BBHHHBBH", 0x45, 0, 28 + len(b), 0, 0, 64, 17, 0) + bytes(4) + b"\xff" * 4
    return b"\xff" * 6 + mac + b"\x08\0" + h[:10] + struct.pack("!H", total(h)) + h[12:] + struct.pack("!HHHH", 68, 67, 8 + len(b), 0) + b


def six(mac, src, dst, proto, body, at, hop):
    """Un pacchetto IPv6 a molti destinatari, con la somma di controllo al posto giusto."""
    c = total(src + dst + struct.pack("!II", len(body), proto) + body) or 0xFFFF
    return b"\x33\x33" + dst[-4:] + mac + b"\x86\xdd" + struct.pack("!IHBB", 6 << 28, len(body), proto, hop) + src + dst + body[:at] + struct.pack("!H", c) + body[at + 2:]


def solicit(mac, src):
    b = struct.pack("!B", 1) + secrets.token_bytes(3) + struct.pack("!HHHH", 1, 10, 3, 1) + mac + struct.pack("!HHH", 8, 2, 0) + struct.pack("!HH", 3, 12) + mac[-4:] + bytes(8)
    return six(mac, src, ipaddress.IPv6Address("ff02::1:2").packed, 17, struct.pack("!HHHH", 546, 547, 8 + len(b), 0) + b, 6, 1)


def routers(mac, src): return six(mac, src, ipaddress.IPv6Address("ff02::2").packed, 58, struct.pack("!BBHI", 133, 0, 0, 0) + b"\x01\x01" + mac, 2, 255)


def label(name): return bytes([len(name)]) + name.encode()


def netbios(name): return b"\x20" + b"".join(bytes([65 + (c >> 4), 65 + (c & 15)]) for c in name.ljust(15).encode() + b"\0") + b"\0"


PLACES = {"LLMNR": ("224.0.0.252", 5355), "mDNS": ("224.0.0.251", 5353), "NetBIOS": ("255.255.255.255", 137)}


def ask(name, me, wait=2.5):
    """[(modo, indirizzo)] di chi sostiene di essere un computer che non esiste."""
    out, socks = set(), {}
    try:
        for how, q in (("LLMNR", label(name) + b"\0" + struct.pack("!HH", 1, 1)), ("mDNS", label(name) + label("local") + b"\0" + struct.pack("!HH", 1, 0x8001)),
                       ("NetBIOS", netbios(name) + struct.pack("!HH", 0x20, 1))):
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            i = secrets.token_bytes(2)
            socks[s] = (how, i, netbios(name)[1:33] if how == "NetBIOS" else name.lower().encode())
            s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(me))
            s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 255 if how == "mDNS" else 1)
            s.bind((me, 0))
            try: s.sendto(i + (b"\x01\x10" if how == "NetBIOS" else b"\0\0") + b"\0\x01\0\0\0\0\0\0" + q, PLACES[how])
            except OSError: pass
        end = time.monotonic() + wait
        while (left := end - time.monotonic()) > 0:
            for s in select.select(list(socks), [], [], left)[0]:
                try: p, (ip, _) = s.recvfrom(4096)
                except OSError: continue
                how, i, want = socks[s]
                if len(p) > 12 and (p[:2] == i or how == "mDNS") and p[2] & 0x80 and not p[3] & 15 and struct.unpack("!H", p[6:8])[0] and want in (p if how == "NetBIOS" else p.lower()) and ip != me: out.add((how, ip))
    finally:
        for s in socks: s.close()
    return out


def invent(): return f"{random.choice(WORDS)}-{''.join(random.choices('ABCDEFGHJKLMNPQRSTUVWXYZ23456789', k=5))}"


def liars(me, ask=ask):
    """Chi risponde a due nomi inventati diversi: una volta potrebbe essere un caso, due no."""
    first = ask(invent(), me)
    if not first: return []
    again = {ip for _, ip in ask(invent(), me)}
    return [{"k": "name", "ip": ip, "how": sorted({h for h, i in first if i == ip})} for ip in sorted({ip for _, ip in first} & again)]


# --- dove siamo
def here(host):
    """(scheda, nostro MAC, nostro IPv4, nostro indirizzo IPv6 locale o None) verso OPNsense."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.connect((host, 9))
        me = s.getsockname()[0]
        for _, n in socket.if_nameindex():
            r = struct.pack("256s", n.encode()[:15])
            try:
                if socket.inet_ntoa(fcntl.ioctl(s, 0x8915, r)[20:24]) != me: continue
                mac = fcntl.ioctl(s, 0x8927, r)[18:24]
            except OSError: continue
            try:
                with open("/proc/net/if_inet6") as f: v6 = next((bytes.fromhex(x[0]) for x in map(str.split, f) if x[5] == n and x[3] == "20"), None)
            except OSError: v6 = None
            return n, mac, me, v6
    raise OSError("non trovo la scheda di rete verso OPNsense")


def neighbour(ip):
    """Il MAC di chi ha appena risposto, secondo il kernel."""
    try:
        with open("/proc/net/arp") as f: return next((x[3] for x in map(str.split, f) if x[0] == ip and x[3] != "00:00:00:00:00:00"), "")
    except OSError: return ""


def work(host, target, flag, keep=lambda: True):
    """Ascolta finche' il file c'e'. Cambiarne la data chiede un giro di domande subito."""
    iface, mac, me, v6 = here(host)
    s, out = ear(iface), socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    out.setblocking(False)
    seen, burst, asked, pulse, stamp = collections.OrderedDict(), collections.deque(maxlen=100), 0, 0, None
    def tell(r):
        try: out.sendto(json.dumps(r).encode(), target)
        except OSError: return False  # EzyOpn si sta riavviando
        return True
    try:
        while keep():
            try: m = os.stat(flag).st_mtime
            except OSError: return
            now = time.monotonic()
            if now - pulse > PULSE or not pulse:
                if tell({"k": "alive", "iface": iface, "v6": bool(v6)}): pulse = now
            if m != stamp or now > asked:
                stamp, asked = m, now + EVERY + random.uniform(0, 300)
                for p in (discover(mac), *((routers(mac, v6), solicit(mac, v6)) if v6 else ())):
                    try: s.send(p)
                    except OSError: pass
                for r in liars(me): tell({**r, "mac": neighbour(r["ip"])})
                tell({"k": "asked"})
            if not select.select([s], [], [], 2)[0]: continue
            while keep():
                try: f, a = s.recvfrom(2048)
                except BlockingIOError: break
                if a[2] == 4: continue  # nostro, in uscita
                r = parse(f, mac)
                k = r and tuple(map(str, r.values()))
                now = time.monotonic()
                if not r or seen.get(k, -1e9) > now - 20 or (len(burst) == 100 and burst[0] > now - 5): continue
                burst.append(now)
                if tell(r): seen[k] = now; seen.move_to_end(k)
                if len(seen) > 2000: seen.popitem(last=False)
    finally: s.close(); out.close()


def main():
    with open(sys.argv[1] if len(sys.argv) > 1 else CONFIG, "rb") as f: c = tomllib.load(f)
    folder, host = c.get("database", "/var/lib/ezyopn/ezyopn.db").rsplit("/", 1)[0], socket.gethostbyname(urlsplit(c["opnsense"]["url"]).hostname)
    print("pronto; ascolta solo se la funzione è accesa", flush=True)
    while True:
        if os.path.exists(folder + "/orecchie.on"):
            try: work(host, folder + "/orecchie.sock", folder + "/orecchie.on")
            except OSError as e: print("ascolto interrotto:", e, flush=True); time.sleep(30)
        time.sleep(3)


if __name__ == "__main__": main()
