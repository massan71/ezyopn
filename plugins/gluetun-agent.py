#!/usr/bin/python3
"""Plugin di EzyOpn: tiene gluetun in questo container e risponde solo a EzyOpn, con poche richieste fisse.

I dispositivi arrivano da OPNsense sulla scheda «transito» e possono uscire solo dal tunnel. Lo garantisce un filtro di questo container,
sempre attivo e indipendente da gluetun: a tunnel fermo non passa nulla. Le credenziali si scrivono ma non si rileggono.
"""
import base64, configparser, hashlib, hmac, http.client, ipaddress, json, os, re, shutil, socket, ssl, subprocess, sys, tarfile, threading, time, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PROTO, PORT, HERE = 1, 3002, "/etc/ezyopn-plugin"
IMAGE, TAG = "qmcgaw/gluetun", "v3.41.3"  # la versione provata con EzyOpn: cambia solo aggiornando questo programma
ROOTS, DATA, LOG = "/opt/gluetun", "/var/lib/ezyopn-gluetun", "/run/ezyopn-gluetun.log"
SELF, UNIT = "/usr/local/lib/ezyopn-plugin/agent.py", "ezyopn-gluetun"
SOURCE = "https://raw.githubusercontent.com/massan71/ezyopn/main/plugins/gluetun-agent.py"
NIC, TUN, TABLE, PREF = "transito", "tun0", "77", "90"
PATIENCE = 90  # secondi concessi a una VPN per collegarsi
work, state = threading.Lock(), {"busy": "", "error": "", "detail": ""}
seen, missed = {"up": False, "since": None}, [0]

NAMES = {"airvpn": "AirVPN", "custom": "Personalizzata", "cyberghost": "CyberGhost", "expressvpn": "ExpressVPN", "fastestvpn": "FastestVPN", "giganews": "Giganews", "hidemyass": "HideMyAss", "ipvanish": "IPVanish", "ivpn": "IVPN",
         "mullvad": "Mullvad", "nordvpn": "NordVPN", "perfect privacy": "Perfect Privacy", "privado": "Privado", "private internet access": "Private Internet Access", "privatevpn": "PrivateVPN", "protonvpn": "Proton VPN",
         "purevpn": "PureVPN", "slickvpn": "SlickVPN", "surfshark": "Surfshark", "torguard": "TorGuard", "vpn unlimited": "VPN Unlimited", "vpnsecure": "VPN Secure", "vyprvpn": "VyprVPN", "windscribe": "Windscribe"}
WIREGUARD = {"airvpn", "fastestvpn", "ivpn", "mullvad", "nordvpn", "protonvpn", "surfshark", "windscribe"}
NO_OPENVPN = {"mullvad"}  # gluetun lo elenca ancora, ma Mullvad ha spento OpenVPN a gennaio 2026
# campo -> file che gluetun legge in /run/secrets
FILES = {"private_key": "wireguard_private_key", "preshared_key": "wireguard_preshared_key", "addresses": "wireguard_addresses", "user": "openvpn_user", "password": "openvpn_password", "cert": "openvpn_clientcrt",
         "key": "openvpn_clientkey", "encrypted_key": "openvpn_encrypted_key", "passphrase": "openvpn_key_passphrase", "ovpn": "custom.ovpn"}
OVPN = {"airvpn": ["cert", "key"], "cyberghost": ["user", "password", "cert", "key"], "vpn unlimited": ["user", "password", "cert", "key"], "vpnsecure": ["cert", "encrypted_key", "passphrase"]}
# in un file .ovpn eseguono programmi o aprono porte: qui non servono mai
FORBIDDEN = {"up", "down", "route-up", "route-pre-down", "ipchange", "tls-verify", "auth-user-pass-verify", "client-connect", "client-disconnect", "learn-address", "plugin", "script-security", "management", "daemon", "log", "log-append",
             "status", "writepid", "config", "cd", "chroot", "iproute", "tls-export-cert", "askpass", "up-restart", "client-crresponse", "tls-crypt-v2-verify"}

GUARD = f"""
table inet ezyopn
delete table inet ezyopn
table inet ezyopn {{
  chain forward {{
    type filter hook forward priority -10; policy drop;
    iifname "{NIC}" oifname "{TUN}" tcp flags syn / syn,rst tcp option maxseg size set rt mtu
    iifname "{NIC}" oifname "{TUN}" meta nfproto ipv4 accept
    iifname "{TUN}" oifname "{NIC}" ct state established,related accept
  }}
  chain input {{
    type filter hook input priority -10; policy accept;
    iifname "{NIC}" icmp type echo-request accept
    iifname "{NIC}" meta l4proto {{ tcp, udp }} th dport 53 accept
    iifname "{NIC}" drop
    iifname "{TUN}" ct state established,related accept
    iifname "{TUN}" drop
  }}
  chain post {{
    type nat hook postrouting priority srcnat; policy accept;
    iifname "{NIC}" oifname "{TUN}" masquerade
  }}
}}
"""


def sh(*a, wait=120, feed=None): return subprocess.run(a, capture_output=True, text=True, timeout=wait, input=feed, env={**os.environ, "LC_ALL": "C"})


def service(action):
    r = sh("systemctl", action, UNIT)
    missed[0] = 0  # le prove di prima valevano per l'altro tunnel
    return r


def running(): return sh("systemctl", "is-active", UNIT).stdout.strip() in ("active", "activating")


def enabled(): return sh("systemctl", "is-enabled", UNIT).stdout.strip() == "enabled"


# --- gluetun: immagine ufficiale, verificata pezzo per pezzo con le sue impronte
def registry(path, token, accept="*/*"):
    q = urllib.request.Request(f"https://registry-1.docker.io/v2/{IMAGE}/{path}", headers={"Accept": accept})
    q.add_unredirected_header("Authorization", "Bearer " + token)  # non deve seguire il rinvio verso un altro server
    return urllib.request.urlopen(q, timeout=60)


def blob(kind, digest, token, to, accept="*/*"):
    """Scarica in un file e pretende che l'impronta sia quella annunciata."""
    h = hashlib.sha256()
    with registry(f"{kind}/{digest}", token, accept) as r, open(to, "wb") as f:
        while b := r.read(1 << 20):
            h.update(b)
            f.write(b)
    if "sha256:" + h.hexdigest() != digest: raise ValueError("gluetun scaricato male: l'impronta non corrisponde")
    return to


def unpack(path, root):
    """Un livello dell'immagine sopra i precedenti. I file «.wh.» cancellano quelli di sotto."""
    base = os.path.realpath(root)
    with tarfile.open(path) as t:
        for m in t:
            name = os.path.normpath(m.name).lstrip("/")
            if name in (".", ""): continue
            folder = os.path.join(base, os.path.dirname(name))
            if name.split("/")[0] == ".." or os.path.commonpath([base, os.path.realpath(folder)]) != base: raise ValueError("l'immagine di gluetun contiene percorsi non validi")
            leaf = os.path.basename(name)
            if leaf == ".wh..wh..opq":
                for n in os.listdir(folder) if os.path.isdir(folder) else []: wipe(os.path.join(folder, n))
                continue
            if leaf.startswith(".wh."):
                wipe(os.path.join(folder, leaf[4:]))
                continue
            if m.isdev(): continue
            here = os.path.join(folder, leaf)
            if os.path.lexists(here) and not (m.isdir() and os.path.isdir(here) and not os.path.islink(here)): wipe(here)
            m.name = name
            if m.islnk():
                m.linkname = os.path.normpath(m.linkname).lstrip("/")
                if os.path.commonpath([base, os.path.realpath(os.path.join(base, m.linkname))]) != base: raise ValueError("l'immagine di gluetun contiene collegamenti non validi")
            t.extract(m, base, **({"filter": "fully_trusted"} if hasattr(tarfile, "data_filter") else {}))


def wipe(p): shutil.rmtree(p) if os.path.isdir(p) and not os.path.islink(p) else os.unlink(p) if os.path.lexists(p) else None


def installed():
    try: return os.path.basename(os.readlink(ROOTS + "/current"))
    except OSError: return ""


def point(tag):
    link = ROOTS + "/current"
    wipe(link + ".nuovo")
    os.symlink(tag, link + ".nuovo")
    os.replace(link + ".nuovo", link)


def fetch():
    """Mette la versione TAG accanto a quella in uso e la attiva. Se la VPN era accesa e non torna su, si rimette la vecchia."""
    old = installed()
    if old == TAG: return
    arch = {"x86_64": "amd64", "aarch64": "arm64"}.get(os.uname().machine)
    if not arch: raise ValueError("gluetun non è disponibile qui per questo processore")
    tmp, root = f"{ROOTS}/{TAG}.parte", f"{ROOTS}/{TAG}"
    wipe(tmp), wipe(root)
    os.makedirs(tmp + "/root")
    try:
        with urllib.request.urlopen(f"https://auth.docker.io/token?service=registry.docker.io&scope=repository:{IMAGE}:pull", timeout=30) as r: token = json.load(r)["token"]
        kinds = "application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json"
        one = "application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json"
        with registry(f"manifests/{TAG}", token, kinds) as r: index = json.loads(r.read(4_000_000))
        digest = next((m["digest"] for m in index["manifests"] if m["platform"]["architecture"] == arch and m["platform"]["os"] == "linux"), None)
        if not digest: raise ValueError("questa versione di gluetun non c'è per questo processore")
        with open(blob("manifests", digest, token, tmp + "/manifest", one)) as f: man = json.load(f)
        with open(blob("blobs", man["config"]["digest"], token, tmp + "/config")) as f: cfg = json.load(f)["config"]
        for layer in man["layers"]:
            unpack(blob("blobs", layer["digest"], token, tmp + "/layer"), tmp + "/root")
            os.unlink(tmp + "/layer")
        with open(tmp + "/root/.ezyopn.json", "w") as f: json.dump({"env": dict(e.split("=", 1) for e in cfg.get("Env") or []), "entry": cfg["Entrypoint"]}, f)
        os.rename(tmp + "/root", root)
    except (KeyError, TypeError, tarfile.TarError) as e: raise ValueError(f"immagine di gluetun non leggibile ({e})") from None
    finally: wipe(tmp)
    on = old and running()
    point(TAG)
    if on:
        service("restart")
        if not wait_up():
            point(old)
            service("restart")
            wipe(root)
            raise ValueError(f"con gluetun {TAG} la VPN non si collega: ho rimesso {old}")
    for n in os.listdir(ROOTS):
        if n not in ("current", TAG): wipe(f"{ROOTS}/{n}")


# --- cosa sa fare gluetun: provider e luoghi si leggono dalla versione installata
known = {"tag": None, "servers": {}}


def servers():
    """{provider: {tipo: {(paese, regione, città)}}}, dall'elenco dentro gluetun."""
    tag = installed()
    if known["tag"] == tag and known["servers"]: return known["servers"]
    path = DATA + "/servers.json"
    if not os.path.exists(path) or os.path.getmtime(path) < os.lstat(ROOTS + "/current").st_mtime:
        root = os.path.realpath(ROOTS + "/current")
        with open(root + "/.ezyopn.json") as f: entry = json.load(f)["entry"][0]
        wipe(root + "/gluetun/servers.json")  # un comando che non tocca la rete e lascia scritto l'elenco completo
        for d in ("gluetun", "tmp"): os.makedirs(f"{root}/{d}", exist_ok=True)
        r = sh("chroot", root, entry, "format-servers", "-nordvpn", "-format", "json", "-output", "/tmp/elenco")
        wipe(root + "/tmp/elenco")
        if not os.path.exists(root + "/gluetun/servers.json"): raise ValueError("l'elenco dei server di gluetun non è leggibile: " + (r.stderr or r.stdout).strip()[-200:])
        os.makedirs(DATA, exist_ok=True)
        shutil.copy(root + "/gluetun/servers.json", path + ".nuovo")
        os.replace(path + ".nuovo", path)
    with open(path) as f: x = json.load(f)
    found = {}
    for p, v in x.items():
        if p not in NAMES or not isinstance(v, dict): continue
        for s in v.get("servers") or []:
            if s.get("vpn"): found.setdefault(p, {}).setdefault(s["vpn"], set()).add((s.get("country") or "", s.get("region") or "", s.get("city") or ""))
    known.update(tag=tag, servers=found)
    return found


def types(p):
    if p == "custom": return ["wireguard", "openvpn"]
    has = servers().get(p, {})
    return [t for t in ("wireguard", "openvpn") if t in has and (t != "wireguard" or p in WIREGUARD) and (t != "openvpn" or p not in NO_OPENVPN)]


def fields(p, t):
    """Le credenziali da chiedere: (campo, obbligatorio)."""
    if p == "custom": return [("file", True), ("user", False), ("password", False)]
    if t == "wireguard": return [("private_key", True)] + ([("preshared_key", True)] if p == "airvpn" else []) + ([] if p in ("nordvpn", "protonvpn") else [("addresses", True)])
    return [(f, not (p == "ivpn" and f == "password")) for f in OVPN.get(p, ["user", "password"])]


def providers():
    ps = [p for p in NAMES if p == "custom" or types(p)]
    return {"providers": [{"id": p, "name": NAMES[p], "types": types(p), "fields": {t: [{"id": f, "required": r} for f, r in fields(p, t)] for t in types(p)}} for p in ps]}


def level(p, t):
    """Ogni provider divide i server a modo suo: per paese, per regione o solo per città."""
    rows = servers().get(p, {}).get(t, set())
    for i, k in enumerate(("country", "region", "city")):
        if len({r[i] for r in rows if r[i]}) > 1 or (k == "city" and rows): return i, k
    return 0, "country"


def places(p, t):
    if p == "custom" or t not in types(p): return {"level": "", "places": {}}
    i, k = level(p, t)
    out = {}
    for r in servers()[p][t]:
        if r[i] and "," not in r[i]: out.setdefault(r[i], set()).update([r[2]] if r[2] and "," not in r[2] and k != "city" else [])  # la virgola per gluetun separa due luoghi
    return {"level": k, "places": {a: sorted(c) for a, c in sorted(out.items())}}


# --- la configurazione: una cartella che si sostituisce tutta insieme
def conf(name="vpn"):
    try:
        with open(f"{HERE}/{name}/config.json") as f: return json.load(f)
    except (OSError, ValueError): return None


def text(v, most, what):
    if not isinstance(v, str) or len(v) > most or "\0" in v: raise ValueError(f"{what}: valore non valido")
    return v.strip()


def wgkey(v, what):
    v = text(v, 200, what)
    try: n = len(base64.b64decode(v, validate=True))
    except ValueError: n = 0
    if n == 48: raise ValueError(f"{what}: questo è un token di accesso, non la chiave WireGuard")
    if n != 32: raise ValueError(f"{what}: non è una chiave WireGuard. Sono 44 caratteri e finisce con =")
    return v


def v4only(v, what="Indirizzo"):
    out = []
    for a in re.split(r"[,\s]+", text(v, 500, what)):
        if not a: continue
        try: n = ipaddress.ip_interface(a)
        except ValueError: raise ValueError(f"{what}: «{a[:40]}» non è un indirizzo") from None
        if n.version == 4: out.append(str(n))
    if not out: raise ValueError(f"{what}: serve un indirizzo IPv4, per esempio 10.64.0.2/32")
    return ",".join(out)


def resolve(host):
    try: return str(ipaddress.ip_address(host.strip("[]")))
    except ValueError: pass
    try: return socket.getaddrinfo(host, None, socket.AF_INET, socket.SOCK_STREAM)[0][4][0]
    except (OSError, UnicodeError): raise ValueError(f"il server «{host[:80]}» non si trova") from None


def custom_wg(body):
    c = configparser.ConfigParser(interpolation=None, strict=False, comment_prefixes=("#", ";"), inline_comment_prefixes=("#",), delimiters=("=",))
    try: c.read_string(body)
    except configparser.Error: raise ValueError("il file WireGuard non è leggibile") from None
    if not c.has_section("Interface") or not c.has_section("Peer"): raise ValueError("nel file WireGuard mancano [Interface] o [Peer]")
    if len(re.findall(r"(?im)^\s*\[peer\]", body)) > 1: raise ValueError("il file WireGuard ha più di un [Peer]: ne serve uno solo")
    i, p = c["Interface"], c["Peer"]
    host, _, port = p.get("Endpoint", "").rpartition(":")
    if not host or not port.isdigit(): raise ValueError("nel file WireGuard manca il server (Endpoint)")
    keys = {"private_key": wgkey(i.get("PrivateKey", ""), "Chiave privata"), "addresses": v4only(i.get("Address", ""))}
    if p.get("PresharedKey"): keys["preshared_key"] = wgkey(p["PresharedKey"], "Chiave condivisa")
    return keys, {"WIREGUARD_PUBLIC_KEY": wgkey(p.get("PublicKey", ""), "Chiave del server"), "WIREGUARD_ENDPOINT_IP": resolve(host), "WIREGUARD_ENDPOINT_PORT": port}


def custom_ovpn(body, b):
    out, inside, asks, remote = [], "", False, False
    for line in body.splitlines():
        w = line.split()
        if inside:
            if line.strip() == f"</{inside}>": inside = ""
        elif w and re.fullmatch(r"<[\w-]+>", w[0]): inside = w[0][1:-1]
        elif w and w[0][0] not in "#;":
            k = w[0].lstrip("-").lower()
            if k in FORBIDDEN: raise ValueError(f"il file OpenVPN contiene «{k}», che qui non è permesso: toglilo e riprova")
            if k in ("ca", "cert", "key", "tls-auth", "tls-crypt", "tls-crypt-v2", "pkcs12", "secret") and len(w) > 1: raise ValueError(f"il file OpenVPN rimanda a un altro file («{k}»): serve una versione con tutto dentro")
            if k == "auth-user-pass": asks, line = True, "auth-user-pass"
            if k == "remote" and len(w) > 1:
                if remote: continue  # basta il primo
                remote, line = True, " ".join(["remote", resolve(w[1]), *w[2:]])
        out.append(line)
    if not remote: raise ValueError("nel file OpenVPN manca il server (remote)")
    if inside: raise ValueError("il file OpenVPN è incompleto")
    keys = {"ovpn": "\n".join(out) + "\n"}
    if asks:
        for k, what in (("user", "Utente"), ("password", "Password")):
            keys[k] = text(b.get(k, ""), 500, what)
            if not keys[k]: raise ValueError("questa VPN chiede utente e password")
    return keys, {"OPENVPN_CUSTOM_CONFIG": "/run/secrets/custom.ovpn"}


LABELS = {"private_key": "Chiave privata", "preshared_key": "Chiave condivisa", "addresses": "Indirizzo", "user": "Utente", "password": "Password", "cert": "Certificato", "key": "Chiave del certificato", "encrypted_key": "Chiave cifrata", "passphrase": "Frase della chiave"}


def check(b):
    """Dalla richiesta di EzyOpn alla configurazione: (config, credenziali). Quelle non inviate restano le stesse, se il provider e il protocollo non cambiano."""
    p, t = b.get("provider"), b.get("type")
    if p not in NAMES or (p != "custom" and t not in types(p)): raise ValueError("provider o protocollo non disponibile")
    given = b.get("secrets") or {}
    if not isinstance(given, dict): raise ValueError("credenziali non valide")
    old = conf()
    same = bool(old) and old["provider"] == p and (p == "custom" or old["type"] == t)
    kept = {}
    if same:
        for k in old["saved"]:
            with open(f"{HERE}/vpn/secrets/{FILES[k]}") as f: kept[k] = f.read()
    if p == "custom":
        body = given.get("file") or ""
        if not body:
            if not same: raise ValueError("serve il file della VPN")
            return {**old, "name": text(b.get("name") or old["name"], 40, "Nome")}, kept
        body = text(body, 60_000, "File")
        t = "wireguard" if re.search(r"(?im)^\s*\[interface\]", body) else "openvpn"
        keys, env = custom_wg(body) if t == "wireguard" else custom_ovpn(body, given)
        return {"provider": p, "type": t, "name": text(b.get("name") or "VPN personalizzata", 40, "Nome"), "place": "", "city": "", "env": env, "saved": sorted(keys)}, keys
    keys = {}
    for k, must in fields(p, t):
        v = given.get(k)
        if v: v = wgkey(v, LABELS[k]) if k in ("private_key", "preshared_key") else v4only(v) if k == "addresses" else text(v, 20_000, LABELS[k])
        else: v = kept.get(k, "")
        if must and not v: raise ValueError(f"{LABELS[k]}: manca")
        if v: keys[k] = v
    known_places, i = places(p, t), None
    place, city = b.get("place") or "", b.get("city") or ""
    if place and place not in known_places["places"]: raise ValueError("questo luogo non c'è per il provider scelto")
    if city and city not in known_places["places"].get(place, []): raise ValueError("questa città non c'è per il luogo scelto")
    env = {}
    if place: env[{"country": "SERVER_COUNTRIES", "region": "SERVER_REGIONS", "city": "SERVER_CITIES"}[known_places["level"]]] = place
    if city: env["SERVER_CITIES"] = city
    return {"provider": p, "type": t, "name": NAMES[p], "place": place, "city": city, "env": env, "saved": sorted(keys)}, keys


def write(cfg, keys):
    d = HERE + "/vpn.nuova"
    wipe(d)
    os.makedirs(d + "/secrets", mode=0o700)
    os.chmod(d, 0o700)
    for k, v in keys.items():
        with open(os.open(f"{d}/secrets/{FILES[k]}", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as f: f.write(v)
    with open(d + "/config.json", "w") as f: json.dump(cfg, f)


def restore():
    """Una prova rimasta a meta', per esempio per un riavvio: vale la configurazione di prima."""
    if os.path.isdir(HERE + "/vpn.prima"):
        wipe(HERE + "/vpn")
        os.rename(HERE + "/vpn.prima", HERE + "/vpn")
    wipe(HERE + "/vpn.nuova")


def attempt(cfg, keys):
    """Prova la configurazione nuova. Se non si collega torna a quella di prima, accesa o spenta com'era."""
    was = running()
    restore()
    write(cfg, keys)
    first = not os.path.isdir(HERE + "/vpn")
    if first: os.makedirs(HERE + "/vpn.prima")  # vuota: «prima non c'era nulla»
    else: os.rename(HERE + "/vpn", HERE + "/vpn.prima")
    os.rename(HERE + "/vpn.nuova", HERE + "/vpn")
    try:
        service("stop")
        service("start")
        if not wait_up(): raise ValueError(why(keys))
    except Exception:
        service("stop")
        state["detail"] = tail(keys)
        restore()
        if first: wipe(HERE + "/vpn")
        elif was: service("start")
        raise
    wipe(HERE + "/vpn.prima")
    service("enable")


def power(on):
    if not on:
        service("disable")
        service("stop")
        return
    if not conf(): raise ValueError("prima configura la VPN")
    service("enable")
    service("start")
    if not wait_up(): raise ValueError(why() + " Resto in attesa e continuo a provare.")


def another():
    if not running(): raise ValueError("la VPN è spenta")
    service("restart")
    if not wait_up(): raise ValueError(why() + " Resto in attesa e continuo a provare.")


# --- com'e' andata
def local(port, path):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=4)
    try:
        c.request("GET", path)
        r = c.getresponse()
        return r.status, r.read(100_000)
    finally: c.close()


def reach():
    """Dal tunnel si arriva a Internet? Anche un rifiuto e' una risposta."""
    for ip in ("1.1.1.1", "8.8.8.8"):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(4)
            try:
                s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, TUN.encode())
                s.connect((ip, 443))
                return True
            except ConnectionRefusedError: return True
            except OSError: pass
    return False


def healthy():
    """Lo dice gluetun. Ma si accorge di un server fermo dopo qualche minuto: prima valgono le prove di questo programma."""
    if missed[0] >= 3 or not os.path.isdir("/sys/class/net/" + TUN): return False
    try: return local(9999, "/")[0] == 200
    except (OSError, http.client.HTTPException): return False


def public():
    try: x = json.loads(local(8000, "/v1/publicip/ip")[1])
    except (OSError, http.client.HTTPException, ValueError): return {}
    return {k: str(x.get(k) or "")[:80] for k in ("public_ip", "country", "city")} if isinstance(x, dict) else {}


def tail(keys=None, n=12):
    """Le ultime righe di gluetun, senza colori e senza credenziali."""
    try:
        with open(LOG, "rb") as f:
            f.seek(max(0, os.path.getsize(LOG) - 60_000))
            t = f.read().decode(errors="replace")
    except OSError: return ""
    t = re.sub(r"\x1b\[[0-9;]*m", "", t)
    pieces = {p for v in (*(keys or {}).values(), *secrets_now()) for p in (v, *v.splitlines()) if len(p) > 3}
    for p in sorted(pieces, key=len, reverse=True): t = t.replace(p, "•••")
    bad = [l for l in t.splitlines() if re.search(r"\b(ERROR|WARN|AUTH_FAILED)\b", l)]
    return "\n".join(l[:300] for l in (bad or t.splitlines())[-n:])


def last():
    """L'ultima riga: dice se gluetun si e' chiuso da solo."""
    try:
        with open(LOG, "rb") as f:
            f.seek(max(0, os.path.getsize(LOG) - 300))
            return f.read().decode(errors="replace").strip().rpartition("\n")[2]
    except OSError: return ""


def secrets_now():
    """Le credenziali in uso e, durante una prova, anche quelle di prima."""
    out = []
    for d in (HERE + "/vpn/secrets", HERE + "/vpn.prima/secrets"):
        for n in os.listdir(d) if os.path.isdir(d) else []:
            with open(f"{d}/{n}") as f: out.append(f.read())
    return out


def why(keys=None):
    t = tail(keys, 40)
    for pat, say in ((r"AUTH_FAILED|auth.failure", "Il provider non accetta utente e password."), (r"incorrect key size: 48", "Questo è un token di accesso, non la chiave WireGuard."), (r"key is not valid|parsing PEM", "Il provider non accetta la chiave."),
                     (r"no server found", "Nessun server disponibile nel luogo scelto."), (r"TUN device is not available|/dev/net/tun: (no such|operation not|permission)", "Manca il dispositivo /dev/net/tun nel container.")):
        if re.search(pat, t, re.I): return say
    return "La VPN non si collega: le credenziali sono sbagliate, oppure il server non risponde."


FATAL = r"Shutdown successful|AUTH_FAILED|incorrect key size|key is not valid|no server found|parsing PEM|TUN device is not available"


def wait_up():
    end = time.time() + PATIENCE
    while time.time() < end:
        time.sleep(2)
        if healthy():
            for _ in range(8):  # l'indirizzo di uscita arriva poco dopo il tunnel; se il servizio che lo dice non risponde, pazienza
                if public().get("public_ip"): break
                time.sleep(1)
            watch(True)
            return True
        if re.search(FATAL, tail(n=200) + last()): return False
    return False


def watch(up=None):
    up = healthy() if up is None else up
    if up != seen["up"]: seen.update(up=up, since=int(time.time()))
    return up


def watching():
    while True:
        time.sleep(10)
        try:
            missed[0] = 0 if not os.path.isdir("/sys/class/net/" + TUN) or reach() else missed[0] + 1
            watch()
            if os.path.exists(LOG) and os.path.getsize(LOG) > 2_000_000: os.truncate(LOG, 0)
        except Exception as e: print("controllo:", e, flush=True)


def counter(k):
    try:
        with open(f"/sys/class/net/{TUN}/statistics/{k}_bytes") as f: return int(f.read())
    except OSError: return 0


def status():
    c, on = conf(), running()
    up = on and watch()
    x = public() if up else {}
    return {"proto": PROTO, "on": on, "up": up, "since": seen["since"] if on else None, "version": installed(), "wanted": TAG, "config": {k: c[k] for k in ("provider", "type", "name", "place", "city", "saved")} if c else None,
            "ip": x.get("public_ip", ""), "country": x.get("country", ""), "city": x.get("city", ""), "rx": counter("rx"), "tx": counter("tx"), **state}


# --- avvio e arresto di gluetun, chiamati da systemd
def guard():
    r = sh("nft", "-f", "-", feed=GUARD)
    if r.returncode: raise SystemExit("il filtro di sicurezza non si carica: " + r.stderr.strip()[-300:])


def routes():
    """Le risposte che escono dal tunnel tornano a OPNsense, mai direttamente al dispositivo sulla rete di casa."""
    with open(HERE + "/transit.json") as f: gw = str(ipaddress.ip_address(json.load(f)["opnsense"]))
    r = sh("ip", "-4", "route", "replace", "default", "via", gw, "dev", NIC, "table", TABLE)
    if r.returncode: raise SystemExit("la scheda di transito non è pronta: " + r.stderr.strip()[-200:])
    while sh("ip", "-4", "rule", "del", "pref", PREF).returncode == 0: pass
    sh("ip", "-4", "rule", "add", "iif", TUN, "lookup", TABLE, "pref", PREF)
    # anche le risposte del DNS di questo container tornano da dove sono arrivate le domande
    me = next((a["local"] for l in json.loads(sh("ip", "-j", "-4", "addr", "show", "dev", NIC).stdout or "[]") for a in l.get("addr_info", [])), None)
    if me: sh("ip", "-4", "rule", "add", "from", me, "lookup", TABLE, "pref", PREF)


def environment(cfg, image):
    e = {k: v for k, v in image.items() if v}
    e.update({"VPN_SERVICE_PROVIDER": cfg["provider"], "VPN_TYPE": cfg["type"], "VPN_INTERFACE": TUN, "FIREWALL_INPUT_PORTS": str(PORT), "HTTP_CONTROL_SERVER_ADDRESS": "127.0.0.1:8000", "HTTP_CONTROL_SERVER_AUTH_DEFAULT_ROLE": '{"auth":"none"}',
              "HTTP_CONTROL_SERVER_LOG": "off", "HEALTH_SERVER_ADDRESS": "127.0.0.1:9999", "HTTPPROXY": "off", "SHADOWSOCKS": "off", "VERSION_INFORMATION": "off", "UPDATER_PERIOD": "0"})
    e.update(cfg["env"])
    return e


def run():
    """Parte in uno spazio di montaggio suo (unshare --mount): entra nell'immagine e diventa gluetun."""
    cfg = conf()
    if not cfg: raise SystemExit("nessuna VPN configurata")
    guard()
    clean()
    routes()
    root = os.path.realpath(ROOTS + "/current")
    with open(root + "/.ezyopn.json") as f: image = json.load(f)
    def mount(*a):
        r = sh("mount", *a)
        if r.returncode: raise SystemExit(f"montaggio non riuscito ({' '.join(a)}): {r.stderr.strip()[-200:]}")
    for d in ("proc", "sys", "dev", "run", "tmp", "iptables", "gluetun"): os.makedirs(f"{root}/{d}", exist_ok=True)
    os.makedirs(DATA + "/gluetun", exist_ok=True)
    for d in ("proc", "sys", "dev"): mount("--rbind", "/" + d, f"{root}/{d}")
    for d in ("run", "tmp"): mount("-t", "tmpfs", "-o", "size=32m,mode=0755", "tmpfs", f"{root}/{d}")
    mount("--bind", DATA + "/gluetun", root + "/gluetun")
    shutil.copytree(root + "/etc", root + "/tmp/etc", symlinks=True)  # gluetun modifica i suoi file di sistema: a ogni avvio riparte dagli originali
    mount("-t", "tmpfs", "-o", "size=32m,mode=0755", "tmpfs", root + "/etc")
    shutil.copytree(root + "/tmp/etc", root + "/etc", symlinks=True, dirs_exist_ok=True)
    shutil.rmtree(root + "/tmp/etc")
    os.makedirs(root + "/etc/openvpn", exist_ok=True)
    os.makedirs(root + "/run/secrets", mode=0o700)
    for n in os.listdir(HERE + "/vpn/secrets"): shutil.copy(f"{HERE}/vpn/secrets/{n}", f"{root}/run/secrets/{n}")
    with open(root + "/iptables/post-rules.txt", "w") as f:
        f.write(f"iptables -A FORWARD -i {NIC} -o {TUN} -j ACCEPT\niptables -A FORWARD -i {TUN} -o {NIC} -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT\n")
    wipe(root + "/etc/resolv.conf")  # la sua copia: gluetun la riscrive, quella del container resta com'e'
    shutil.copy("/etc/resolv.conf", root + "/etc/resolv.conf")
    log = os.open(LOG, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_APPEND, 0o600)
    os.dup2(log, 1), os.dup2(log, 2)
    os.chroot(root), os.chdir("/")
    os.execve(image["entry"][0], image["entry"], environment(cfg, image["env"]))


def clean():
    """gluetun, fermandosi, lascia il firewall chiuso e le sue rotte: il container resterebbe isolato. Il filtro di EzyOpn non si tocca."""
    try: tables = [t["table"] for t in json.loads(sh("nft", "-j", "list", "tables").stdout)["nftables"] if "table" in t]
    except (ValueError, KeyError): tables = []
    for t in tables:
        if (t["family"], t["name"]) != ("inet", "ezyopn"): sh("nft", "delete", "table", t["family"], t["name"])
    root = os.path.realpath(ROOTS + "/current")
    for tool in ("iptables-legacy", "ip6tables-legacy"):
        if not any(os.path.exists(f"{root}/{d}/{tool}") for d in ("usr/sbin", "sbin")): continue
        for a in (("-P", "INPUT", "ACCEPT"), ("-P", "OUTPUT", "ACCEPT"), ("-P", "FORWARD", "ACCEPT"), ("-F",), ("-t", "nat", "-F")): sh("chroot", root, tool, *a)
    for fam in ("-4", "-6"):
        try: rules = json.loads(sh("ip", "-j", fam, "rule").stdout or "[]")
        except ValueError: rules = []
        for r in rules:
            if str(r["priority"]) in ("0", PREF, "32766", "32767"): continue
            sh("ip", fam, "rule", "del", "pref", str(r["priority"]))
            if r.get("table") not in (None, "main", "local", "default"): sh("ip", fam, "route", "flush", "table", str(r["table"]))
    if os.path.isdir("/sys/class/net/" + TUN): sh("ip", "link", "del", TUN)


# --- aggiornamento: prima questo programma, poi, al riavvio, la versione di gluetun che indica
def update():
    with urllib.request.urlopen(SOURCE, timeout=30) as f: new = f.read(200_000)
    compile(new, "agent", "exec")
    with open(SELF, "rb") as f: old = f.read()
    if new == old: return fetch()
    with open(SELF + ".nuovo", "wb") as f: f.write(new)
    os.replace(SELF + ".nuovo", SELF)
    threading.Timer(3, lambda: sh("systemctl", "restart", "ezyopn-plugin")).start()


def background(say, fn, *a):
    if not work.acquire(blocking=False): return False
    state.update(busy=say, error="", detail="")
    def go():
        try: fn(*a)
        except Exception as e:
            state["error"] = str(e)[:300]
            if not state["detail"]: state["detail"] = tail()
        finally:
            state["busy"] = ""
            work.release()
    threading.Thread(target=go, daemon=True).start()
    return True


def handler(token):
    class H(BaseHTTPRequestHandler):
        protocol_version, timeout = "HTTP/1.1", 90
        def out(self, code, x):
            b = json.dumps(x).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(b)))
            self.end_headers()
            self.wfile.write(b)

        def do_POST(self):
            try: n = int(self.headers.get("Content-Length", ""))
            except ValueError: n = -1
            if not hmac.compare_digest(self.headers.get("Authorization", "").encode(), b"Bearer " + token.encode()) or not 0 <= n <= 131072:
                self.close_connection = True
                return self.out(401, {"error": "non autorizzato"})
            try:
                b = json.loads(self.rfile.read(n) or b"{}")
                if self.path == "/status": return self.out(200, status())
                if self.path == "/providers": return self.out(200, providers())
                if self.path == "/places": return self.out(200, places(b["provider"], b["type"]))
                if self.path == "/try":
                    if work.locked(): return self.out(200, {"ok": False})
                    return self.out(200, {"ok": background("Provo la VPN", attempt, *check(b))})
                if self.path == "/power": return self.out(200, {"ok": background("Accendo la VPN" if b["on"] is True else "Spengo la VPN", power, b["on"] is True)})
                if self.path == "/another": return self.out(200, {"ok": background("Cambio server", another)})
                if self.path == "/update": return self.out(200, {"ok": background("Aggiorno il modulo", update)})
                self.out(404, {"error": "richiesta sconosciuta"})
            except (ValueError, KeyError, TypeError, AttributeError) as e: self.out(422, {"error": str(e)[:300]})
            except (OSError, subprocess.SubprocessError) as e: self.out(503, {"error": f"il modulo non è pronto ({e})"[:200]})

        def do_GET(self):
            self.close_connection = True
            self.out(404, {"error": "questo è un plugin: si usa dall'app di EzyOpn"})

        def log_message(self, *a): pass
    return H


def server(bind=("0.0.0.0", PORT), folder=HERE):
    with open(folder + "/token") as f: token = f.read().strip()
    if len(token) < 32: sys.exit("token troppo corto")
    ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    ctx.load_cert_chain(folder + "/cert.pem", folder + "/key.pem")
    s = ThreadingHTTPServer(bind, handler(token))
    s.daemon_threads = True
    s.socket = ctx.wrap_socket(s.socket, server_side=True, do_handshake_on_connect=False)
    s.handle_error = lambda *a: None
    return s


def main(a):
    if a == ["guard"]: return guard()
    if a == ["run"]: return run()
    if a == ["clean"]: return clean()
    if a == ["fetch"]:
        try: fetch()
        except (OSError, ValueError) as e: sys.exit(f"gluetun non scaricato: {e}")
        return print(f"gluetun {installed()}: {len(providers()['providers']) - 1} provider")
    if a: sys.exit("comandi: guard, run, clean, fetch")
    guard()
    if os.path.isdir(HERE + "/vpn.prima"):  # il container si e' riavviato durante una prova
        empty = not os.path.exists(HERE + "/vpn.prima/config.json")
        service("stop")
        restore()
        if empty: wipe(HERE + "/vpn")
        elif enabled(): service("start")
    threading.Thread(target=watching, daemon=True).start()
    if installed() != TAG: background("Scarico gluetun", fetch)
    print("plugin pronto", flush=True)
    server().serve_forever()


if __name__ == "__main__": main(sys.argv[1:])
