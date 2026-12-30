#!/usr/bin/python3
"""Plugin di EzyOpn: consegna a EzyOpn il quaderno della trappola e le porta le firme nuove. Gira a parte: la trappola non vede il token.

Controlla anche che la trappola sia davvero chiusa: se da qui si riesce ad aprire un collegamento verso fuori, il recinto sul nodo Proxmox non funziona.
"""
import hmac, json, os, re, shutil, socket, ssl, subprocess, sys, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PROTO, PORT, HERE, HOME, CONF, UNIT = 1, 3003, "/etc/ezyopn-plugin", "/var/lib/ezyopn-trap", "/etc/ezyopn-trap", "ezyopn-trap"
KINDS, work, seal = {"ua", "header", "path", "text"}, threading.Lock(), [0, None]


def sh(*a, wait=60): return subprocess.run(a, capture_output=True, text=True, timeout=wait, env={**os.environ, "LC_ALL": "C"})


def gateway():
    with open("/proc/net/route") as f:
        for l in f.read().splitlines()[1:]:
            p = l.split()
            if p[1] == "00000000": return socket.inet_ntoa(bytes.fromhex(p[2])[::-1])
    return None


def escapes(host, port):
    """Vero se un pacchetto riesce a uscire: basta una risposta qualsiasi, anche un rifiuto."""
    try: socket.create_connection((host, port), timeout=1.5).close(); return True
    except ConnectionRefusedError: return True
    except OSError: return False


def sealed(peer=None):
    """Una prova vera ogni mezzo minuto: OPNsense, EzyOpn e Internet devono essere irraggiungibili."""
    if time.time() - seal[0] > 30:
        gw = gateway()
        seal[:] = [time.time(), not any(escapes(h, p) for h, p in ((gw, 443), (gw, 53), (peer, 443), (peer, 8443), ("1.1.1.1", 443)) if h)]
    return seal[1]


def visits(b, peer):
    skip = sorted({str(x)[:45] for x in b.get("skip") or []} | {peer})[:50]
    put("skip.json", skip)
    after = int(b.get("after") or 0)
    try:
        with open(HOME + "/visits.json") as f: d = json.load(f)
    except FileNotFoundError: d = {"rev": after, "visits": []}
    new = sorted((v for v in d["visits"] if v["rev"] > after), key=lambda v: v["rev"])
    return {"visits": new[:40], "more": len(new) > 40}


def put(name, x):
    p, t = f"{CONF}/{name}", json.dumps(x)
    try:
        with open(p) as f:
            if f.read() == t: return
    except OSError: pass
    with open(p + ".new", "w") as f: f.write(t)
    os.chmod(p + ".new", 0o644)
    os.replace(p + ".new", p)


def signs(b):
    out = [[k, v, w, n] for k, v, w, n in b["items"] if k in KINDS and isinstance(v, str) and 4 <= len(v) <= 300 and type(w) is int and 1 <= w <= 6 and isinstance(n, str) and len(n) <= 60][:8000]
    if not out: raise ValueError("nessuna firma valida")
    put("signs.json", {"date": str(b.get("date"))[:40], "items": out})
    return {"ok": True, "n": len(out)}


def flaws(b):
    out = []
    for x in b["items"][:60]:
        ks = [[str(k)[:200] for k in m][:6] for m in x["marks"] if m and all(isinstance(k, str) and len(k) >= 5 for k in m)][:8]
        if ks: out.append({"cve": str(x["cve"])[:20], "name": str(x["name"])[:80], "marks": ks, "status": int(x["status"]) if 200 <= int(x["status"]) < 600 else 200, "type": x["type"] if re.fullmatch(r"(application|text)/[\w.+-]{1,60}", str(x["type"])) else "text/html", "words": [str(w)[:200] for w in x["words"] if str(w).isprintable()][:20]})
    put("flaws.json", {"date": str(b.get("date"))[:40], "items": out})
    return {"ok": True, "n": len(out)}


def baits(b):
    out = [{k: str(x[k])[:80] for k in ("id", "user", "password", "token")} for x in b["items"][:40] if len(str(x["password"])) >= 10 and len(str(x["token"])) >= 16]
    put("baits.json", {"date": str(b.get("date"))[:400], "items": out})
    return {"ok": True, "n": len(out)}


def status(peer):
    n = 0
    try:
        with open(CONF + "/baits.json") as f: hung = json.load(f)["date"]
    except (OSError, ValueError, KeyError): hung = "0"
    try:
        with open(CONF + "/flaws.json") as f: seen = json.load(f)["date"]
    except (OSError, ValueError, KeyError): seen = ""
    try:
        with open(CONF + "/signs.json") as f: d = json.load(f); n, date = len(d["items"]), d["date"]
    except (OSError, ValueError, KeyError): date = ""
    u = shutil.disk_usage("/")
    return {"proto": PROTO, "on": sh("systemctl", "is-active", UNIT).stdout.strip() == "active", "sealed": sealed(peer), "signs": n, "date": date, "flaws": seen, "baits": hung, "course": 1, "prints": 1, "disk": round(100 * u.used / u.total)}


def wipe():
    with work:
        sh("systemctl", "stop", UNIT)
        try: os.unlink(HOME + "/visits.json")
        except FileNotFoundError: pass
        r = sh("systemctl", "start", UNIT)
        if r.returncode: raise ValueError("la trappola non riparte: " + r.stderr.strip()[-200:])
    return {"ok": True}


def power(on):
    r = sh("systemctl", "enable" if on else "disable", "--now", UNIT)
    if r.returncode: raise ValueError(r.stderr.strip()[-200:])
    return {"ok": True}


def handler(token):
    class H(BaseHTTPRequestHandler):
        protocol_version, timeout = "HTTP/1.1", 60
        def out(self, code, x):
            b = json.dumps(x, ensure_ascii=False).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(b)))
            self.end_headers()
            self.wfile.write(b)

        def do_POST(self):
            try: n = int(self.headers.get("Content-Length", ""))
            except ValueError: n = -1
            if not hmac.compare_digest(self.headers.get("Authorization", "").encode(), b"Bearer " + token.encode()) or not 0 <= n <= 4_000_000:
                self.close_connection = True
                return self.out(401, {"error": "non autorizzato"})
            peer = self.client_address[0]
            try:
                b = json.loads(self.rfile.read(n) or b"{}")
                do = {"/status": lambda: status(peer), "/visits": lambda: visits(b, peer), "/signs": lambda: signs(b), "/flaws": lambda: flaws(b), "/baits": lambda: baits(b), "/wipe": wipe, "/power": lambda: power(b["on"] is True)}.get(self.path)
                self.out(200, do()) if do else self.out(404, {"error": "richiesta sconosciuta"})
            except (ValueError, KeyError, TypeError, AttributeError) as e: self.out(422, {"error": str(e)[:200]})
            except (OSError, subprocess.SubprocessError) as e: self.out(503, {"error": str(e)[:200]})

        def do_GET(self): self.close_connection = True; self.out(404, {"error": "not found"})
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


if __name__ == "__main__":
    print("plugin pronto", flush=True)
    server().serve_forever()
