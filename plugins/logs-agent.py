#!/usr/bin/python3
"""Plugin di EzyOpn: tiene VictoriaLogs chiuso in questo container e risponde solo a EzyOpn, con poche richieste fisse.

VictoriaLogs ascolta solo su 127.0.0.1. Le ricerche le scrive questo programma: da fuori arrivano solo parole, date e un tipo di evento.
"""
import hmac, http.client, json, os, re, shutil, ssl, subprocess, sys, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlencode

PROTO, PORT, HERE = 1, 3002, "/etc/ezyopn-plugin"
VL, DATA, UNIT = ("127.0.0.1", 9428), "/var/lib/victoria-logs", "victoria-logs"
KINDS = {"blocks": '"event.dataset":="opnsense.firewall" "event.action":in("block","reject")', "passes": '"event.dataset":="opnsense.firewall" "event.action":="pass"',
         "alarms": '"event.dataset":="ezyopn.alarm"', "changes": '"event.dataset":="ezyopn.audit"'}
FIELDS = ("_msg", '"source.ip"', '"destination.ip"', '"source.domain"', '"destination.domain"')
DAYS, MOST = (30, 90, 180, 365), 20_000_000
work = threading.Lock()


def sh(*a, wait=120): return subprocess.run(a, capture_output=True, text=True, timeout=wait, env={**os.environ, "LC_ALL": "C"})


def ask(path, body, **q):
    c = http.client.HTTPConnection(*VL, timeout=30)
    try:
        c.request("POST", path + ("?" + urlencode(q) if q else ""), body, {"Content-Type": "application/x-www-form-urlencoded"} if isinstance(body, str) else {})
        r = c.getresponse()
        data = r.read(MOST)
        if r.status not in (200, 204): raise ValueError(f"VictoriaLogs ha risposto {r.status}: {data[:150].decode('utf-8', 'replace').strip()}")
        return data.decode("utf-8", "replace")
    finally: c.close()


def insert(events):
    if not isinstance(events, list) or not all(isinstance(e, dict) for e in events): raise ValueError("eventi non validi")
    ask("/insert/jsonline", "\n".join(json.dumps(e, ensure_ascii=False) for e in events).encode(), _time_field="@timestamp", _msg_field="message", _stream_fields="event.dataset")
    return {"ok": True}


def query(b):
    """Le parole si cercano tutte, maiuscole o no, nel testo, negli indirizzi e nei nomi. Tra virgolette dentro LogsQL: niente di cio' che arriva puo' diventare un comando."""
    out = ["*"]
    if b.get("kind"): out = [KINDS[b["kind"]]]
    if macs := b.get("mac"):
        m = str(macs).upper().replace(":", "-")
        if not re.fullmatch(r"([0-9A-F]{2}-){5}[0-9A-F]{2}", m): raise ValueError("dispositivo non valido")
        out.append(f'("source.mac":="{m}" or "destination.mac":="{m}")')
    for w in str(b.get("text") or "")[:200].split()[:8]:
        q = json.dumps(w, ensure_ascii=False)
        q = f"i({q})" if w[-1].isdigit() else f"i({q}*)"  # 192.168.1.5 non deve trovare anche 192.168.1.50
        out.append("(" + " or ".join(f"{f}:{q}" for f in FIELDS) + ")")
    return " ".join(out)


def search(b):
    q, start, end = query(b), int(b["start"]), int(b["end"])
    limit, skip = min(200, max(1, int(b.get("limit", 100)))), min(10_000, max(0, int(b.get("skip", 0))))
    step = int(b.get("step", 3600))
    if step not in (300, 3600) or not 0 < end - start <= 400 * 86400: raise ValueError("periodo non valido")
    rows = [json.loads(l) for l in ask("/select/logsql/query", urlencode({"query": f"{q} | sort by (_time desc) offset {skip} limit {limit}", "start": start, "end": end})).splitlines() if l]
    keep = ("_time", "_msg", "event.dataset", "event.action", "source.mac", "source.ip", "destination.mac", "destination.ip")
    out = {"rows": [{k: r[k] for k in keep if r.get(k)} for r in rows]}
    if b.get("count"):
        hits = json.loads(ask("/select/logsql/hits", urlencode({"query": q, "start": start, "end": end, "step": f"{step}s", "field": "event.dataset"})))["hits"]
        out["hits"] = {h["fields"].get("event.dataset", ""): [[t, n] for t, n in zip(h["timestamps"], h["values"]) if n] for h in hits}
    return out


def days():
    try:
        with open(HERE + "/days") as f: return int(f.read().strip().partition("=")[2])
    except (OSError, ValueError): return 90


def running(): return sh("systemctl", "is-active", UNIT).stdout.strip() == "active"


def status():
    size = mem = 0
    try:
        c = http.client.HTTPConnection(*VL, timeout=10)
        c.request("GET", "/metrics")
        for l in c.getresponse().read(MOST).decode("utf-8", "replace").splitlines():
            if l.startswith("vl_data_size_bytes{"): size += int(float(l.split()[-1]))
            if l.startswith("process_resident_memory_bytes "): mem = int(float(l.split()[-1]))
        c.close()
    except (OSError, ValueError, http.client.HTTPException): pass
    d = shutil.disk_usage("/")
    try:
        with open(HERE + "/version") as f: version = f.read().strip()[:20]
    except OSError: version = ""
    return {"proto": PROTO, "on": running(), "version": version, "days": days(), "size": size, "memory": mem // 1_000_000, "disk": round(100 * d.used / d.total)}


def restart(wipe=False):
    with work:
        if wipe:
            sh("systemctl", "stop", UNIT)
            for n in os.listdir(DATA) if os.path.isdir(DATA) else []:
                p = os.path.join(DATA, n)
                shutil.rmtree(p) if os.path.isdir(p) and not os.path.islink(p) else os.unlink(p)
        r = sh("systemctl", "restart", UNIT)
        if r.returncode: raise ValueError("VictoriaLogs non riparte: " + r.stderr.strip()[-200:])
    return {"ok": True}


def keep(n):
    if n not in DAYS: raise ValueError("durata non valida")
    with open(HERE + "/days.nuovo", "w") as f: f.write(f"DAYS={n}\n")
    os.replace(HERE + "/days.nuovo", HERE + "/days")
    return restart()


def handler(token):
    class H(BaseHTTPRequestHandler):
        protocol_version, timeout = "HTTP/1.1", 90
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
            try:
                b = json.loads(self.rfile.read(n) or b"{}")
                if self.path == "/status": return self.out(200, status())
                if self.path == "/insert": return self.out(200, insert(b["events"]))
                if self.path == "/search": return self.out(200, search(b))
                if self.path == "/days": return self.out(200, keep(b["days"]))
                if self.path == "/wipe": return self.out(200, restart(True))
                self.out(404, {"error": "richiesta sconosciuta"})
            except (ValueError, KeyError, TypeError, AttributeError) as e: self.out(422, {"error": str(e)[:200]})
            except (OSError, http.client.HTTPException, subprocess.SubprocessError) as e: self.out(503, {"error": f"VictoriaLogs non risponde ({e})"[:200]})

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


if __name__ == "__main__":
    print("plugin pronto", flush=True)
    server().serve_forever()
