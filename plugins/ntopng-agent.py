#!/usr/bin/python3
"""Plugin di EzyOpn: tiene ntopng chiuso in questo container e risponde solo a EzyOpn, con poche richieste fisse.

ntopng ascolta solo su 127.0.0.1. Spegnere il plugin ferma ntopng, stacca la scheda che riceve la copia del traffico e cancella cio' che ha raccolto.
"""
import glob, hmac, http.client, ipaddress, json, os, re, shutil, sqlite3, ssl, subprocess, sys, threading, time, urllib.request
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlencode

PROTO, PORT, NIC, HERE = 2, 3001, "copia", "/etc/ezyopn-plugin"
DATA, SELF = "/var/lib/ntopng", "/usr/local/lib/ezyopn-plugin/agent.py"
SOURCE = "https://raw.githubusercontent.com/massan71/ezyopn/main/plugins/ntopng-agent.py"
work, state = threading.Lock(), {"busy": "", "error": ""}


def sh(*a, wait=120): return subprocess.run(a, capture_output=True, text=True, timeout=wait, env={**os.environ, "DEBIAN_FRONTEND": "noninteractive", "LC_ALL": "C"})


def running(): return sh("systemctl", "is-active", "ntopng").stdout.strip() == "active"


def ask(path, **q):
    c = http.client.HTTPConnection("127.0.0.1", 3000, timeout=10)
    try:
        c.request("GET", f"/lua/rest/v2/{path}?{urlencode(q)}", headers={"Accept": "application/json"})
        r = c.getresponse()
        data = r.read(8_000_000)
        if r.status not in (200, 404): raise ValueError(f"ntopng ha risposto {r.status}")
        x = json.loads(data)
        return x.get("rsp") if x.get("rc") == 0 else None
    finally: c.close()


def apps(ips):
    """{indirizzo: {app: [inviati, ricevuti]}}"""
    found = ask("get/ntopng/interfaces.lua") or []
    ifid = next((i["ifid"] for i in found if i.get("ifname") == NIC), None)
    if ifid is None: raise ValueError("ntopng non sta ascoltando la copia del traffico")
    def one(ip):
        out = {}
        for r in ask("get/host/l7/data.lua", ifid=ifid, host=ip, view="applications") or []:
            a = out.setdefault(str(r["application"]["label"])[:60], [0, 0])
            a[0] += int(r["bytes_sent"])
            a[1] += int(r["bytes_rcvd"])
        return ip, out
    with ThreadPoolExecutor(4) as pool: return {ip: a for ip, a in pool.map(one, ips) if a}


# gli avvisi di ntopng che interessano a EzyOpn: tutti gli altri restano qui
SERIOUS = {"blacklisted", "blacklisted_server_contact", "blacklisted_client_contact", "ndpi_malware_host_contacted", "ndpi_malicious_fingerprint", "ndpi_malicious_sha1_certificate", "web_mining",
           "ndpi_possible_exploit", "ndpi_url_possible_rce_injection", "ndpi_url_possible_sql_injection", "ndpi_suspicious_dga_domain", "ndpi_dns_suspicious_traffic", "ndpi_dns_large_packet",
           "ndpi_suspicious_entropy", "ndpi_invalid_characters", "ndpi_obfuscated_traffic", "ndpi_clear_text_credentials"}


def alerts(after):
    """Gli avvisi nuovi dopo il numero dato. Senza numero dice solo a che punto si e'. Degli indirizzi web passa il nome del sito, mai la pagina."""
    found = [p for p in glob.glob(DATA + "/*/alerts/alert_store_v*.db") if "/-" not in p]
    if not found: return {"last": 0, "rows": []}
    db = sqlite3.connect(f"file:{max(found, key=os.path.getmtime)}?mode=ro", uri=True, timeout=10)
    try:
        last = db.execute("SELECT MAX(rowid) FROM flow_alerts").fetchone()[0] or 0
        if after is None: return {"last": last, "rows": []}
        if after > last: after = 0  # ntopng ha ricominciato da capo
        out = []
        for n, cli, srv, port, host, info, more in db.execute("SELECT rowid, cli_ip, srv_ip, srv_port, srv_name, info, json FROM flow_alerts WHERE rowid>? ORDER BY rowid LIMIT 5000", (after,)):
            after = n
            keys = sorted(set(re.findall(r'"script_key": ?"(\w+)"', more or "")) & SERIOUS)
            if keys: out.append({"cli": cli, "srv": srv, "port": port, "name": next((x[:253] for x in (info, host) if x and "/" not in x and "." in x), ""), "keys": keys})
        return {"last": after, "rows": out}
    finally: db.close()


def packets():
    try:
        with open(f"/sys/class/net/{NIC}/statistics/rx_packets") as f: return int(f.read())
    except OSError: return 0


def status():
    mem = 0
    if pid := sh("systemctl", "show", "-p", "MainPID", "--value", "ntopng").stdout.strip().strip("0"):
        try:
            with open(f"/proc/{pid}/status") as f: mem = next((int(l.split()[1]) // 1024 for l in f if l.startswith("VmRSS")), 0)
        except OSError: pass
    d = shutil.disk_usage("/")
    return {"proto": PROTO, "on": running(), "version": sh("dpkg-query", "-W", "-f", "${Version}", "ntopng").stdout.split("-")[0], "memory": mem, "disk": round(100 * d.used / d.total), "packets": packets(), **state}


def power(on):
    if on:
        sh("systemctl", "start", "redis-server")
        sh("ip", "link", "set", NIC, "up")
        r = sh("systemctl", "enable", "--now", "ntopng")
        if r.returncode: raise ValueError("ntopng non parte: " + r.stderr.strip()[-200:])
        return
    sh("systemctl", "disable", "--now", "ntopng")
    sh("ip", "link", "set", NIC, "down")  # senza scheda, il nodo smette anche di copiare
    if os.path.isdir(DATA):
        for n in os.listdir(DATA):
            p = os.path.join(DATA, n)
            shutil.rmtree(p, ignore_errors=True) if os.path.isdir(p) and not os.path.islink(p) else os.unlink(p)
    sh("redis-cli", "FLUSHALL")
    sh("systemctl", "stop", "redis-server")


def update():
    """ntopng dal suo archivio ufficiale, e questo stesso programma dal repository di EzyOpn."""
    on = running()
    if sh("apt-get", "update", "-qq", wait=600).returncode: raise ValueError("l'archivio dei pacchetti non risponde")
    r = sh("apt-get", "install", "-y", "-qq", "-o", "Dpkg::Options::=--force-confold", "--only-upgrade", "ntopng", "ntopng-data", wait=1800)
    if r.returncode: raise ValueError("aggiornamento non riuscito: " + r.stderr.strip()[-200:])
    if not on: sh("systemctl", "disable", "--now", "ntopng")  # il pacchetto lo riaccende da solo
    with urllib.request.urlopen(SOURCE, timeout=30) as f: new = f.read(200_000)
    compile(new, "agent", "exec")
    with open(SELF, "rb") as f: old = f.read()
    if new != old:
        with open(SELF + ".nuovo", "wb") as f: f.write(new)
        os.replace(SELF + ".nuovo", SELF)
        threading.Timer(3, lambda: sh("systemctl", "restart", "ezyopn-plugin")).start()


def background(text, fn, *a):
    if not work.acquire(blocking=False): return False
    state.update(busy=text, error="")
    def go():
        try: fn(*a)
        except Exception as e: state["error"] = str(e)[:300]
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
            if not hmac.compare_digest(self.headers.get("Authorization", "").encode(), b"Bearer " + token.encode()) or not 0 <= n <= 65536:
                self.close_connection = True
                return self.out(401, {"error": "non autorizzato"})
            try:
                b = json.loads(self.rfile.read(n) or b"{}")
                if self.path == "/status": return self.out(200, status())
                if self.path == "/apps": return self.out(200, apps([str(ipaddress.ip_address(i)) for i in b["ips"]][:500]))
                if self.path == "/alerts": return self.out(200, alerts(None if b.get("after") is None else int(b["after"])))
                if self.path == "/power": return self.out(200, {"ok": background("Avvio" if b["on"] is True else "Spengo e cancello", power, b["on"] is True)})
                if self.path == "/update": return self.out(200, {"ok": background("Aggiorno il plugin", update)})
                self.out(404, {"error": "richiesta sconosciuta"})
            except (ValueError, KeyError, TypeError, AttributeError) as e: self.out(422, {"error": str(e)[:200]})
            except (OSError, http.client.HTTPException, sqlite3.Error) as e: self.out(503, {"error": f"ntopng non risponde ({e})"[:200]})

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
    sh("ip", "link", "set", NIC, "up" if sh("systemctl", "is-enabled", "ntopng").stdout.strip() == "enabled" else "down")  # dopo un riavvio Proxmox la accende sempre
    print("plugin pronto", flush=True)
    server().serve_forever()
