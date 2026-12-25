import base64, hashlib, http.client, json, os, re, socket, sqlite3, ssl, subprocess, sys, tempfile, threading, time, unittest, urllib.error, urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from datetime import datetime
from ezyopn import auth, control, ettore, rules, setup, events, filterlog, inventory
from ezyopn.__main__ import Service
from ezyopn.store import Store
from ezyopn.opnsense import Opnsense, OpnError

V4 = "5,,,1000000103,igb1,match,block,in,4,0x0,,64,1234,0,DF,6,tcp,60,192.168.1.51,203.0.113.9,51000,443,0,S,1,,64240,,mss"
V6A = "7,,,1000000105,igb1,match,block,in,6,0x00,0x0,64,udp,17,80,2001:db8::1,2001:db8::2,5353,53,40"
BSD, R5424 = "<134>Dec 25 12:00:00 filterlog[4321]: ", "<134>1 2026-12-25T12:00:00+01:00 fw.casa filterlog 4321 - - "
KEY, SECRET, TOKEN = "k" * 32, "s" * 32, "t" * 32
AUTH = "Basic " + base64.b64encode(f"{KEY}:{SECRET}".encode()).decode()
LEASES = [{"address": "192.168.1.51", "hwaddr": "AA:00:00:00:00:51", "hostname": "Telecamera", "if_descr": "LAN", "state": 0, "mac_info": "Acme"},
          {"address": "192.168.1.99", "hwaddr": "00:00:00:00:00:99", "hostname": "vecchio", "if_descr": "LAN", "state": 2, "mac_info": ""}]


def arp(ip, mac, name="", intf="LAN", **k):
    return {"ip": ip, "mac": mac, "hostname": name, "intf": "igb1", "intf_description": intf, "manufacturer": "", "expired": False, "permanent": False, **k}


ARP = [arp("192.168.1.51", "aa:00:00:00:00:51"), arp("192.168.1.1", "00:00:00:00:00:01", "fw", permanent=True),
       arp("192.168.1.60", "00:00:00:00:00:60", expired=True), arp("198.51.100.1", "00:00:00:00:00:02", intf="WAN")]


def wait(fn, t=12):
    end = time.time() + t
    while time.time() < end:
        if fn(): return True
        time.sleep(0.05)
    return False


class Unit(unittest.TestCase):
    def test_filterlog(self):
        for h in (BSD, R5424):
            e = filterlog.parse(h + V4)
            self.assertEqual((e["src"], e["dst"], e["dport"], e["proto"], e["action"]), ("192.168.1.51", "203.0.113.9", 443, "tcp", "block"))
            e = filterlog.parse(h + V6A)
            self.assertEqual((e["proto"], e["src"], e["dport"]), ("udp", "2001:db8::1", 53))
        for bad in ("", "<1>x sshd[1]: ciao", BSD + "1,2,3", BSD + V4.replace("192.168.1.51", "zzz")):
            self.assertIsNone(filterlog.parse(bad))

    def test_inventory(self):
        norm = lambda ip, mac, name, i: dict(ip=ip, mac=mac, name=name, vendor="", interface=i)
        d, by_ip = inventory.merge([norm("192.168.1.51", "AA:00:00:00:00:51", "Telecamera", "LAN")],
                                   [norm("192.168.1.51", "aa:00:00:00:00:51", "?", "LAN"), norm("198.51.100.1", "00:00:00:00:00:02", "", "WAN")])
        self.assertEqual([x["mac"] for x in d], ["aa:00:00:00:00:51"])
        self.assertEqual((d[0]["name"], d[0]["online"], d[0]["random_mac"]), ("Telecamera", 1, 1))
        self.assertNotIn("\n", inventory.clean("a\nb"))

    def test_cef_escape(self):
        d = {"ip": "192.168.1.7", "mac": "aa:00:00:00:00:07", "name": "x=1 act=pass|y", "random_mac": 1}
        self.assertIn("shost=x\\=1 act\\=pass|y ", events.render(events.new_device(d, "fw"), "cef"))

    def test_only_reads(self):
        with self.assertRaises(OpnError): Opnsense("https://x", KEY, SECRET).get("/api/firewall/filter/apply")
        with self.assertRaises(ValueError): Opnsense("http://x", KEY, SECRET)


class EndToEnd(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.TemporaryDirectory(); d = self.d = self.t.name
        self.cert, self.pk = d + "/c.pem", d + "/k.pem"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=localhost",
                        "-addext", "subjectAltName=DNS:localhost", "-keyout", self.pk, "-out", self.cert], check=True, capture_output=True)
        self.fp = hashlib.sha256(ssl.PEM_cert_to_DER_cert(open(self.cert).read())).hexdigest()
        self.tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); self.tls.load_cert_chain(self.cert, self.pk)
        self.arp, self.seen, me = list(ARP), [], self
        self.posts, self.aliases, self.rules, self.refuse, self.deny = [], {}, {}, False, False

        class H(BaseHTTPRequestHandler):
            def do_GET(s):
                me.seen.append((s.command, s.headers.get("Authorization")))
                data = {"interfaces": {"items": [{"value": "wan", "label": "WAN"}, {"value": "lan", "label": "LAN"}, {"value": "opt1", "label": "IoT"}]}} if "interface_list" in s.path else \
                    {"rows": [{"uuid": k} for k in me.rules]} if "search_rule" in s.path else {"rows": LEASES} if "leases" in s.path else me.arp if "get_arp" in s.path else {"uptime": "1 giorno", "memory": {"total": "100", "used": 40}}
                b = json.dumps(data).encode()
                s.send_response(200); s.send_header("Content-Length", str(len(b))); s.end_headers(); s.wfile.write(b)
            def do_POST(s):
                b = json.loads(s.rfile.read(int(s.headers["Content-Length"]))); p = s.path.split("/"); me.posts.append((s.path, b)); out = {"status": "OK"}
                if me.deny: s.send_response(403); s.send_header("Content-Length", "2"); s.end_headers(); s.wfile.write(b"{}"); return
                if p[-2] in ("set_item", "set_rule") and not re.fullmatch("[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}", p[-1]): out = {"result": "failed"}  # come Type::isUUID
                elif "set_item" in p: me.aliases[p[-1]] = b["alias"]; out = {"result": "saved"}
                elif "set_rule" in p:
                    names = {a["name"] for a in me.aliases.values()} | {"any", "lan", "opt1"}
                    bad = [b["rule"][k] for k in ("source_net", "destination_net") if b["rule"][k] not in names]
                    if bad or me.refuse: out = {"result": "failed", "validations": {"rule.source_net": f"sconosciuto {bad}"}}
                    else: me.rules[p[-1]] = b["rule"]; out = {"result": "saved"}
                elif "toggle_rule" in p:
                    if p[-2] in me.rules: me.rules[p[-2]]["enabled"] = p[-1]; out = {"result": "Enabled" if p[-1] == "1" else "Disabled"}
                    else: out = {"result": "failed"}
                elif "del_rule" in p: out = {"result": "deleted" if me.rules.pop(p[-1], None) else "not found"}
                elif "del_item" in p: out = {"result": "deleted" if me.aliases.pop(p[-1], None) else "not found"}
                elif p[-1] == "reconfigure": out = {"status": "ok"}
                elif p[-1] == "kill_states": out = {"result": "ok", "dropped_states": 2}
                raw = json.dumps(out).encode(); s.send_response(200); s.send_header("Content-Length", str(len(raw))); s.end_headers(); s.wfile.write(raw)
            def log_message(s, *a): pass
        self.pf = HTTPServer(("127.0.0.1", 0), H); self.pf.socket = self.tls.wrap_socket(self.pf.socket, server_side=True)
        threading.Thread(target=self.pf.serve_forever, daemon=True).start()
        self.got, self.srv, self.conns = [], None, []
        with socket.socket() as s: s.bind(("127.0.0.1", 0)); self.port = s.getsockname()[1]

    def siem_up(self):
        srv = self.srv = socket.create_server(("127.0.0.1", self.port))
        def conn(c):
            try:
                c = self.tls.wrap_socket(c, server_side=True); self.conns.append(c)
                for line in c.makefile("rb"): self.got.append(json.loads(line))
            except (OSError, ValueError): pass
        def loop():
            while True:
                try: c, _ = srv.accept()
                except OSError: return
                threading.Thread(target=conn, args=(c,), daemon=True).start()
        threading.Thread(target=loop, daemon=True).start()

    def siem_down(self):
        self.srv.shutdown(socket.SHUT_RDWR); self.srv.close()
        for c in self.conns:
            try: c.shutdown(socket.SHUT_RDWR)
            except OSError: pass
            c.close()
        self.conns.clear()

    def tearDown(self):
        self.pf.shutdown(); self.pf.server_close(); self.t.cleanup()

    def service(self, **extra):
        s = Service({"database": self.d + "/e.db",
                     "opnsense": {"url": f"https://127.0.0.1:{self.pf.server_port}", "fingerprint": self.fp, "name": "Casa", "dhcp": "kea"}, "password_file": self.d + "/pw",
                     "syslog": {"bind": "127.0.0.1", "port": 0, "allow_from": ["127.0.0.1"]},
                     "siem": {"host": "localhost", "port": self.port, "ca_file": self.cert},
                     "api": {"port": 0}, **extra}, KEY, SECRET, TOKEN)
        th = threading.Thread(target=s.run); th.start()
        return s, th

    def test_all(self):
        s, th = self.service()
        try:
            self.assertTrue(wait(lambda: s.last_sync))
            self.assertEqual(s.store.rows("SELECT * FROM alarms"), [])  # primo avvio: nessun allarme
            u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            send = lambda line: u.sendto(line.encode(), s.udp.getsockname())
            # SIEM spento: gli eventi restano in coda
            for _ in range(50): send(BSD + V4)
            send(BSD + V4.replace("block", "pass"))
            self.assertTrue(wait(lambda: s.store.queued() == 50))
            # SIEM acceso: arrivano tutti, col nome del dispositivo
            self.siem_up()
            self.assertTrue(wait(lambda: len(self.got) == 50, 25))
            self.assertEqual(self.got[0]["source"]["domain"], "Telecamera")
            self.assertTrue(wait(lambda: s.store.queued() == 0))
            # il SIEM si riavvia: nessun evento perso
            self.siem_down(); time.sleep(0.5)
            for _ in range(20): send(R5424 + V4)
            self.assertTrue(wait(lambda: s.store.queued() == 20))
            self.siem_up()
            self.assertTrue(wait(lambda: len(self.got) == 70, 25))
            # nuovo dispositivo
            self.arp.append(arp("192.168.1.87", "da:00:00:00:00:87"))
            s.sync()
            self.assertTrue(wait(lambda: any(e["event"]["action"] == "new_device" for e in self.got)))
            s.sync()
            self.assertEqual(len(s.store.rows("SELECT * FROM alarms")), 1)
            # API
            base = f"http://127.0.0.1:{s.web[0].server_port}/api/"
            with self.assertRaises(urllib.error.HTTPError) as c: urllib.request.urlopen(base + "devices")
            self.assertEqual(c.exception.code, 401); c.exception.close()
            def get(p):
                with urllib.request.urlopen(urllib.request.Request(base + p, headers={"Authorization": "Bearer " + TOKEN})) as r: return json.load(r)
            self.assertEqual(len(get("devices")), 2)
            st = get("status")
            self.assertEqual((st["blocked_since_start"], st["siem"]["sent"], st["firewall"]["connected"]), (70, 71, True))
            self.assertEqual(set(self.seen), {("GET", AUTH)})
            u.close()
        finally:
            s.stop.set(); th.join(20); self.siem_down() if self.srv else None
        self.assertFalse(th.is_alive())

    def call(self, port, method, path, body=None, **h):
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        h = {k.replace("_", "-"): v for k, v in h.items()}
        if body is not None: h.setdefault("Content-Type", "application/json"); body = json.dumps(body)
        c.request(method, path, body, h); r = c.getresponse(); data = r.read(); c.close()
        return r.status, (json.loads(data) if "json" in r.headers["Content-Type"] and data else data), r.headers

    def jwt(self, **over):
        b = lambda x: base64.urlsafe_b64encode(x).rstrip(b"=").decode()
        head = {"alg": over.pop("alg", "RS256"), "kid": over.pop("kid", "k1")}
        c = {"aud": ["aud1"], "iss": "https://t.cloudflareaccess.com", "exp": time.time() + 60, "email": "Max@Esempio.it", **over}
        d = b(json.dumps(head).encode()) + "." + b(json.dumps(c).encode())
        s = subprocess.run(["openssl", "dgst", "-sha256", "-sign", self.pk], input=d.encode(), capture_output=True, check=True).stdout
        return d + "." + b(s)

    def certs(self):
        m = subprocess.run(["openssl", "rsa", "-in", self.pk, "-noout", "-modulus"], capture_output=True, text=True, check=True).stdout
        n = bytes.fromhex(m.strip().split("=")[1])
        return {"keys": [{"kid": "k1", "kty": "RSA", "n": base64.urlsafe_b64encode(n).rstrip(b"=").decode(), "e": "AQAB"}]}

    def test_access_signature(self):
        a = auth.Access("t.cloudflareaccess.com", "aud1", ["max@esempio.it"], self.certs)
        good = self.jwt()
        self.assertEqual(a.email(good), "max@esempio.it")
        bad = [self.jwt(aud=["altro"]), self.jwt(exp=time.time() - 1), self.jwt(iss="https://x.cloudflareaccess.com"), self.jwt(email="altro@esempio.it"),
               self.jwt(alg="none"), self.jwt(alg="HS256"), self.jwt(kid="k2"), good.rsplit(".", 1)[0] + ".", good[:-6] + "AAAAAA", "", "a.b.c"]
        h, p, sig = good.split(".")
        bad.append(".".join([h, base64.urlsafe_b64encode(json.dumps({"aud": "aud1", "email": "max@esempio.it", "iss": a.iss, "exp": 9e9}).encode()).decode(), sig]))
        for t in bad: self.assertIsNone(a.email(t), t)
        for args in (("evil.com", "x", ["a"]), ("t.cloudflareaccess.com", "", ["a"]), ("t.cloudflareaccess.com", "x", [])):
            with self.assertRaises(ValueError): auth.Access(*args)

    def test_web(self):
        auth.write_password(self.d + "/pw", "password-di-prova")
        s, th = self.service(access={"enabled": True, "port": 0, "team": "t.cloudflareaccess.com", "aud": "aud1", "emails": ["max@esempio.it"]})
        try:
            self.assertTrue(wait(lambda: s.last_sync))
            local, tun = (w.server_port for w in s.web)
            # ingresso locale: pagina pubblica, dati no, tunnel rifiutato
            st, page, hd = self.call(local, "GET", "/")
            self.assertEqual((st, b"EzyOpn" in page, "default-src 'self'" in hd["Content-Security-Policy"]), (200, True, True))
            for p in ("/api/home", "/api/devices", "/api/alarms", "/api/status", "/api/device?mac=x"): self.assertEqual(self.call(local, "GET", p)[0], 401)
            for p in ("/../auth.py", "/auth.py", "/font-LICENSE.txt"): self.assertIn(self.call(local, "GET", p)[0], (401, 404))
            self.assertEqual(self.call(local, "GET", "/", Cf_Ray="1")[0], 403)
            self.assertEqual(self.call(local, "POST", "/api/alarm", {"id": 1})[0], 401)
            # accesso
            self.assertEqual(self.call(local, "POST", "/api/login", {"password": "no"})[0], 401)
            self.assertEqual(self.call(local, "POST", "/api/login", {"password": "password-di-prova"}, Origin="https://altro.it")[0], 403)
            self.assertEqual(self.call(local, "POST", "/api/login", {"password": "password-di-prova"}, Content_Type="text/plain")[0], 403)
            st, _, hd = self.call(local, "POST", "/api/login", {"password": "password-di-prova"})
            self.assertEqual(st, 200); self.assertIn("HttpOnly; SameSite=Strict", hd["Set-Cookie"])
            ck = {"Cookie": hd["Set-Cookie"].split(";")[0]}
            # blocchi, nome personale, allarmi
            u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            for _ in range(3): u.sendto((BSD + V4).encode(), s.udp.getsockname())
            u.close()
            self.assertTrue(wait(lambda: self.call(local, "GET", "/api/home", **ck)[1]["hours"][-1]["n"] == 3))
            mac = "aa:00:00:00:00:51"
            self.assertEqual(self.call(local, "GET", "/api/device?mac=" + mac, **ck)[1]["destinations"], [{"dst": "203.0.113.9", "port": 443, "n": 3}])
            self.assertEqual(self.call(local, "POST", "/api/device", {"mac": mac, "name": "Ingresso"}, **ck)[0], 200)
            self.arp.append(arp("192.168.1.87", "da:00:00:00:00:87")); s.sync()
            self.assertEqual(s.by_ip["192.168.1.51"]["name"], "Ingresso")
            a = self.call(local, "GET", "/api/alarms", **ck)[1]
            self.assertEqual((len(a), a[0]["handled"]), (1, 0))
            self.assertEqual(self.call(local, "POST", "/api/alarm", {"id": a[0]["id"]}, **ck)[0], 200)
            self.assertEqual(self.call(local, "GET", "/api/home", **ck)[1]["alarms"], 0)
            self.assertEqual(self.call(local, "GET", "/api/device", **ck)[0], 400)
            self.assertEqual(self.call(local, "GET", "/api/device?mac=no", **ck)[0], 404)
            # ingresso del tunnel: senza firma niente, con la firma serve comunque la password
            for k in (s.web[1].RequestHandlerClass,):
                next(c.cell_contents for c in k.gate.__closure__ if isinstance(c.cell_contents, auth.Access)).fetch = self.certs
            self.assertEqual(self.call(tun, "GET", "/")[0], 403)
            self.assertEqual(self.call(tun, "GET", "/api/home", **ck)[0], 403)
            self.assertEqual(self.call(tun, "GET", "/api/status", Authorization="Bearer " + TOKEN)[0], 403)
            j = {"Cf_Access_Jwt_Assertion": self.jwt(), "Cf_Ray": "1"}
            self.assertEqual(self.call(tun, "GET", "/", **j)[0], 200)
            self.assertEqual(self.call(tun, "GET", "/api/home", **j)[0], 401)
            st, _, hd = self.call(tun, "POST", "/api/login", {"password": "password-di-prova"}, **j)
            self.assertEqual(st, 200); self.assertIn("; Secure", hd["Set-Cookie"])
            # uscita, cambio password, troppi tentativi
            self.assertEqual(self.call(local, "POST", "/api/logout", {}, **ck)[0], 200)
            self.assertEqual(self.call(local, "GET", "/api/home", **ck)[0], 401)
            ck2 = {"Cookie": hd["Set-Cookie"].split(";")[0], **j}
            self.assertEqual(self.call(tun, "GET", "/api/home", **ck2)[0], 200)
            auth.write_password(self.d + "/pw", "un-altra-password")
            self.assertEqual(self.call(tun, "GET", "/api/home", **ck2)[0], 401)
            for _ in range(5): self.call(local, "POST", "/api/login", {"password": "no"})
            self.assertEqual(self.call(local, "POST", "/api/login", {"password": "un-altra-password"})[0], 429)
        finally:
            s.stop.set(); th.join(20)
        self.assertFalse(th.is_alive())

    def test_setup(self):
        from unittest import mock
        d = self.d + "/etc"; os.mkdir(d); root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        text = open(root + "/deploy/ezyopn.toml.example").read().replace('database =', f'password_file = "{d}/password"\ndatabase =')
        with open(d + "/ezyopn.toml", "w") as f: f.write(text)
        with open(d + "/secrets.env", "w") as f: f.write("EZYOPN_API_KEY=\nEZYOPN_API_SECRET=\nEZYOPN_APP_TOKEN=resta\n")
        typed = iter([f"127.0.0.1:{self.pf.server_port}", "s", "siem.lan", "tcp", "x", "1514", "cef"])
        hidden = iter(["corta", "x", KEY, SECRET, "breve", "password-di-prova", "diversa-diversa", "password-di-prova", "password-di-prova"])
        with mock.patch("builtins.input", lambda q: next(typed)), mock.patch("getpass.getpass", lambda q: next(hidden)), mock.patch("subprocess.run") as run, mock.patch("builtins.print"):
            setup.run(d + "/ezyopn.toml")
        self.assertEqual(run.call_args.args[0], ["systemctl", "restart", "ezyopn"])
        import tomllib
        c = tomllib.load(open(d + "/ezyopn.toml", "rb"))
        self.assertEqual((c["opnsense"]["fingerprint"], c["opnsense"]["dhcp"], c["syslog"]["allow_from"]), (self.fp, "none", ["127.0.0.1"]))
        self.assertEqual([c["siem"][k] for k in ("enabled", "host", "port", "protocol", "format", "max_queue")], [True, "siem.lan", 1514, "tcp", "cef", 200000])
        self.assertIn("# newline oppure octet", open(d + "/ezyopn.toml").read())
        env = open(d + "/secrets.env").read()
        self.assertEqual(env, f"EZYOPN_API_KEY='{KEY}'\nEZYOPN_API_SECRET='{SECRET}'\nEZYOPN_APP_TOKEN=resta\n")
        self.assertEqual(os.stat(d + "/secrets.env").st_mode & 0o777, 0o600)
        with self.assertRaises(ValueError): setup.set_secrets("", {"K": "a" * 20 + "'; rm"})

    def test_setup_later(self):
        from unittest import mock
        with mock.patch("builtins.input", lambda q: "dopo"), mock.patch("builtins.print"), mock.patch("subprocess.run") as run:
            setup.run(self.d + "/non-esiste.toml")
        run.assert_not_called()

    def test_https_without_siem(self):
        auth.write_password(self.d + "/pw", "password-di-prova")
        s, th = self.service(siem={"enabled": False}, api={"port": 0, "cert_file": self.cert, "key_file": self.pk})
        try:
            self.assertTrue(wait(lambda: s.last_sync)); port = s.web[0].server_port
            slow = socket.create_connection(("127.0.0.1", port))  # un client muto non deve bloccare gli altri
            c = http.client.HTTPSConnection("localhost", port, timeout=5, context=ssl.create_default_context(cafile=self.cert))
            c.request("POST", "/api/login", json.dumps({"password": "password-di-prova"}), {"Content-Type": "application/json"})
            r = c.getresponse(); r.read(); self.assertIn("; Secure", r.headers["Set-Cookie"]); c.close(); slow.close()
            self.arp.append(arp("192.168.1.87", "da:00:00:00:00:87")); s.sync()
            self.assertEqual((s.store.queued(), s.status()["siem"]), (0, {"enabled": False}))
        finally:
            s.stop.set(); th.join(20)

    CAM, TV = "aa:00:00:00:00:51", "00:00:00:00:00:42"

    def controlled(self, **extra):
        self.arp.append(arp("192.168.1.42", self.TV, "TV", "IoT"))
        s, th = self.service(control={"enabled": True}, siem={"enabled": False}, **extra)
        self.assertTrue(wait(lambda: s.last_sync and s.control.ready, 20))
        return s, th

    def by_name(self, part): return next((a for a in self.aliases.values() if a["name"].endswith(part)), None)

    def test_hold_and_rules(self):
        s, th = self.controlled()
        c = s.control
        try:
            self.assertEqual([(r["action"], r["sequence"], r["interface"], r["interfacenot"]) for r in self.rules.values()], [("block", "1", "wan", "1"), ("block", "2", "wan", "1")])
            c.hold(self.TV, "pause", 30)
            self.assertEqual(self.by_name("_pause")["content"], self.TV)
            self.assertIn(("/api/diagnostics/firewall/kill_states", {"filter": "192.168.1.42"}), self.posts)
            c.hold(self.TV, "block")
            self.assertEqual((self.by_name("_pause")["content"], self.by_name("_block")["content"]), (control.NOBODY, self.TV))
            self.deny = True  # OPNsense rifiuta: lo stato resta quello di prima
            with self.assertRaises(OpnError): c.hold(self.TV, None)
            self.deny = False
            self.assertEqual(s.device({"mac": self.TV})["hold"], "block")
            c.hold(self.TV, None); c.hold(self.TV, "pause", 1)
            s.store.write("UPDATE holds SET until=1"); c.tick()
            self.assertEqual((s.store.rows("SELECT * FROM holds"), self.by_name("_pause")["content"]), ([], control.NOBODY))
            # regola: creata in prova, si spegne senza conferma
            spec = {"action": "block", "who": {"type": "devices", "macs": [self.TV]}, "what": {"type": "address", "list": ["203.0.113.0/24"]}, "ports": "web", "when": None}
            n = c.add(spec)["id"]
            rid = c._id(f"rule:r{n}")
            self.assertEqual((self.rules[rid]["enabled"], self.rules[rid]["protocol"], self.by_name("_port")["content"], self.by_name("_dst")["type"]), ("1", "TCP/UDP", "80\n443", "network"))
            with self.assertRaises(rules.RuleError): c.add(spec)
            s.store.write("UPDATE rules SET trial_until=1"); c.tick()
            self.assertEqual((self.rules[rid]["enabled"], c.list()[0]["active"]), ("0", False))
            with self.assertRaises(rules.RuleError): c.confirm(n)
            c.toggle(n, True); c.confirm(n); s.store.write("UPDATE rules SET created=1"); c.tick()
            self.assertEqual((self.rules[rid]["enabled"], c.list()[0]["trial_left"]), ("1", None))
            # orari
            m = c.add({**spec, "what": {"type": "internet"}, "ports": "all", "when": {"days": [0, 1, 2, 3, 4, 5, 6], "from": "00:00", "to": "23:59"}})["id"]
            c.confirm(m)
            self.assertEqual(self.rules[c._id(f"rule:r{m}")]["destination_not"], "1")
            s.store.write("UPDATE rules SET spec=replace(spec,'\"to\": \"23:59\"','\"to\": \"00:01\"') WHERE id=?", (m,))
            if datetime.now(c.tz).strftime("%H:%M") >= "00:01":
                c.tick(); self.assertEqual(self.rules[c._id(f"rule:r{m}")]["enabled"], "0")
            # rifiuto a meta': nessun residuo
            before = (len(self.rules), len(self.aliases)); self.refuse = True
            with self.assertRaises(OpnError): c.add({**spec, "ports": "22"})
            self.refuse = False
            self.assertEqual(((len(self.rules), len(self.aliases)), len(c.list())), (before, 2))
            del self.rules[rid]; self.assertTrue(next(r for r in c.list() if r["id"] == n)["missing"])
            c.delete(n); self.assertEqual(len(c.list()), 1)
            self.assertTrue(s.rules_page(None)["history"])
            c.remove_all(); self.assertEqual((self.rules, self.aliases), ({}, {}))
        finally:
            s.stop.set(); th.join(20)

    def world(self):
        d = lambda mac, ip, net: dict(mac=mac, ip=ip, interface=net, name=ip, vendor="")
        return rules.World([d(self.CAM, "192.168.1.51", "LAN"), d(self.TV, "192.168.1.42", "IoT"), d("00:00:00:00:00:10", "192.168.1.10", "LAN"), d("00:00:00:00:00:01", "192.168.1.1", "LAN")],
                           {"lan": "LAN", "opt1": "IoT"}, "192.168.1.1", "00:00:00:00:00:10", "LAN", lambda h: {"nas.casa.it": {"192.168.1.1"}, "esempio.it": {"203.0.113.5"}}[h])

    def test_rule_checks(self):
        w = self.world()
        dev, net = lambda *m: {"type": "devices", "macs": list(m)}, lambda n: {"type": "network", "net": n}
        inet, addr = {"type": "internet"}, lambda *a: {"type": "address", "list": list(a)}
        ok = lambda who, what, act="block", **k: rules.check({"action": act, "who": who, "what": what, **k}, w)
        self.assertEqual(rules.sentence(ok(dev(self.TV), inet, when={"days": [0, 1, 2, 3, 4], "from": "22:00", "to": "07:00"}), w), "Blocca Internet per 192.168.1.42, lun-ven 22:00–07:00")
        self.assertEqual(ok(net("opt1"), addr("esempio.it", "203.0.113.9"))["what"]["list"], ["203.0.113.9", "esempio.it"])
        ok(dev(self.CAM), net("opt1"), "pass"); ok(net("lan"), net("opt1")); ok(net("opt1"), addr("192.168.1.1"), "pass")
        bad = [(dev(), inet), (dev("ff"), inet), (dev("00:00:00:00:00:10"), inet), (dev("00:00:00:00:00:01"), inet), (net("wan"), inet), (net("lan"), net("lan")), (dev(self.CAM), net("lan")),
               (net("opt1"), addr("192.168.1.0/24")), (net("opt1"), addr("192.168.1.1")), (net("opt1"), addr("nas.casa.it")), (net("opt1"), addr("0.0.0.0/0")), (net("opt1"), addr("x; rm")), (net("opt1"), addr()), ({}, inet)]
        for a, b in bad:
            with self.assertRaises(rules.RuleError, msg=(a, b)): ok(a, b)
        for k in ({"ports": "0"}, {"ports": "70000"}, {"ports": "9-2"}, {"ports": "a"}, {"when": {"days": [], "from": "01:00", "to": "02:00"}}, {"when": {"days": [1], "from": "25:00", "to": "02:00"}}):
            with self.assertRaises(rules.RuleError, msg=k): ok(dev(self.TV), inet, **k)
        night = {"days": [4], "from": "22:00", "to": "07:00"}  # venerdi' sera
        self.assertEqual([rules.in_window(night, datetime(2026, 12, d, h)) for d, h in ((25, 21), (25, 23), (26, 6), (26, 8), (26, 23), (25, 3))], [False, True, True, False, False, False])

    def test_ettore(self):
        w, ids = self.world(), {1: self.CAM, 2: self.TV}
        rule = lambda **k: json.dumps({"reply": "ok", "proposal": "rule", "rule": {"action": "block", "devices": [2], "network": "", "to": "internet", "to_network": "", "addresses": [], "ports": "all", "days": [], "from": "22:00", "until": "07:00", **k}})
        a = ettore.Ettore.read("<think>{boh}</think>```json\n" + rule() + "\n```", ids, w)
        self.assertEqual(a["rule"]["sentence"], "Blocca Internet per 192.168.1.42, ogni giorno 22:00–07:00")
        for t in (rule(devices=[9]), rule(devices=[], network="wan"), rule(to="address", addresses=["192.168.1.1"]), '{"reply":"x","proposal":"rule"}', '{"reply":"x","proposal":"pause","pause":{"device":"a"}}'):
            a = ettore.Ettore.read(t, ids, w); self.assertNotIn("rule", a); self.assertNotIn("pause", a); self.assertIn("note", a)
        self.assertEqual(ettore.Ettore.read("solo testo", ids, w), {"reply": "solo testo"})
        self.assertEqual(ettore.Ettore.read('{"reply":"r","proposal":"pause","pause":{"device":2,"minutes":60}}', ids, w)["pause"]["mac"], self.TV)
        with self.assertRaises(ValueError): ettore.Ettore({"url": "http://192.168.1.5:11434"}, "chiave")
        # dal servizio, con un Ollama simulato
        asked, me = [], self
        class O(BaseHTTPRequestHandler):
            def do_POST(s):
                b = json.loads(s.rfile.read(int(s.headers["Content-Length"]))); asked.append(b)
                raw = json.dumps({"message": {"content": '{"reply":"Metto in pausa?","proposal":"pause","pause":{"device":1,"minutes":60}}'}}).encode()
                s.send_response(200); s.send_header("Content-Length", str(len(raw))); s.end_headers(); s.wfile.write(raw)
            def log_message(s, *a): pass
        o = HTTPServer(("127.0.0.1", 0), O); threading.Thread(target=o.serve_forever, daemon=True).start()
        s, th = self.controlled(ai={"enabled": True, "url": f"http://127.0.0.1:{o.server_port}", "model": "prova"})
        try:
            n = len(self.posts)
            a = s.ask({"turns": [{"role": "user", "content": "pausa"}]})
            self.assertIn(a["pause"]["mac"], (self.TV, self.CAM)); self.assertEqual(len(self.posts), n)  # propone soltanto
            sent = json.dumps(asked[0]); self.assertIn("format", asked[0])
            for secret in (self.TV, self.CAM, KEY, TOKEN): self.assertNotIn(secret, sent)
        finally:
            s.stop.set(); th.join(20); o.shutdown(); o.server_close()

    def test_remote_changes_ask_password(self):
        auth.write_password(self.d + "/pw", "password-di-prova")
        s, th = self.controlled(access={"enabled": True, "port": 0, "team": "t.cloudflareaccess.com", "aud": "aud1", "emails": ["max@esempio.it"]})
        try:
            local, tun = (w.server_port for w in s.web)
            next(c.cell_contents for c in s.web[1].RequestHandlerClass.gate.__closure__ if isinstance(c.cell_contents, auth.Access)).fetch = self.certs
            j = {"Cf_Access_Jwt_Assertion": self.jwt()}
            ck = {**j, "Cookie": self.call(tun, "POST", "/api/login", {"password": "password-di-prova"}, **j)[2]["Set-Cookie"].split(";")[0]}
            body = {"mac": self.TV, "mode": "pause", "minutes": 5}
            self.assertEqual(self.call(tun, "POST", "/api/hold", body, **ck)[0], 200)
            s.store.write("UPDATE sessions SET fresh=1")
            st, a, _ = self.call(tun, "POST", "/api/hold", body, **ck); self.assertEqual((st, a["reauth"]), (403, True))
            self.assertEqual(self.call(local, "POST", "/api/hold", body, **ck)[0], 200)
            self.assertEqual(self.call(tun, "POST", "/api/reauth", {"password": "no"}, **ck)[0], 403)
            self.assertEqual(self.call(tun, "POST", "/api/reauth", {"password": "password-di-prova"}, **ck)[0], 200)
            self.assertEqual(self.call(tun, "POST", "/api/hold", body, **ck)[0], 200)
            self.assertEqual(self.call(local, "POST", "/api/hold", {**body, "mac": "x"}, **ck)[0], 422)
            self.assertEqual(self.call(local, "POST", "/api/hold", body, Authorization="Bearer " + TOKEN)[0], 401)  # il token degli script legge soltanto
        finally:
            s.stop.set(); th.join(20)

    def test_enable_on_old_config(self):
        from unittest import mock
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with open(root + "/deploy/ezyopn.toml.example") as f: text = f.read().split("[control]")[0]
        p = self.d + "/ezyopn.toml"
        with open(p, "w") as f: f.write(text.replace("https://192.168.1.1", f"https://127.0.0.1:{self.pf.server_port}").replace('fingerprint = ""', f'fingerprint = "{self.fp}"'))
        typed = iter(["s", "wan"])
        with mock.patch("builtins.input", lambda q: next(typed)), mock.patch("builtins.print"), mock.patch("subprocess.run"), mock.patch.object(setup, "_caps", lambda c: None), \
                mock.patch.dict(os.environ, {"EZYOPN_API_KEY": KEY, "EZYOPN_API_SECRET": SECRET}):
            setup.enable_control(p)
        import tomllib
        with open(p, "rb") as f: self.assertEqual(tomllib.load(f)["control"], {"enabled": True, "wan": "wan", "timezone": "Europe/Rome"})

    def test_upgrade_and_cap(self):
        p = self.d + "/old.db"; db = sqlite3.connect(p)
        db.executescript("""CREATE TABLE devices(mac TEXT PRIMARY KEY, ip TEXT, name TEXT, vendor TEXT, interface TEXT, online INTEGER, random_mac INTEGER, first_seen REAL, last_seen REAL);
            CREATE TABLE alarms(id INTEGER PRIMARY KEY, ts REAL, kind TEXT, mac TEXT, message TEXT);
            INSERT INTO devices VALUES('aa:00:00:00:00:51','1','n','','LAN',1,0,1,1); INSERT INTO alarms VALUES(1,1,'new_device','x','m');"""); db.close()
        for _ in range(2): st = Store(p)
        self.assertEqual((st.rows("SELECT custom_name c FROM devices"), st.rows("SELECT handled h FROM alarms")), ([{"c": ""}], [{"h": 0}]))
        st.count_blocks([("m", f"10.0.0.{i % 250}", i) for i in range(5000)])
        self.assertEqual(st.one("SELECT COUNT(*) c, SUM(n) n FROM blocks"), {"c": 301, "n": 5000})

    def test_bad_answer_is_an_error(self):
        self.arp = {"errore": 1}
        with self.assertRaises(OpnError): Opnsense(f"https://127.0.0.1:{self.pf.server_port}", KEY, SECRET, fingerprint=self.fp).arp()

    def test_wrong_certificate(self):
        with self.assertRaises(OpnError): Opnsense(f"https://127.0.0.1:{self.pf.server_port}", KEY, SECRET, fingerprint="0" * 64).arp()
        self.assertEqual(self.seen, [])  # la chiave non e' mai partita


if __name__ == "__main__":
    unittest.main()
