"""App web e API. Due ingressi: locale, e per il tunnel (solo richieste firmate da Access)."""
import functools, gzip, hmac, json, logging, os, ssl
from http.cookies import CookieError, SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from . import lang
from .auth import NeedCode
from .ettore import AiError
from .inventory import plain
from .opnsense import OpnError
from .rules import RuleError

log = logging.getLogger("web")
WEB = os.path.join(os.path.dirname(os.path.abspath(__file__)), "web")
FILES = {"/": ("index.html", "text/html; charset=utf-8"), "/app.js": ("app.js", "text/javascript; charset=utf-8"), "/lang.js": ("lang.js", "text/javascript; charset=utf-8"),
         "/more.js": ("more.js", "text/javascript; charset=utf-8"), "/globe.js": ("globe.js", "text/javascript; charset=utf-8"), "/world.json": ("world.json", "application/json"),
         "/app.css": ("app.css", "text/css; charset=utf-8"), "/font.woff2": ("font.woff2", "font/woff2"),
         "/manifest.json": ("manifest.json", "application/manifest+json"),
         "/icon.svg": ("icon.svg", "image/svg+xml"), "/icon-180.png": ("icon-180.png", "image/png"), "/icon-512.png": ("icon-512.png", "image/png")}
HEAD = {"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer",
        "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"}
COOKIE = "ezyopn"
# il terminale scrive da se' i propri stili: lo permette solo la sua pagina
TERM_HEAD = {**HEAD, "Content-Security-Policy": HEAD["Content-Security-Policy"] + "; style-src 'self' 'unsafe-inline'"}
TERM = {"/console": ("console.html", "text/html; charset=utf-8"), "/console.js": ("console.js", "text/javascript; charset=utf-8"), "/console.css": ("console.css", "text/css; charset=utf-8"), "/xterm.js": ("xterm.js", "text/javascript; charset=utf-8"),
        "/xterm.css": ("xterm.css", "text/css; charset=utf-8"), "/addon-fit.js": ("addon-fit.js", "text/javascript; charset=utf-8")}


@functools.lru_cache(2)
def words(now):
    """(plain, compressed): the language in use and, for English, the book."""
    with open(lang.FILE, encoding="utf-8") as f: b = f"const LANG={json.dumps(now)},WORDS={json.dumps(json.load(f) if now == 'en' else {}, ensure_ascii=False, separators=(',', ':'))};".encode()
    return b, gzip.compress(b)


def make(bind, port, token, login, reads, writes, access=None, tls=None, guarded=(), private=(), ha=None, mcp=None, console=None):
    if access or not tls and bind != "127.0.0.1": console = None  # mai da Internet, mai in chiaro
    near, far = not access and bool(tls or bind == "127.0.0.1"), "Il recupero funziona solo dalla rete di casa o dalla VPN, con https."
    class H(BaseHTTPRequestHandler):
        server_version, sys_version, timeout = "EzyOpn", "", 15

        def gate(self):
            if access:
                if access.email(self.headers.get("Cf-Access-Jwt-Assertion", "")): return True
                self.out(403, {"error": "Accesso non verificato da Cloudflare Access"})
                return False
            if self.headers.get("Cf-Ray") or self.headers.get("Cf-Connecting-Ip"):
                log.warning("tunnel collegato all'ingresso locale: richiesta rifiutata, usa la porta della sezione [access]")
                self.out(403, {"error": "Ingresso locale: il tunnel deve usare la porta di [access]"})
                return False
            return True

        def session(self):
            try: c = SimpleCookie(self.headers.get("Cookie", "")).get(COOKIE)
            except CookieError: return ""
            return c.value if c else ""

        def bearer(self, want):
            return bool(want) and hmac.compare_digest(self.headers.get("Authorization", "").encode(), f"Bearer {want}".encode())

        def do_GET(self):
            if not self.gate(): return
            u = urlsplit(self.path)
            if u.path in FILES:
                name, kind = FILES[u.path]
                with open(os.path.join(WEB, name), "rb") as f: return self.out(200, f.read(), kind)
            if u.path == "/words.js":
                small = "gzip" in self.headers.get("Accept-Encoding", "")
                return self.out(200, words(lang.current)[small], "text/javascript; charset=utf-8", head={**HEAD, "Vary": "Accept-Encoding", **({"Content-Encoding": "gzip"} if small else {})})
            if u.path in TERM and console:
                name, kind = TERM[u.path]
                with open(os.path.join(WEB, name), "rb") as f: return self.out(200, f.read(), kind, head=TERM_HEAD)
            if u.path.startswith("/api/console") and console:  # serve l'accesso dall'app: il token non basta
                if not login.valid(self.session()): return self.out(401, {"error": "accesso richiesto"})
                if u.path == "/api/console": return self.out(200, console.view())
                return self.pour() if u.path == "/api/console/stream" else self.out(404, {"error": "non trovato"})
            query = {k: x[0] for k, x in parse_qs(u.query).items()}
            if u.path == "/api/ha" and ha: return self.reply(ha[1], query) if self.bearer(ha[0]) else self.out(401, {"error": "token non valido"})
            if u.path == "/mcp": return self.out(405, {"error": "solo POST"})
            if not self.bearer(token) and not login.valid(self.session()):
                return self.out(401, {"error": "accesso richiesto", "password_set": login.ready(), "recover": near and login.lost.on()})
            if v := reads.get(u.path): return self.reply(v, query)
            self.out(404, {"error": "non trovato"})

        def do_POST(self):
            if not self.gate(): return
            # il corpo JSON e l'origine uguale impediscono ad altri siti di agire al posto tuo
            origin = self.headers.get("Origin")
            if self.headers.get_content_type() != "application/json" or (origin and urlsplit(origin).netloc != self.headers.get("Host")):
                return self.out(403, {"error": "richiesta non ammessa"})
            try:
                n = int(self.headers.get("Content-Length", ""))
                if not 0 < n <= 32768: raise ValueError
                body = json.loads(self.rfile.read(n))
                if not isinstance(body, dict): raise ValueError
            except ValueError: return self.out(400, {"error": "richiesta non valida"})
            if self.path == "/mcp" and mcp:
                if not self.bearer(mcp[0]):
                    mcp[2]("refused")
                    return self.out(401, {"error": "token non valido"})
                code, r = mcp[1](body, self.headers)
                return self.out(code, r) if r is not None else self.out(code, b"")
            u = urlsplit(self.path)
            if u.path == "/api/ha" and ha: return self.reply(lambda b: ha[2]({k: x[0] for k, x in parse_qs(u.query).items()}, b), body) if self.bearer(ha[0]) else self.out(401, {"error": "token non valido"})
            if self.path == "/api/login":
                try: r = login.attempt(str(body.get("password", "")), code=body.get("code"))
                except NeedCode as e: return self.out(401, {"error": str(e), "code": True, "wrong": e.wrong})
                if r is None: return self.out(401, {"error": "Password errata"})
                if isinstance(r, int): return self.out(429, {"error": f"Troppi tentativi. Riprova tra {r} secondi"})
                return self.out(200, {"ok": True}, cookie=self.cookie(r, 7 * 86400))
            if self.path in ("/api/password", "/api/password/new"):  # anche senza essere entrati: chiedono la password di adesso, o il codice di ntfy
                lost = self.path != "/api/password"
                if lost and not near: return self.out(403, {"error": far})
                try: tok = login.recover(body) if lost else login.change(body, self.session())
                except NeedCode as e: return self.out(422, {"error": str(e), "code": True, "wrong": e.wrong})
                except RuleError as e: return self.out(422, {"error": str(e)})
                except (KeyError, ValueError): return self.out(400, {"error": "richiesta non valida"})
                return self.out(200, {"ok": True}, cookie=self.cookie(tok, 7 * 86400))
            if self.path == "/api/password/lost":
                return self.reply(lambda b: {"page": login.lost.begin()}, body) if near else self.out(403, {"error": far})
            if not login.valid(self.session()): return self.out(401, {"error": "accesso richiesto"})
            if console and self.path in ("/api/console/open", "/api/console/input", "/api/console/size", "/api/console/close"):
                return self.reply(lambda b: getattr(console, self.path.rpartition("/")[2])(b, self.session()), body)
            if self.path == "/api/twofa": return self.reply(lambda b: login.two_step(b, self.session()), body)
            if self.path == "/api/password/recovery": return self.reply(lambda b: login.recovery(b, self.session()), body)
            if self.path == "/api/logout":
                login.logout(self.session())
                return self.out(200, {"ok": True}, cookie=self.cookie("", 0))
            if self.path == "/api/reauth":
                r = login.attempt(str(body.get("password", "")), renew=self.session(), two=False)  # la sessione e' gia' nata con il codice
                if r is None: return self.out(403, {"error": "Password errata", "reauth": True})
                if isinstance(r, int): return self.out(429, {"error": f"Troppi tentativi. Riprova tra {r} secondi"})
                return self.out(200, {"ok": True})
            if self.path in private:  # una chiave: mai da Internet, mai in chiaro, e solo con la password digitata da poco
                if access or not tls and bind != "127.0.0.1": return self.out(403, {"error": "Per sicurezza la chiave si scrive solo dalla rete di casa o dalla VPN, con https."})
                if not login.fresh(self.session()): return self.out(403, {"error": "Conferma con la password", "reauth": True})
            if access and self.path in guarded and not login.fresh(self.session()):  # da fuori casa, le modifiche chiedono di nuovo la password
                return self.out(403, {"error": "Conferma con la password", "reauth": True})
            if v := writes.get(self.path): return self.reply(v, body)
            self.out(404, {"error": "non trovato"})

        def cookie(self, v, age):
            return f"{COOKIE}={v}; Path=/; Max-Age={age}; HttpOnly; SameSite=Strict" + ("; Secure" if access or tls else "")

        def pour(self):
            try: parts = console.stream(self.headers.get("X-Console", ""))
            except RuleError as e: return self.out(422, {"error": str(e)})
            try:
                self.send_response(200)
                for k, v in HEAD.items(): self.send_header(k, v)
                self.send_header("Content-Type", "application/octet-stream")
                self.end_headers()
                for b in parts:
                    self.wfile.write(b)
                    self.wfile.flush()
            except OSError: pass  # la pagina si e' chiusa
            finally: parts.close()

        def reply(self, fn, arg):
            try: r = fn(arg)
            except (RuleError, AiError) as e: return self.out(422, {"error": plain(e)})
            except OpnError as e: return self.out(502, {"error": plain(f"OPNsense: {e}")})
            except (KeyError, ValueError, TypeError): return self.out(400, {"error": "richiesta non valida"})
            except Exception:
                log.exception("errore su %s", urlsplit(self.path).path)
                return self.out(500, {"error": "errore interno"})
            if isinstance(r, tuple): return self.out(200, r[1], "application/octet-stream", name=r[0])
            self.out(200, r) if r is not None else self.out(404, {"error": "non trovato"})

        def out(self, code, data, kind="application/json; charset=utf-8", cookie=None, name=None, head=HEAD):
            b = data if isinstance(data, bytes) else json.dumps(data, ensure_ascii=False).encode()
            self.send_response(code)
            for k, v in head.items(): self.send_header(k, v)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(b)))
            if cookie: self.send_header("Set-Cookie", cookie)
            if name: self.send_header("Content-Disposition", f'attachment; filename="{name}"')
            self.end_headers()
            self.wfile.write(b)

        def log_message(self, *a): pass

    srv = ThreadingHTTPServer((bind, int(port)), H)
    if tls:  # la negoziazione avviene nel thread del client: uno lento non blocca gli altri
        ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
        ctx.load_cert_chain(*tls)
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True, do_handshake_on_connect=False)
        srv.handle_error = lambda req, addr: log.debug("collegamento interrotto da %s", addr[0])
    return srv
