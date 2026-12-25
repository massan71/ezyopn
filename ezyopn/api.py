"""App web e API. Due ingressi: locale, e per il tunnel (solo richieste firmate da Access)."""
import hmac, json, logging, os, ssl
from http.cookies import CookieError, SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from .ettore import AiError
from .opnsense import OpnError
from .rules import RuleError

log = logging.getLogger("web")
WEB = os.path.join(os.path.dirname(os.path.abspath(__file__)), "web")
FILES = {"/": ("index.html", "text/html; charset=utf-8"), "/app.js": ("app.js", "text/javascript; charset=utf-8"),
         "/more.js": ("more.js", "text/javascript; charset=utf-8"),
         "/app.css": ("app.css", "text/css; charset=utf-8"), "/font.woff2": ("font.woff2", "font/woff2"),
         "/manifest.json": ("manifest.json", "application/manifest+json"),
         "/icon.svg": ("icon.svg", "image/svg+xml"), "/icon-180.png": ("icon-180.png", "image/png"), "/icon-512.png": ("icon-512.png", "image/png")}
HEAD = {"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer",
        "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"}
COOKIE = "ezyopn"


def make(bind, port, token, login, reads, writes, access=None, tls=None, guarded=(), ha=None, mcp=None):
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
            query = {k: x[0] for k, x in parse_qs(u.query).items()}
            if u.path == "/api/ha" and ha: return self.reply(ha[1], query) if self.bearer(ha[0]) else self.out(401, {"error": "token non valido"})
            if u.path == "/mcp": return self.out(405, {"error": "solo POST"})
            if not self.bearer(token) and not login.valid(self.session()):
                return self.out(401, {"error": "accesso richiesto", "password_set": login.ready()})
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
                r = login.attempt(str(body.get("password", "")))
                if r is None: return self.out(401, {"error": "Password errata"})
                if isinstance(r, int): return self.out(429, {"error": f"Troppi tentativi. Riprova tra {r} secondi"})
                return self.out(200, {"ok": True}, cookie=self.cookie(r, 7 * 86400))
            if not login.valid(self.session()): return self.out(401, {"error": "accesso richiesto"})
            if self.path == "/api/logout":
                login.logout(self.session())
                return self.out(200, {"ok": True}, cookie=self.cookie("", 0))
            if self.path == "/api/reauth":
                r = login.attempt(str(body.get("password", "")), renew=self.session())
                if r is None: return self.out(403, {"error": "Password errata", "reauth": True})
                if isinstance(r, int): return self.out(429, {"error": f"Troppi tentativi. Riprova tra {r} secondi"})
                return self.out(200, {"ok": True})
            if access and self.path in guarded and not login.fresh(self.session()):  # da fuori casa, le modifiche chiedono di nuovo la password
                return self.out(403, {"error": "Conferma con la password", "reauth": True})
            if v := writes.get(self.path): return self.reply(v, body)
            self.out(404, {"error": "non trovato"})

        def cookie(self, v, age):
            return f"{COOKIE}={v}; Path=/; Max-Age={age}; HttpOnly; SameSite=Strict" + ("; Secure" if access or tls else "")

        def reply(self, fn, arg):
            try: r = fn(arg)
            except (RuleError, AiError) as e: return self.out(422, {"error": str(e)})
            except OpnError as e: return self.out(502, {"error": f"OPNsense: {e}"})
            except (KeyError, ValueError, TypeError): return self.out(400, {"error": "richiesta non valida"})
            except Exception:
                log.exception("errore su %s", urlsplit(self.path).path)
                return self.out(500, {"error": "errore interno"})
            if isinstance(r, tuple): return self.out(200, r[1], "application/octet-stream", name=r[0])
            self.out(200, r) if r is not None else self.out(404, {"error": "non trovato"})

        def out(self, code, data, kind="application/json; charset=utf-8", cookie=None, name=None):
            b = data if isinstance(data, bytes) else json.dumps(data, ensure_ascii=False).encode()
            self.send_response(code)
            for k, v in HEAD.items(): self.send_header(k, v)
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
