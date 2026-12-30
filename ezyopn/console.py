"""Console di OPNsense nel browser, con il client ssh del container. Spenta finche' non si esegue «ezyopn --enable-console».

Non c'e' nell'ingresso di Cloudflare. A ogni apertura serve la password dell'app, con il codice se la verifica in due passaggi e' accesa; quella di OPNsense la chiede ssh e passa di qui senza
essere conservata ne' scritta nei registri. La chiave di OPNsense si conferma all'attivazione: se cambia, ssh si rifiuta di collegarsi.
"""
import errno, fcntl, hmac, logging, os, re, secrets, select, signal, struct, subprocess, termios, threading, time
from .auth import NeedCode
from .rules import RuleError

log = logging.getLogger("console")
HOSTS = "/etc/ezyopn/console_hosts"
IDLE, LONGEST, ALONE = 600, 4 * 3600, 10  # secondi senza tasti; durata massima; secondi senza una pagina che ascolta
USER = re.compile(r"[a-z_][a-z0-9_.-]{0,31}")


def command(user, host, port, hosts=HOSTS):
    if not USER.fullmatch(user): raise ValueError("nome utente non valido")
    o = {"UserKnownHostsFile": hosts, "GlobalKnownHostsFile": "/dev/null", "StrictHostKeyChecking": "yes", "UpdateHostKeys": "no", "HostKeyAlias": "opnsense", "EscapeChar": "none", "PermitLocalCommand": "no", "ClearAllForwardings": "yes",
         "ForwardAgent": "no", "ForwardX11": "no", "PubkeyAuthentication": "no", "PreferredAuthentications": "keyboard-interactive,password", "NumberOfPasswordPrompts": "3", "ConnectTimeout": "10", "ServerAliveInterval": "20", "ServerAliveCountMax": "3"}
    return ["setsid", "-c", "ssh", "-F", "none", "-tt", *(x for k, v in o.items() for x in ("-o", f"{k}={v}")), "-p", str(int(port)), "-l", user, "--", host]


def size(fd, b):
    cols, rows = (min(500, max(2, int(b.get(k) or d))) for k, d in (("cols", 80), ("rows", 24)))
    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))


class Session:
    def __init__(self, argv, b):
        self.id, self.start, self.typed, self.heard = secrets.token_urlsafe(32), time.monotonic(), time.monotonic(), time.monotonic()
        self.fd, slave = os.openpty()
        self.lock, self.reader = threading.Lock(), threading.Lock()
        try:
            size(self.fd, b)
            # ambiente pulito: quello del servizio contiene le chiavi di EzyOpn
            self.p = subprocess.Popen(argv, stdin=slave, stdout=slave, stderr=slave, close_fds=True, cwd="/", env={"PATH": "/usr/bin:/bin", "TERM": "xterm-256color", "LANG": "C.UTF-8", "HOME": "/nonexistent"})
        except BaseException:
            os.close(self.fd)
            raise
        finally: os.close(slave)

    def end(self):
        with self.lock:
            if self.fd is None: return
            for s in (signal.SIGHUP, signal.SIGKILL):
                if self.p.poll() is None:
                    self.p.send_signal(s)
                    try: self.p.wait(2)
                    except subprocess.TimeoutExpired: pass
            fd, self.fd = self.fd, None
        with self.reader: os.close(fd)

    def late(self, now):
        return "Chiusa: dieci minuti senza usarla." if now - self.typed > IDLE else "Chiusa: era aperta da quattro ore." if now - self.start > LONGEST else "La pagina non era più aperta." if now - self.heard > ALONE else ""


class Console:
    def __init__(self, cfg, host, login, audit, stop, hosts=HOSTS):
        self.user, self.port, self.host, self.hosts = cfg.get("user", "root"), cfg.get("port", 22), host, hosts
        self.login, self.audit, self.stop = login, audit, stop
        self.lock, self.now = threading.Lock(), None
        command(self.user, host, self.port)  # una configurazione sbagliata si vede all'avvio
        threading.Thread(target=self._guard, daemon=True, name="console").start()

    def _guard(self):
        while not self.stop.wait(2):
            s = self.now
            if s and (why := s.late(time.monotonic())): self._end(s, why)
        if s := self.now: self._end(s, "EzyOpn si è fermato.")

    def _end(self, s, why=""):
        with self.lock:
            if self.now is not s: return
            self.now = None
        s.end()
        self.audit("Console di OPNsense chiusa" + (f". {why}" if why else ""), "app")

    def _mine(self, id):
        s = self.now
        if not s or not hmac.compare_digest(s.id.encode(), str(id).encode()): raise RuleError("La console è chiusa.")
        return s

    def view(self): return {"user": self.user, "host": self.host, "port": self.port, "open": bool(self.now), "twofa": self.login.two.on()}

    def open(self, b, tok):
        try: r = self.login.attempt(str(b.get("password", "")), tok, b.get("code"))
        except NeedCode as e: raise RuleError(str(e)) from None
        if r is None: raise RuleError("Password dell'app errata.")
        if type(r) is int: raise RuleError(f"Troppi tentativi. Riprova tra {r} secondi.")
        if (old := self.now): self._end(old, "Aperta da un'altra pagina.")
        with self.lock:
            if self.now: raise RuleError("Una console si sta già aprendo.")
            try: self.now = s = Session(command(self.user, self.host, self.port, self.hosts), b)
            except OSError as e: raise RuleError(f"Il client ssh non parte: {e.strerror}. Ripeti ezyopn --enable-console.") from None
        self.audit(f"Console di OPNsense aperta, utente {self.user}", "app")
        return {"id": s.id}

    def input(self, b, tok):
        s, data = self._mine(b.get("id")), str(b.get("data", "")).encode()[:16384]
        s.typed = time.monotonic()
        while data:
            with s.lock:
                if s.fd is None: raise RuleError("La console è chiusa.")
                if select.select([], [s.fd], [], 5)[1]: data = data[os.write(s.fd, data[:1024]):]  # mai di piu': il terminale potrebbe non avere posto
                else: raise RuleError("OPNsense non accetta altri tasti.")
        return {"ok": True}

    def size(self, b, tok):
        s = self._mine(b.get("id"))
        with s.lock:
            if s.fd is not None: size(s.fd, b)
        return {"ok": True}

    def close(self, b, tok):
        self._end(self._mine(b.get("id")))
        return {"ok": True}

    def stream(self, id):
        """Cio' che scrive OPNsense, man mano. Un byte nullo ogni tanto, che il terminale ignora, dice se la pagina c'e' ancora."""
        s = self._mine(id)
        if not s.reader.acquire(timeout=3): raise RuleError("La console è già aperta in un'altra pagina.")
        def go():
            last = time.monotonic()
            try:
                while (fd := s.fd) is not None:
                    s.heard = time.monotonic()
                    if select.select([fd], [], [], 0.5)[0]:
                        try: data = os.read(fd, 65536)
                        except OSError as e:
                            if e.errno != errno.EIO: raise
                            data = b""
                        if not data: return self._later(s)  # ssh e' uscito
                        last = time.monotonic()
                        yield data
                    elif time.monotonic() - last > 8:
                        last = time.monotonic()
                        yield b"\0"
            finally: s.reader.release()
        return go()

    def _later(self, s): threading.Thread(target=self._end, args=(s,), daemon=True).start()  # chi legge deve prima lasciare il terminale
