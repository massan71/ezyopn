"""Invio al SIEM con coda su disco. Un evento si cancella solo dopo l'invio riuscito."""
import logging, socket, ssl, threading, time
from .events import render

log = logging.getLogger("siem")


class Sender(threading.Thread):
    def __init__(self, cfg, store, stop, plugin=None):
        super().__init__(daemon=True, name="siem")
        self.c, self.store, self.stop, self.plugin = cfg, store, stop, plugin
        self.sock, self.sent, self.last_ok, self.error = None, 0, None, None
        self.fmt, self.proto = cfg.get("format", "ecs"), cfg.get("protocol", "tls")
        if self.fmt not in ("ecs", "cef", "syslog") or self.proto not in ("udp", "tcp", "tls") and not (self.proto == "plugin" and plugin):
            raise ValueError("siem.format o siem.protocol non valido")
        self.octet = cfg.get("framing", "newline") == "octet"
        self.ctx = ssl.create_default_context(cafile=cfg.get("ca_file") or None) if self.proto == "tls" else None

    def _open(self):
        a = (self.c["host"], int(self.c["port"]))
        if self.proto == "udp":
            fam, _, _, _, addr = socket.getaddrinfo(*a, type=socket.SOCK_DGRAM)[0]
            s = socket.socket(fam, socket.SOCK_DGRAM)
            s.connect(addr)
        else:
            s = socket.create_connection(a, timeout=10)
            if self.ctx:
                s = self.ctx.wrap_socket(s, server_hostname=a[0])
        self.sock = s

    def _alive(self):
        """Il SIEM ha chiuso? Senza questo controllo il primo invio andrebbe perso in silenzio."""
        if self.proto == "udp":
            return True
        self.sock.settimeout(0)
        try:
            return bool(self.sock.recv(4096))
        except (BlockingIOError, ssl.SSLWantReadError):
            return True
        except OSError:
            return False
        finally:
            self.sock.settimeout(10)

    def close(self):
        if self.sock:
            try: self.sock.close()
            except OSError: pass
        self.sock = None

    def flush(self):
        batch = self.store.peek()
        if not batch:
            return 0
        if self.plugin:
            self.plugin.insert([e for _, e in batch])
            return self._done(batch)
        if self.sock and not self._alive():
            self.close()
        if not self.sock:
            self._open()
        msgs = [render(e, self.fmt).encode() for _, e in batch]
        if self.proto == "udp":
            for m in msgs: self.sock.send(m)
        else:
            self.sock.sendall(b"".join(b"%d %s" % (len(m), m) if self.octet else m + b"\n" for m in msgs))
        return self._done(batch)

    def _done(self, batch):
        self.store.ack([i for i, _ in batch])
        self.sent += len(batch)
        self.last_ok, self.error = time.time(), None
        return len(batch)

    def run(self):
        wait = 1
        while not self.stop.is_set():
            try:
                n = self.flush()
                wait = 1
                if self.plugin and n < 200: self.stop.wait(8)  # con il plugin ogni invio e' un collegamento nuovo: meglio pochi e pieni
                elif not n: self.stop.wait(1)
            except Exception as e:
                self.close()
                if str(e) != self.error: log.warning("SIEM non raggiungibile, eventi in coda: %s", e)
                self.error = str(e)
                self.stop.wait(wait)
                wait = min(wait * 2, 60)
        self.close()
