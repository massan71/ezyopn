"""Prova di velocita', con il servizio pubblico di Cloudflare: a richiesta e, piu' breve, da sola una volta al giorno. Ogni prova consuma dati."""
import http.client, json, logging, ssl, threading, time
from urllib.parse import urlsplit
from .rules import RuleError

log = logging.getLogger("speed")
URL, SECS, WARM, LANES, LIMIT = "https://speed.cloudflare.com", 8, 1.5, 4, 1_500_000_000
EVERY, SHORT = (0, 4, 12, 24), 4  # da sola: ogni quante ore (0 mai), e secondi per verso (meta' dei dati)


class Speed:
    def __init__(self, store, stop, url=URL, secs=SECS, warm=WARM):
        self.store, self.stop, self.u, self.secs, self.warm = store, stop, urlsplit(url), secs, warm
        self.running, self.error, self.lock, self.peers = None, None, threading.Lock(), set()

    def _open(self):
        kind, extra = (http.client.HTTPSConnection, {"context": ssl.create_default_context()}) if self.u.scheme == "https" else (http.client.HTTPConnection, {})
        c = kind(self.u.hostname, self.u.port, timeout=10, **extra)
        plain = c.connect
        def connect():
            plain()
            self.peers.add(c.sock.getpeername()[0])  # cosi' chi misura il traffico sa quali collegamenti sono della prova
        c.connect = connect
        return c

    def _measure(self, lane, secs):
        """bit/s: quattro collegamenti insieme; i primi istanti, piu' lenti, non contano."""
        done, errors, start = [0] * LANES, [], time.monotonic()
        end = start + secs
        go = lambda: time.monotonic() < end and not self.stop.is_set() and sum(done) < LIMIT
        def work(i):
            c = self._open()
            try:
                while go(): lane(c, go, lambda n: done.__setitem__(i, done[i] + n))
            except (OSError, http.client.HTTPException) as e: errors.append(e)
            finally: c.close()
        ts = [threading.Thread(target=work, args=(i,), daemon=True) for i in range(LANES)]
        for t in ts: t.start()
        time.sleep(self.warm)
        base, t0 = sum(done), time.monotonic()
        while any(t.is_alive() for t in ts) and go(): time.sleep(0.05)
        n, took = sum(done) - base, time.monotonic() - t0
        for t in ts: t.join(11)
        if errors and len(errors) == LANES or n <= 0: raise OSError(str(errors[0]) if errors else "nessun dato ricevuto")
        return n * 8 / max(took, 0.05)

    def _down(self, c, go, add):
        c.request("GET", "/__down?bytes=50000000", headers={"User-Agent": "EzyOpn"})
        r = c.getresponse()
        if r.status != 200: raise OSError(f"il servizio ha risposto {r.status}")
        while go() and (b := r.read(65536)): add(len(b))
        if not r.isclosed(): c.close()

    def _up(self, c, go, add):
        chunk, n = bytes(65536), 80  # 5 MB per richiesta
        c.putrequest("POST", "/__up")
        for k, v in (("User-Agent", "EzyOpn"), ("Content-Type", "application/octet-stream"), ("Content-Length", str(n * len(chunk)))): c.putheader(k, v)
        c.endheaders()
        for _ in range(n):
            if not go(): return c.close()
            c.send(chunk)
            add(len(chunk))
        r = c.getresponse()
        r.read()
        if r.status != 200: raise OSError(f"il servizio ha risposto {r.status}")

    def every(self, metered=False):
        """Ogni quante ore: una volta al giorno se non scegli altro; con un limite di dati mai, finche' non lo chiedi."""
        h, on = self.store.meta("speed_every", None), self.store.meta("speed_auto", None)  # speed_auto: acceso o spento, fino alla 0.48
        return h if h is not None else 24 if on else 0 if metered or on is False else 24

    def tick(self, metered=False, down=False, now=None):
        """Ogni minuto. A linea ferma aspetta; dopo una prova non riuscita riprova al giro dopo."""
        now = now or time.time()
        last = max((self.store.meta("speed", []) or [{"ts": 0}])[-1]["ts"], self.store.meta("speed_try", 0))
        if down or not (h := self.every(metered)) or now - last < h * 3600: return
        try: self.start(min(self.secs, SHORT))
        except RuleError: pass

    def save(self, b):
        if b["every"] not in EVERY: raise RuleError("Frequenza non valida.")
        self.store.set_meta("speed_every", b["every"])
        return self.view()

    def start(self, secs=None):
        with self.lock:
            last = (self.store.meta("speed", []) or [{"ts": 0}])[-1]["ts"]
            if self.running: raise RuleError("Una prova è già in corso.")
            if time.time() - last < 60: raise RuleError("Aspetta un minuto prima di un'altra prova.")
            self.running, self.error = "down", None
            self.store.set_meta("speed_try", time.time())
        threading.Thread(target=self._run, args=(secs or self.secs,), daemon=True).start()
        return self.view()

    def _run(self, secs):
        try:
            down = self._measure(self._down, secs)
            self.running = "up"
            up = self._measure(self._up, secs)
            self.store.set_meta("speed", (self.store.meta("speed", []) + [{"ts": time.time(), "down": round(down), "up": round(up)}])[-42:])  # una settimana
        except Exception as e:
            log.warning("prova di velocita': %s", e)
            self.error = str(e)
        finally: self.running = None

    def view(self, metered=False): return {"every": self.every(metered), "running": self.running, "error": self.error, "last": self.store.meta("speed", [])[::-1]}
