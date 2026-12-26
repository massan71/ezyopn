"""Prova di velocita', con il servizio pubblico di Cloudflare: a richiesta e, piu' breve, ogni quattro ore. Ogni prova consuma dati."""
import http.client, json, logging, ssl, threading, time
from urllib.parse import urlsplit
from .rules import RuleError

log = logging.getLogger("speed")
URL, SECS, WARM, LANES, LIMIT = "https://speed.cloudflare.com", 8, 1.5, 4, 1_500_000_000
EVERY, SHORT = 4 * 3600, 4  # da sola: ogni quanto, e secondi per verso (meta' dei dati)


class Speed:
    def __init__(self, store, stop, url=URL, secs=SECS, warm=WARM):
        self.store, self.stop, self.u, self.secs, self.warm = store, stop, urlsplit(url), secs, warm
        self.running, self.error, self.lock = None, None, threading.Lock()

    def _open(self):
        if self.u.scheme == "https": return http.client.HTTPSConnection(self.u.hostname, self.u.port, timeout=10, context=ssl.create_default_context())
        return http.client.HTTPConnection(self.u.hostname, self.u.port, timeout=10)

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

    def auto(self, metered=False):
        """Accesa se non la spegni; con un limite di dati impostato sta spenta finche' non la accendi."""
        on = self.store.meta("speed_auto", None)
        return not metered if on is None else on

    def tick(self, metered=False, down=False, now=None):
        """Ogni minuto. A linea ferma aspetta; dopo una prova non riuscita riprova al giro dopo."""
        now = now or time.time()
        last = max((self.store.meta("speed", []) or [{"ts": 0}])[-1]["ts"], self.store.meta("speed_try", 0))
        if down or not self.auto(metered) or now - last < EVERY: return
        try: self.start(min(self.secs, SHORT))
        except RuleError: pass

    def save(self, b):
        self.store.set_meta("speed_auto", b["auto"] is True)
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

    def view(self, metered=False): return {"auto": self.auto(metered), "running": self.running, "error": self.error, "last": self.store.meta("speed", [])[::-1]}
