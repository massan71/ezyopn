"""Il segnale di vita. Ogni cinque minuti EzyOpn chiama Healthchecks.io: se smette, e' Healthchecks.io ad avvisare la persona.

Copre cio' che da qui non si puo' dire: EzyOpn fermo, casa senza corrente o senza Internet. Il segnale e' vuoto: nessun dato della rete.
"""
import http.client, logging, re, ssl, threading, time
from .rules import RuleError

log = logging.getLogger("pulse")
KEY, EVERY, AGAIN, HOST = "pulse", 300, 60, "hc-ping.com"
SHAPE = re.compile(r"(?:https://hc-ping\.com/)?([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})/?", re.A | re.I)


def ping(path):
    c = http.client.HTTPSConnection(HOST, timeout=10, context=ssl.create_default_context())
    try:
        c.request("POST", path, b"", {"User-Agent": "EzyOpn"})
        r = c.getresponse()
        return r.status, r.read(200).decode("ascii", "replace").strip()
    finally: c.close()


class Pulse(threading.Thread):
    def __init__(self, svc):
        super().__init__(daemon=True, name="pulse")
        self.svc, self.store, self.wake, self.last, self.error = svc, svc.store, threading.Event(), None, None

    def id(self): return self.store.meta(KEY) or ""

    def view(self):
        """Mai l'indirizzo intero: chi lo conosce puo' mandare segnali falsi."""
        x = self.id()
        return {"on": bool(x), "tail": x[-4:], "last": self.last, "error": self.error if x else None}

    def save(self, b):
        if b.get("off") is True:
            self.store.set_meta(KEY, "")
            self.last = self.error = None
            self.svc.audit("Segnale di vita spento", "app")
            return self.view()
        m = SHAPE.fullmatch(b["url"].strip() if isinstance(b["url"], str) else "")
        if not m: raise RuleError("Non sembra un indirizzo di Healthchecks.io: comincia con https://hc-ping.com/ e finisce con un codice lungo.")
        if why := self.send(m[1].lower()): raise RuleError(why)  # la prova, prima di salvarlo
        self.store.set_meta(KEY, m[1].lower())
        self.last, self.error = time.time(), None
        self.svc.audit("Segnale di vita acceso", "app")
        self.wake.set()
        return self.view()

    def dead(self): return any(t.ident and not t.is_alive() for t in self.svc.parts.values())

    def send(self, x):
        """None se e' arrivato, altrimenti il motivo. Un lavoro interno fermo si segnala come guasto: l'avviso parte subito."""
        try: status, text = ping(f"/{x}" + ("/fail" if self.dead() else ""))
        except (OSError, http.client.HTTPException): return "Healthchecks.io non risponde."
        if status != 200: return f"Healthchecks.io ha risposto con un errore ({status})."
        if "not found" in text: return "Healthchecks.io non conosce questo indirizzo: controlla di averlo copiato tutto."  # risponde 200 anche cosi'
        return None  # «rate limited» vuol dire che ne ha gia' ricevuti altri

    def step(self):
        """I secondi da aspettare prima del prossimo."""
        if not (x := self.id()): return EVERY
        why = self.send(x)
        if x != self.id(): return 0  # cambiato o spento nel frattempo
        if why and why != self.error: log.warning("%s", why)
        self.error = why
        if why: return AGAIN
        self.last = time.time()
        return EVERY

    def run(self):
        wait = 20
        while not self.svc.stop.is_set():
            end = time.monotonic() + wait
            while (left := end - time.monotonic()) > 0 and not self.svc.stop.is_set() and not self.wake.wait(min(left, 2)): pass
            if self.svc.stop.is_set(): return
            if self.wake.is_set():  # appena salvato: il primo segnale e' gia' partito
                self.wake.clear()
                wait = EVERY
                continue
            try: wait = self.step()
            except Exception:
                log.exception("segnale")
                wait = EVERY
