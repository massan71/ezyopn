"""Password persa: un codice usa e getta mandato con ntfy.

Il canale di ntfy puo' essere pubblico, quindi il codice da solo non basta: vale solo nella pagina che l'ha chiesto, dalla rete di casa o dalla VPN,
per dieci minuti e una volta sola. Se la verifica in due passaggi e' accesa, serve anche quella. Spento finche' non lo si accende dall'app.
"""
import hashlib, hmac, secrets, threading, time
from .rules import RuleError

KEY, LIFE, TRIES, GAP, DAY = "recover", 600, 5, 60, 5
LETTERS = "abcdefghjkmnpqrstuvwxyz23456789"  # senza quelle che si confondono


def _hash(x): return hashlib.sha256(x.encode("utf-8", "replace")).digest()
def tidy(x): return "".join(c for c in str(x or "") if c.isalnum()).lower()[:40]


class Lost:
    def __init__(self, store):
        self.store, self.lock, self.trial, self.sent = store, threading.RLock(), None, []
        self.able, self.send = lambda: False, lambda code: None  # le mette il servizio: se ntfy c'e', e come si manda

    def on(self): return bool(self.store.meta(KEY)) and self.able()
    def view(self): return {"on": self.on(), "able": self.able()}

    def set(self, on):
        if on and not self.able(): raise RuleError("Servono le notifiche con ntfy, su un server https. Nel container esegui: ezyopn --enable-notify")
        with self.lock:
            self.trial = None
            self.store.set_meta(KEY, bool(on))

    def begin(self):
        """Manda il codice e restituisce la meta' che resta nella pagina."""
        with self.lock:
            if not self.on(): raise RuleError("Il recupero con ntfy è spento. Si accende in Impostazioni, Password dell'app.")
            now = time.monotonic()
            self.sent = [x for x in self.sent if now - x < 86400]
            if self.sent and now - self.sent[-1] < GAP: raise RuleError("Codice appena inviato: aspetta un minuto prima di chiederne un altro.")
            if len(self.sent) >= DAY: raise RuleError("Troppi codici in un giorno. Puoi reimpostare la password dal container.")
            self.sent.append(now)
            code, page = "".join(secrets.choice(LETTERS) for _ in range(12)), secrets.token_urlsafe(24)
            self.trial = None
            try: self.send("-".join(code[i:i + 4] for i in (0, 4, 8)))
            except (OSError, ValueError): raise RuleError("Non riesco a inviare il codice con ntfy. Puoi reimpostare la password dal container.") from None
            self.trial = {"code": _hash(code), "page": _hash(page), "end": time.monotonic() + LIFE, "left": TRIES}
            return page

    def miss(self):
        self.trial["left"] -= 1
        if self.trial["left"] <= 0: self.trial = None

    def check(self, page, code):
        """Da chiamare con il lucchetto preso. Una pagina diversa non consuma tentativi: cosi' un estraneo non annulla il codice di chi l'ha chiesto."""
        t = self.trial
        if not t or time.monotonic() > t["end"]: self.trial = None; raise RuleError("Il codice è scaduto: chiedine un altro.")
        if not hmac.compare_digest(_hash(str(page or "")), t["page"]): raise RuleError("Questo codice vale solo nella pagina che l'ha chiesto.")
        if not hmac.compare_digest(_hash(tidy(code)), t["code"]):
            self.miss()
            raise RuleError("Codice di ntfy errato.")
