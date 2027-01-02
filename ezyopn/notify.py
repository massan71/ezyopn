"""Avvisi sul telefono con ntfy, e a un webhook (Home Assistant, n8n). Un avviso non inviato resta in coda."""
import collections, http.client, json, logging, re, ssl, threading, time
from urllib.parse import urlsplit
from .inventory import plain
from .lang import tr

log = logging.getLogger("notify")
QUIET = {"new_device": "Nuovo dispositivo in rete", "blocks": "Attività insolita", "upload": "Attività insolita", "line": "Linea Internet", "firewall": "Firewall", "brief": "Riepilogo pronto", "proposal": "Una proposta da approvare", "threat": "Avviso di protezione", "strange": "Attività insolita", "offline": "Un dispositivo è cambiato di stato", "plan": "Limite dati", "port": "Novità nel firewall", "site": "C'è un avviso sui siti", "trap": "La trappola ha preso qualcuno", "vpn": "Novità nella VPN", "health": "Una funzione si è fermata", "phone": "Linea telefonica", "wifi": "Rete di casa", "splunk": "Un avviso di Splunk è scattato", "sentry": "La Sentinella ha trovato qualcosa"}
HIGH = {"trap", "port", "vpn", "threat", "new_device", "upload", "firewall", "phone", "sentry"}


def post(url, body, headers):
    u = urlsplit(url)
    if u.scheme not in ("http", "https") or not u.hostname: raise ValueError("indirizzo non valido")
    if "Authorization" in headers and u.scheme != "https": raise ValueError("con un token serve https")
    tls = u.scheme == "https"
    c = (http.client.HTTPSConnection if tls else http.client.HTTPConnection)(u.hostname, u.port, timeout=15, **({"context": ssl.create_default_context()} if tls else {}))
    try:
        c.request("POST", (u.path or "/") + (f"?{u.query}" if u.query else ""), json.dumps(body).encode(), {"Content-Type": "application/json", **headers})
        r = c.getresponse()
        r.read(100_000)
        if not 200 <= r.status < 300: raise OSError(f"risposta {r.status}")
    finally: c.close()


class Sink(threading.Thread):
    def __init__(self, name, stop, send):
        super().__init__(daemon=True, name=name)
        self.queue, self.stop, self.send, self.wake, self.error, self.sent = collections.deque(maxlen=50), stop, send, threading.Event(), None, 0

    def push(self, item):
        self.queue.append(item)
        self.wake.set()

    def run(self):
        wait = 5
        while not self.stop.is_set():
            self.wake.clear()
            while self.queue and not self.stop.is_set():
                item = self.queue[0]
                try:
                    if time.time() - item["ts"] < 86400: self.send(item)
                    self.error, wait = None, 5
                    self.sent += 1
                except Exception as e:
                    if str(e) != self.error: log.warning("%s: avviso non inviato: %s", self.name, e)
                    self.error = str(e)
                    self.stop.wait(wait)
                    wait = min(wait * 2, 300)
                    continue
                try: self.queue.remove(item)
                except ValueError: pass  # coda piena: era gia' stato tolto
            self.wake.wait(5)


class Notifier:
    def __init__(self, cfg, token, stop, kinds, follow=lambda u: u):
        self.follow = follow  # se il link punta all'IP di EzyOpn, segue quello attuale
        self.c, self.kinds, self.token, self.sinks = cfg, kinds, token, {}
        if cfg.get("topic"):
            if not re.fullmatch(r"[\w-]{12,64}", cfg["topic"]): raise ValueError("notify.topic deve avere da 12 a 64 lettere, cifre, - o _")
            self.sinks["ntfy"] = Sink("ntfy", stop, self._ntfy)
        if cfg.get("webhook"): self.sinks["webhook"] = Sink("webhook", stop, lambda i: post(cfg["webhook"], {"app": "ezyopn", "url": self._link(i), **i}, {}))

    def start(self):
        for s in self.sinks.values(): s.start()

    def _link(self, i): return f"{self.follow(self.c['app_url'].rstrip('/')).rstrip('/')}/#{i['page']}" if self.c.get("app_url") else ""

    def _ntfy(self, i):
        quiet = self.c.get("private", False)
        b = {"topic": self.c["topic"], "title": "EzyOpn" if quiet else i["title"], "message": tr(QUIET.get(i["kind"], "Apri l'app")) if quiet else i["text"] or i["title"], "priority": 4 if i["kind"] in HIGH else 3}
        if link := self._link(i): b |= {"click": link, "actions": [{"action": "view", "label": tr("Apri per decidere" if i["kind"] in ("new_device", "proposal", "upload", "threat") else "Apri"), "url": link}]}
        post(self.c.get("url") or "https://ntfy.sh", b, {"Authorization": "Bearer " + self.token} if self.token else {})

    def safe(self): return "ntfy" in self.sinks and (self.c.get("url") or "https://ntfy.sh").startswith("https://")

    def code(self, code):
        """Il codice per la password persa: subito e solo a ntfy, mai in coda, mai al webhook. Solleva OSError o ValueError se non parte."""
        post(self.c.get("url") or "https://ntfy.sh", {"topic": self.c["topic"], "title": tr("Codice di EzyOpn"), "message": code + "\n" + tr("Per reimpostare la password, entro 10 minuti. Se non l'hai chiesto tu, ignoralo e non darlo a nessuno."), "priority": 4}, {"Authorization": "Bearer " + self.token} if self.token else {})

    def push(self, kind, title, text="", page="alarms", only=None, force=False):
        if not force and kind not in self.kinds(): return
        for n, s in self.sinks.items():
            if only in (None, n): s.push({"kind": kind, "title": tr(title), "text": tr(text), "page": page, "ts": time.time()})

    def view(self): return {n: {"error": s.error and plain(s.error), "sent": s.sent, "queued": len(s.queue)} for n, s in self.sinks.items()}
