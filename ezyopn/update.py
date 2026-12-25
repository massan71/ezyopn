"""Aggiornamenti: guarda se su GitHub c'e' una versione nuova e lascia la richiesta. Installa un servizio a parte, con i suoi permessi."""
import json, logging, os, re, threading, time, urllib.request
from .events import VERSION
from .rules import RuleError

log = logging.getLogger("update")
REPO = "massan71/ezyopn"
HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REQUEST, STATE, UNIT = "/var/lib/ezyopn/update-request", "/run/ezyopn-update/state.json", "/etc/systemd/system/ezyopn-update.path"
DONE = ("done", "failed")


def fetch(path):
    with urllib.request.urlopen(urllib.request.Request("https://api.github.com/repos/" + REPO + path, headers={"User-Agent": "EzyOpn", "Accept": "application/vnd.github+json"}), timeout=15) as r:
        return json.loads(r.read(20_000_000))


class Updates:
    def __init__(self, fetch=fetch, request=REQUEST, state=STATE, unit=UNIT, here=HERE):
        self.fetch, self.request, self.state, self.unit, self.here = fetch, request, state, unit, here
        try:
            with open(os.path.join(here, "REVISION")) as f: v = f.read().strip()
        except OSError: v = ""
        self.revision = v if re.fullmatch(r"[0-9a-f]{40}", v) else None
        self.latest, self.news, self.error, self.at, self.lock = None, [], None, 0, threading.Lock()

    def check(self, force=False):
        with self.lock:
            if time.time() - self.at < (60 if force else 6 * 3600): return
            self.at = time.time()
            try:
                if self.revision:
                    r = self.fetch(f"/compare/{self.revision}...main")
                    cs = r["commits"]
                    self.latest = cs[-1]["sha"] if cs else self.revision
                    self.news = [str(c["commit"]["message"]).splitlines()[0][:160] for c in reversed(cs)][:20]
                else: self.latest, self.news = self.fetch("/commits/main")["sha"], []
                self.error = None
            except Exception as e:
                log.info("aggiornamenti: %s", e)
                self.error = str(e)

    def available(self): return bool(self.latest and self.latest != self.revision)

    def progress(self):
        try:
            with open(self.state) as f: return json.load(f)
        except (OSError, ValueError): return None

    def view(self, force=False):
        self.check(force)
        p = self.progress()
        waiting = os.path.exists(self.request) or os.path.exists(self.request.replace("update-", "rollback-"))
        busy = waiting or bool(p and p["step"] not in DONE and time.time() - p["ts"] < 900)
        return {"revision": self.revision and self.revision[:7], "latest": self.latest and self.latest[:7], "available": self.available(), "news": self.news, "error": self.error, "checked": self.at,
                "version": VERSION, "previous": self.previous(), "ready": os.path.exists(self.unit), "busy": busy, "last": {"step": "wait", "text": "In attesa di partire"} if waiting else p}

    def previous(self):
        """La versione messa da parte prima dell'ultimo aggiornamento."""
        try:
            with open(os.path.join(self.here + ".prima", "ezyopn", "events.py"), encoding="utf-8") as f: m = re.search(r'^VERSION = "([\d.]{1,12})"', f.read(), re.M)
            return m and m[1]
        except OSError: return None

    def back(self):
        if not os.path.exists(self.unit) or not self.previous(): raise RuleError("Non c'è una versione precedente a cui tornare.")
        if self.view()["busy"]: raise RuleError("Un aggiornamento è già in corso.")
        os.close(os.open(self.request.replace("update-", "rollback-"), os.O_WRONLY | os.O_CREAT, 0o600))

    def start(self):
        if not os.path.exists(self.unit): raise RuleError("Manca il servizio di aggiornamento: aggiorna una volta dalla shell di Proxmox.")
        if self.view()["busy"]: raise RuleError("Un aggiornamento è già in corso.")
        os.close(os.open(self.request, os.O_WRONLY | os.O_CREAT, 0o600))
