"""Aggiornamenti: guarda se su GitHub c'e' una release piu' nuova e lascia la richiesta. Installa un servizio a parte, con i suoi permessi."""
import base64, json, logging, os, re, threading, time, urllib.error, urllib.request
from . import lang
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


def number(text):
    """«v0.24.1» diventa (0, 24, 1); None se non e' una versione."""
    m = re.fullmatch(r"v?(\d{1,5}(?:\.\d{1,5}){1,3})", str(text))
    return tuple(map(int, m[1].split("."))) if m else None


def notes(body):
    """Le novita' della release: i punti elenco, senza formattazione."""
    out = [re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", m[1]).replace("**", "").replace("`", "").strip() for m in re.finditer(r"^[-*] +(.+)$", str(body or ""), re.M)]
    return [x if len(x) <= 400 else x[:400].rsplit(" ", 1)[0] + "…" for x in out if x][:12]


def told(book):
    """Le novita' nelle due lingue, da news.json: {lingua: [testo]}, dalla versione piu' nuova, comprese quelle saltate."""
    new = sorted((v for v in book if number(v) and number(v) > number(VERSION)), key=number, reverse=True)[:8]
    return {l: [str(t)[:600] for v in new for t in book[v][l]][:16] for l in lang.LANGS}


class Updates:
    def __init__(self, fetch=fetch, request=REQUEST, state=STATE, unit=UNIT, here=HERE):
        self.fetch, self.request, self.state, self.unit, self.here = fetch, request, state, unit, here
        self.latest, self.news, self.book, self.error, self.at, self.lock = None, [], None, None, 0, threading.Lock()

    def check(self, force=False):
        with self.lock:
            if time.time() - self.at < (60 if force else 6 * 3600): return
            self.at = time.time()
            try:
                found = [r for r in self.fetch("/releases?per_page=30") if number(r["tag_name"]) and not r.get("draft") and not r.get("prerelease")]
                if not found: raise ValueError("nessuna release trovata")
                r = max(found, key=lambda r: number(r["tag_name"]))  # la piu' alta, anche se GitHub ne segna un'altra come ultima
                self.latest, self.news, self.error = r["tag_name"].lstrip("v"), notes(r.get("body")), None
                self.book = None
                if self.available():
                    try: self.book = told(json.loads(base64.b64decode(self.fetch("/contents/news.json?ref=" + r["tag_name"])["content"])))
                    except Exception as e: log.info("novità: %s", e)  # restano le note della release, in inglese
            except urllib.error.HTTPError as e:
                self.error = None if e.code == 404 else str(e)  # 404: nessuna release
            except Exception as e:
                log.info("aggiornamenti: %s", e)
                self.error = str(e)

    def available(self): return bool(self.latest and number(self.latest) > number(VERSION))

    def progress(self):
        try:
            with open(self.state) as f: return json.load(f)
        except (OSError, ValueError): return None

    def view(self, force=False):
        self.check(force)
        p = self.progress()
        waiting = os.path.exists(self.request) or os.path.exists(self.request.replace("update-", "rollback-"))
        busy = waiting or bool(p and p["step"] not in DONE and time.time() - p["ts"] < 900)
        return {"latest": self.latest, "available": self.available(), "news": ((self.book or {}).get(lang.current) or self.news) if self.available() else [], "error": self.error, "checked": self.at,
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
