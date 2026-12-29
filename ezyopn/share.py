"""La lista nera della trappola, da pubblicare per Red Pill. Escono solo indirizzi di Internet che hanno attaccato, il giorno e il tipo di attacco: niente su casa.

La chiave di GitHub deve poter scrivere in un solo archivio, creato apposta e separato da Red Pill: se qualcuno la rubasse potrebbe sporcare la lista, non il sito.
"""
import base64, json, logging, random, re, threading, time, urllib.error, urllib.request
from datetime import datetime, timezone
from .protect import outside

log = logging.getLogger("lista nera")
API, FILE, REPO = "https://api.github.com", "trap.json", re.compile(r"[A-Za-z0-9-]{1,39}/[A-Za-z0-9._-]{1,100}")
DAY, KEEP, QUIET, MOST = 86400, 30, 6 * 3600, 5000
ABOUT = "Internet addresses that attacked an EzyOpn honeypot in the last 30 days: exploit attempts, password guessing, AI agents. Port scans are not listed. Entries expire on their own."
CVE = re.compile(r"CVE-20\d\d-\d{4,7}")


class ShareError(Exception): pass


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a): return None  # la chiave non segue mai un rinvio


class GitHub:
    def __init__(self, repo, token, api=API):
        if not REPO.fullmatch(repo or ""): raise ShareError("il nome dell'archivio si scrive così: utente/archivio")
        self.repo, self.token, self.api, self.open = repo, token, api, urllib.request.build_opener(NoRedirect).open

    def call(self, path, data=None):
        q = urllib.request.Request(f"{self.api}/repos/{self.repo}{path}", data=json.dumps(data).encode() if data else None, method="PUT" if data else "GET",
                                   headers={"Authorization": "Bearer " + self.token, "Accept": "application/vnd.github+json", "User-Agent": "EzyOpn", "X-GitHub-Api-Version": "2022-11-28"})
        try:
            with self.open(q, timeout=30) as r: return json.loads(r.read(20_000_000))
        except urllib.error.HTTPError as e:
            if e.code == 404: return None
            raise ShareError({401: "la chiave di GitHub non è valida o è scaduta", 403: "la chiave di GitHub non ha il permesso di scrivere in questo archivio", 409: "l'archivio è cambiato nel frattempo", 301: "l'archivio ha cambiato nome"}.get(e.code, f"GitHub risponde con errore {e.code}")) from None
        except (OSError, ValueError) as e: raise ShareError(f"GitHub non risponde: {str(e)[:80]}") from None

    def check(self):
        r = self.call("")
        if not r: raise ShareError("archivio non trovato: controlla il nome, e che la chiave valga per quell'archivio")
        if r.get("private"): raise ShareError("l'archivio è privato: Red Pill non riuscirebbe a leggerlo")
        if not (r.get("permissions") or {}).get("push"): raise ShareError("la chiave non può scrivere: serve il permesso Contents, Read and write")

    def put(self, text):
        old = self.call(f"/contents/{FILE}")
        if self.call(f"/contents/{FILE}", {"message": "Update list", "content": base64.b64encode(text.encode()).decode(), **({"sha": old["sha"]} if old else {})}) is None: raise ShareError("archivio non trovato")


def kinds(verdict, x):
    """Perche' un indirizzo merita la lista. Bussare non basta, e chi usa un'esca potrebbe essere di casa."""
    if x.get("baits"): return []
    return [k for k, yes in (("ai-agent", verdict == "ai"), ("exploit", x.get("flaws") or x.get("holes")), ("password-guessing", x.get("logins", 0) >= 3)) if yes]


class Share(threading.Thread):
    def __init__(self, svc, hub):
        super().__init__(daemon=True, name="lista-nera")
        self.svc, self.store, self.hub, self.error, self.wake, self.lock = svc, svc.store, hub, None, threading.Event(), threading.Lock()

    def on(self): return self.store.meta("share_off") is not True

    def gather(self, t=None):
        """Aggiorna la raccolta: resta anche se le visite della trappola si cancellano, e scade da sola."""
        t = t or time.time()
        day = lambda x: datetime.fromtimestamp(x, timezone.utc).strftime("%Y-%m-%d")
        have, free = self.store.meta("share_ips") or {}, set(self.svc.shield.settings()["free"])
        for r in self.store.rows("SELECT ip, first, last, verdict, data FROM trap WHERE inside=0 AND last>? AND last<?", (t - KEEP * DAY, t - QUIET)):
            if outside(r["ip"]) != r["ip"] or self.svc.known.find(r["ip"]): continue
            x = json.loads(r["data"])
            if not (k := kinds(r["verdict"], x)): continue
            e = have.setdefault(r["ip"], {"first": day(r["first"]), "last": day(r["last"]), "seen": [], "cve": []})
            e["first"], e["last"] = min(e["first"], day(r["first"])), max(e["last"], day(r["last"]))
            e["seen"] = sorted({*e["seen"], *k})
            e["cve"] = sorted({*e["cve"], *(f["cve"] for f in x.get("flaws") or [] if CVE.fullmatch(str(f.get("cve"))))})[:10]
        edge = day(t - KEEP * DAY)
        have = {ip: e for ip, e in have.items() if e["last"] >= edge and ip not in free and not self.svc.known.find(ip)}
        have = dict(sorted(sorted(have.items(), key=lambda x: x[1]["last"], reverse=True)[:MOST]))  # in ordine di indirizzo: l'ordine di arrivo non si vede
        self.store.set_meta("share_ips", have)
        return have

    def publish(self, t=None):
        t = t or time.time()
        with self.lock:
            have = self.gather(t) if self.on() else {}
            self.hub.put(json.dumps({"generated": datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%d"), "about": ABOUT, "count": len(have), "entries": [{"ip": ip, **e} for ip, e in have.items()]}, indent=1))
            self.store.set_meta("share_last", {"ts": t, "n": len(have), "next": t + random.uniform(20, 28) * 3600})  # mai alla stessa ora
            self.error = None

    def tick(self, t=None):
        if self.on() and self.svc.trap and (t or time.time()) >= (self.store.meta("share_last") or {}).get("next", 0): self.publish(t)

    def save(self, b):
        try:
            if "on" in b:
                was = self.store.meta("share_off")
                self.store.set_meta("share_off", b["on"] is not True)
                try: self.publish()  # spegnere svuota subito la lista
                except ShareError:
                    self.store.set_meta("share_off", was)
                    raise
                self.svc.audit("Lista nera della trappola " + ("pubblicata per Red Pill" if self.on() else "svuotata e spenta"), "app")
            elif b.get("now") is True:
                if not self.on(): raise KeyError("now")
                self.publish()
        except ShareError as e:
            from .rules import RuleError
            raise RuleError(f"Lista non pubblicata: {e}.") from None
        return self.view()

    def view(self):
        have, s = self.store.meta("share_ips") or {}, self.store.meta("share_last") or {}
        return {"linked": True, "on": self.on(), "repo": self.hub.repo, "error": self.error, "ts": s.get("ts"), "n": s.get("n", 0), "next": s.get("next"), "top": [{"ip": ip, "cc": self.svc.globe.find(ip), **e} for ip, e in sorted(have.items(), key=lambda x: x[1]["last"], reverse=True)[:30]] if self.on() else []}

    def run(self):
        while not self.svc.stop.is_set():
            self.wake.wait(300)
            try: self.tick()
            except Exception as e:
                if str(e) != self.error: log.warning("%s", e)
                self.error = str(e)[:200]
                s = self.store.meta("share_last") or {}
                self.store.set_meta("share_last", {**s, "next": time.time() + 3600})
            self.wake.clear()
