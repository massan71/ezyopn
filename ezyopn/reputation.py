"""Verifica di indirizzi e siti su VirusTotal: facoltativa, con la chiave personale di chi la usa. Escono solo l'indirizzo o il nome del sito."""
import http.client, json, logging, queue, re, ssl, threading, time
from collections import deque
from datetime import datetime, timezone
from .inventory import clean
from .rules import RuleError
from .signs import outside
from .sites import HOST, LOCAL

log = logging.getLogger("reputation")
API, WEB = "www.virustotal.com", "https://www.virustotal.com/gui/"
MINUTE, AUTO_MINUTE, AUTO_DAY = 4, 2, 300  # il piano gratuito ne concede 4 al minuto e 500 al giorno: una parte resta per chi preme il pulsante
FRESH, KEEP = 86400, 30 * 86400
SURE = 3  # sotto i tre motori, su quasi cento, e' spesso un errore


class RepError(Exception): pass


def target(text):
    """L'indirizzo di Internet o il sito da verificare. None se e' di casa o non e' valido."""
    t = str(text or "").strip().lower().rstrip(".")
    if re.fullmatch(r"[0-9.]+", t) or ":" in t: return outside(t)
    while t.startswith("_") and "." in t: t = t.split(".", 1)[1]
    return t if HOST.fullmatch(t) and "_" not in t and not t.endswith(LOCAL) else None


def targets(about): return list(dict.fromkeys(x for x in (target((about or {}).get("site")), target((about or {}).get("ip"))) if x))


def is_ip(t): return ":" in t or re.fullmatch(r"[0-9.]+", t) is not None


class VirusTotal:
    """Una richiesta alla volta, senza mai mandare file. Segnala solo gli indirizzi che hanno attaccato la trappola, se la persona lo ha acceso."""
    def __init__(self, key, host=API, port=443, tls=True): self.key, self.host, self.port, self.tls = key, host, port, tls

    def ask(self, t):
        """{bad, odd, total, names} oppure None se VirusTotal non lo conosce."""
        c = http.client.HTTPSConnection(self.host, self.port, timeout=15, context=ssl.create_default_context()) if self.tls else http.client.HTTPConnection(self.host, self.port, timeout=15)
        try:
            c.request("GET", f"/api/v3/{'ip_addresses' if is_ip(t) else 'domains'}/{t}", headers={"x-apikey": self.key, "Accept": "application/json", "User-Agent": "EzyOpn"})
            r = c.getresponse()
            data = r.read(4_000_000)
            if r.status == 404: return None
            if r.status in (401, 403): raise RepError("VirusTotal rifiuta la chiave")
            if r.status == 429: raise RepError("Finite le ricerche concesse da VirusTotal, riprova più tardi")
            if r.status != 200: raise RepError(f"VirusTotal ha risposto {r.status}")
            a = json.loads(data)["data"]["attributes"]
            n = {k: int(v) for k, v in a["last_analysis_stats"].items()}
            names = sorted(clean(str(x.get("engine_name") or k), 40) for k, x in (a.get("last_analysis_results") or {}).items() if x.get("category") == "malicious")
            return {"bad": n.get("malicious", 0), "odd": n.get("suspicious", 0), "total": sum(n.values()), "names": names[:6]}
        except (OSError, http.client.HTTPException) as e: raise RepError(f"VirusTotal non è raggiungibile: {e}") from None
        except (ValueError, KeyError, TypeError, AttributeError): raise RepError("Risposta di VirusTotal non riconosciuta") from None
        finally: c.close()


    def send(self, ip, what, text=""):
        """Una segnalazione pubblica, a nome di chi possiede la chiave: un voto, un commento o la richiesta di una nuova analisi."""
        if not is_ip(ip) or what not in ("vote", "comment", "analyse"): raise ValueError(what)
        body = {"vote": {"data": {"type": "vote", "attributes": {"verdict": "malicious"}}}, "comment": {"data": {"type": "comment", "attributes": {"text": text}}}, "analyse": None}[what]
        c = http.client.HTTPSConnection(self.host, self.port, timeout=15, context=ssl.create_default_context()) if self.tls else http.client.HTTPConnection(self.host, self.port, timeout=15)
        try:
            c.request("POST", f"/api/v3/ip_addresses/{ip}/{ {'vote': 'votes', 'comment': 'comments', 'analyse': 'analyse'}[what]}", body=json.dumps(body) if body else "", headers={"x-apikey": self.key, "Accept": "application/json", "Content-Type": "application/json", "User-Agent": "EzyOpn"})
            r = c.getresponse()
            r.read(1_000_000)
        except (OSError, http.client.HTTPException) as e: raise RepError(f"VirusTotal non è raggiungibile: {e}") from None
        finally: c.close()
        if r.status in (200, 201, 400, 409): return  # 409: gia' fatto; 400: non lo vuole, insistere non serve
        raise RepError({401: "VirusTotal rifiuta la chiave", 403: "VirusTotal non permette le segnalazioni con questa chiave", 429: "Finite le richieste concesse da VirusTotal, riprova più tardi"}.get(r.status, f"VirusTotal ha risposto {r.status} alla segnalazione"))


class Reputation(threading.Thread):
    def __init__(self, svc, engine):
        super().__init__(daemon=True, name="reputation")
        self.svc, self.store, self.engine, self.error = svc, svc.store, engine, None
        self.todo, self.waiting, self.calls, self.lock, self.until = queue.Queue(200), set(), deque(), threading.Lock(), 0

    def auto(self): return self.svc.protect.settings()["vt"]

    # --- risultati gia' letti
    def known(self, about):
        out = []
        for t in targets(about):
            if r := self.store.one("SELECT * FROM reputation WHERE target=?", (t,)): out.append(self.show(r))
        return out

    def show(self, r):
        verdict = "unknown" if r["total"] is None else "bad" if r["bad"] >= SURE else "doubt" if r["bad"] or r["odd"] else "clean"
        return {"target": r["target"], "ts": r["ts"], "verdict": verdict, "bad": r["bad"], "odd": r["odd"], "total": r["total"], "names": json.loads(r["names"]), "old": time.time() - r["ts"] > FRESH,
                "link": WEB + ("ip-address/" if is_ip(r["target"]) else "domain/") + r["target"]}

    def _fresh(self, t):
        r = self.store.one("SELECT * FROM reputation WHERE target=? AND ts>?", (t, time.time() - FRESH))
        return r and self.show(r)

    # --- quante ricerche restano
    def _slot(self, limit):
        """Secondi da aspettare prima della prossima; zero, e la prende, se si puo' subito."""
        with self.lock:
            now = time.monotonic()
            while self.calls and self.calls[0] <= now - 60: self.calls.popleft()
            if len(self.calls) < limit:
                self.calls.append(now)
                return 0
            return max(1, int(self.calls[-limit] + 60 - now) + 1)

    def _today(self, more=0):
        day, m = datetime.now(timezone.utc).strftime("%Y-%m-%d"), self.store.meta("vt_day") or {}
        n = (m.get("n", 0) if m.get("day") == day else 0) + more
        if more: self.store.set_meta("vt_day", {"day": day, "n": n})
        return n

    def _read(self, t):
        self._today(1)
        try: x = self.engine.ask(t)
        except RepError as e:
            self.error = str(e)
            raise
        self.error = None
        x = x or {"bad": 0, "odd": 0, "total": None, "names": []}
        self.store.write("INSERT OR REPLACE INTO reputation VALUES(?,?,?,?,?,?)", (t, time.time(), x["bad"], x["odd"], x["total"], json.dumps(x["names"], ensure_ascii=False)))
        self.store.write("DELETE FROM reputation WHERE ts<?", (time.time() - KEEP,))
        return self._fresh(t)

    # --- a richiesta
    def check(self, b):
        """Dal pulsante di un avviso, oppure un indirizzo scritto a mano."""
        if b.get("alarm") is not None:
            a = self.store.one("SELECT kind, about FROM alarms WHERE id=?", (int(b["alarm"]),))
            if not a: return None
            if a["kind"] == "site": raise RuleError("I siti visitati in casa non vanno a VirusTotal.")
            found = targets(json.loads(a["about"] or "null"))
        else: found = [t] if (t := target(b.get("target"))) else []
        if not found: raise RuleError("Serve un sito o un indirizzo di Internet, per esempio esempio.it")
        out = []
        for t in found:
            r = self._fresh(t)
            if not r:
                if wait := self._slot(MINUTE):
                    if out: break
                    raise RuleError(f"VirusTotal ne concede quattro al minuto: riprova tra {wait} secondi.")
                try: r = self._read(t)
                except RepError as e: raise RuleError(str(e) + ".") from None
            out.append(r)
        return {"results": out}

    # --- da solo, se la persona lo ha acceso
    def later(self, about, mac=None, mute=""):
        """In coda. Con mac e' un segnale incerto: se VirusTotal lo conferma diventa un allarme."""
        if not self.auto() or mac in self.svc.protect.settings()["free"]: return
        for t in targets(about)[:1 if mac else 2]:
            job = (t, mac, mute, tuple(sorted(about.items())) if mac else ())
            with self.lock:
                if job in self.waiting: continue
                try: self.todo.put_nowait(job)
                except queue.Full: return
                self.waiting.add(job)

    def work(self, job):
        """Vero se il lavoro e' finito, falso se va ripreso piu' tardi."""
        t, mac, mute, about = job
        r = self._fresh(t)
        if not r:
            if not self.auto(): return True
            if time.time() < self.until or self._today() >= AUTO_DAY or self._slot(AUTO_MINUTE): return False
            try: r = self._read(t)
            except RepError:
                self.until = time.time() + 900
                return False
        if mac and r["verdict"] == "bad" and mute not in self.svc.house.settings()["mute"]:
            self.svc.protect.record("malware", mac, t if is_ip(t) else "", "Contatta un indirizzo pericoloso, confermato da VirusTotal", f"{t}, {r['bad']} motori su {r['total']}", about=dict(about), mute=mute)
        return True

    def run(self):
        while not self.svc.stop.is_set():
            try: job = self.todo.get(timeout=2)
            except queue.Empty: continue
            born = time.time()
            try:
                while not self.work(job) and time.time() - born < 6 * 3600:
                    if self.svc.stop.wait(15): return
            except Exception: log.exception("verifica")
            finally:
                with self.lock: self.waiting.discard(job)

    def view(self): return {"auto": self.auto(), "today": self._today(), "error": self.error}
