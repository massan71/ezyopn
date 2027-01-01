"""Lo scudo: chi attacca la trappola da Internet viene bloccato per tutta la casa, da solo e con una scadenza. Parte spento, lo accende la persona."""
import json, logging, threading, time
from .protect import outside

log = logging.getLogger("scudo")
EVERY, QUIET, LONG, MOST, DAY = 30, 600, 3600, 2000, 86400
DAYS = (1, 7, 30)


def why(verdict, x):
    """Il motivo per bloccare, o niente: bussare o sfogliare una pagina non basta."""
    if x.get("baits"): return "Ha usato una tua esca"
    if verdict == "ai": return "Agente AI"
    if x.get("flaws"): return "Ha provato " + x["flaws"][0]["name"]
    if verdict == "maybe": return "Probabile agente AI"
    if x.get("holes"): return "Ha cercato falle: " + ", ".join(x["holes"][:2])
    if x.get("logins", 0) >= 3: return f"Ha provato {x['logins']} password"
    return None


class Shield(threading.Thread):
    def __init__(self, svc):
        super().__init__(daemon=True, name="scudo")
        self.svc, self.store, self.error, self.after, self.wake, self.lock = svc, svc.store, None, 0, threading.Event(), threading.Lock()

    def settings(self): return {"on": False, "days": 7, "free": [], **(self.store.meta("shield") or {})}
    def now(self): return self.store.meta("shield_ips") or {}

    def wanted(self, t):
        """L'elenco come dovrebbe essere adesso: via gli scaduti, dentro chi ha finito di giocare."""
        s = self.settings()
        if not s["on"] or not self.svc.trap: return {}
        out = {ip: x for ip, x in self.now().items() if x["until"] > t and not self.svc.known.service(ip)}
        # chi torna sulla trappola dopo un blocco gia' scaduto si blocca di nuovo; chi e' stato liberato a mano no
        for r in self.store.rows("SELECT id, ip, first, last, verdict, data FROM trap WHERE inside=0 AND last>? ORDER BY last", (t - DAY,)):
            ip = r["ip"]
            if ip in out or ip in s["free"] or outside(ip) != ip or self.svc.known.service(ip) or r["last"] <= (self.store.meta("shield_done") or {}).get(ip, 0): continue
            if t - r["last"] < QUIET and t - r["first"] < LONG: continue  # sta ancora giocando: si impara piu' guardandolo
            if w := why(r["verdict"], json.loads(r["data"])): out[ip] = {"ts": t, "until": t + s["days"] * DAY, "why": w, "id": r["id"], "last": r["last"]}
        return dict(sorted(out.items(), key=lambda x: -x[1]["ts"])[:MOST])

    def tick(self, t=None):
        t = t or time.time()
        c = self.svc.control
        if not c or not c.ready or t < self.after: return
        with self.lock:
            old, new = self.now(), self.wanted(t)
            if old.keys() == new.keys(): return
            try: c.mine(list(new), list(old), kind="shield")
            except Exception: self.after = t + 300; raise
            self.store.set_meta("shield_ips", new)
            gone = {ip: x["last"] for ip, x in old.items() if ip not in new}
            if gone and self.settings()["on"]: self.store.set_meta("shield_done", dict([*(self.store.meta("shield_done") or {}).items(), *gone.items()][-MOST:]))
        for ip in new.keys() - old.keys(): self.svc.audit(f"Scudo: {ip} bloccato fino al {self.svc.doors._when(new[ip]['until'])}. {new[ip]['why']}", "scudo")

    def save(self, b):
        self.svc.need()
        s = self.settings()
        if "on" in b: s["on"] = b["on"] is True
        if "days" in b:
            if b["days"] not in DAYS: raise KeyError("days")
            s["days"] = b["days"]
        if b.get("free"):
            ip = str(b["free"])
            if ip not in self.now(): raise KeyError("free")
            s["free"] = [*(x for x in s["free"] if x != ip), ip][-200:]
        if b.get("again"): s["free"] = [x for x in s["free"] if x != str(b["again"])]
        with self.lock:
            before = self.store.meta("shield")
            self.store.set_meta("shield", s)
        if b.get("free"): self.release(str(b["free"]), before)
        self.after = 0
        if b.get("on") is not None:
            try: self.tick()
            except Exception:
                self.store.set_meta("shield", before)
                raise
            self.svc.audit("Scudo " + ("acceso" if s["on"] else "spento: tolti tutti i suoi blocchi"), "app")
        self.wake.set()
        return self.view()

    def release(self, ip, before):
        with self.lock:
            old = self.now()
            new = {k: x for k, x in old.items() if k != ip}
            try: self.svc.control.mine(list(new), list(old), kind="shield")
            except Exception:
                self.store.set_meta("shield", before)
                raise
            self.store.set_meta("shield_ips", new)
        self.svc.audit(f"Scudo: {ip} liberato", "app")

    def view(self):
        s, now = self.settings(), self.now()
        return {**s, "error": self.error, "n": len(now), "ips": [{"ip": ip, "cc": self.svc.globe.find(ip), **x} for ip, x in sorted(now.items(), key=lambda x: -x[1]["ts"])[:60]]}

    def run(self):
        while not self.svc.stop.is_set():
            try: self.tick(); self.svc.advice.tick(); self.error = None
            except Exception as e:
                if str(e) != self.error: log.warning("%s", e)
                self.error = str(e)[:200]
            self.wake.wait(EVERY)
            self.wake.clear()
