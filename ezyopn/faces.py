"""Chi c'e' dietro gli indirizzi che attaccano la trappola: il nome che dichiarano, che cosa ne sa VirusTotal e, se la persona lo accende, la segnalazione di chi non e' ancora noto.

A VirusTotal va soltanto l'indirizzo IP dell'attaccante, il giorno e il tipo di attacco: mai il nome, i testi dell'attacco o qualcosa della casa.
"""
import json, logging, re, socket, threading, time
from datetime import datetime, timezone
from .protect import outside
from .reputation import AUTO_DAY, AUTO_MINUTE, RepError
from .rules import RuleError
from .share import CVE, QUIET, kinds
from .sites import HOST

log = logging.getLogger("attaccanti")
DAY, WEEK, DAILY = 86400, 7 * 86400, 30  # al massimo 30 segnalazioni al giorno: ognuna costa tre richieste
STEPS = ("vote", "comment", "analyse")
WORDS = {"ai-agent": "AI attack agent", "exploit": "exploit attempts", "password-guessing": "password guessing"}
TAGS = {"ai-agent": "#aiagent", "exploit": "#exploit", "password-guessing": "#bruteforce"}
# chi misura Internet per ricerca o per mestiere: si riconosce, non si segnala. Vale solo se il nome e' confermato
STUDY = re.compile(r"(^|\.)(shodan\.io|censys-scanner\.com|censys\.io|shadowserver\.org|binaryedge\.ninja|internet-measurement\.com|rapid7\.com|onyphe\.net|onyphe\.io|leakix\.org|criminalip\.com|netsystemsresearch\.com|internet-census\.org|security\.ipip\.net|driftnet\.io|modat\.io|umich\.edu|rwth-aachen\.de)$")


def lookup(ip):
    """(nome, confermato). Il nome lo scrive chi possiede l'indirizzo: e' confermato solo se riporta allo stesso indirizzo."""
    try: name = socket.gethostbyaddr(ip)[0].lower().rstrip(".")
    except OSError: return "", False
    if not HOST.fullmatch(name): return "", False
    try: return name[:120], ip in {x[4][0] for x in socket.getaddrinfo(name, None)}
    except OSError: return name[:120], False


class Faces(threading.Thread):
    def __init__(self, svc):
        super().__init__(daemon=True, name="attaccanti")
        self.svc, self.store, self.error, self.refused, self.until, self.hold, self.wake, self.lookup = svc, svc.store, None, None, 0, 0, threading.Event(), lookup

    def settings(self): return {"vt": True, "report": False, **(self.store.meta("faces") or {})}

    def attackers(self, t):
        """{indirizzo: (ultima visita, tipi di attacco, falle)} per chi ha attaccato davvero negli ultimi 7 giorni."""
        out, free = {}, set(self.svc.shield.settings()["free"])
        for r in self.store.rows("SELECT ip, last, verdict, data FROM trap WHERE inside=0 AND verdict<>'touch' AND last>? ORDER BY last", (t - WEEK,)):
            x = json.loads(r["data"])
            if not (k := kinds(r["verdict"], x)) or outside(r["ip"]) != r["ip"] or r["ip"] in free: continue
            _, ks, cs = out.get(r["ip"], (0, set(), set()))
            out[r["ip"]] = (r["last"], ks | set(k), cs | {f["cve"] for f in x.get("flaws") or [] if CVE.fullmatch(str(f.get("cve")))})
        return out

    def resolve(self, t, most=15):
        for r in self.store.rows("SELECT t.ip, MAX(t.last) l FROM trap t LEFT JOIN faces f ON f.ip=t.ip WHERE t.inside=0 AND t.verdict<>'touch' AND t.last>? AND (f.ip IS NULL OR f.ts<?) GROUP BY t.ip ORDER BY l DESC LIMIT ?", (t - WEEK, t - WEEK, most)):
            if outside(r["ip"]) != r["ip"]: name, sure = "", False
            else: name, sure = self.lookup(r["ip"])
            self.store.write("INSERT INTO faces(ip, host, sure, ts) VALUES(?,?,?,?) ON CONFLICT(ip) DO UPDATE SET host=excluded.host, sure=excluded.sure, ts=excluded.ts", (r["ip"], name, int(sure), t))
        self.store.write("DELETE FROM faces WHERE ts<? AND COALESCE(sent,0)<?", (t - 30 * DAY, t - 90 * DAY))

    def ready(self, t):
        """Vero se c'e' posto per una richiesta a VirusTotal, e la prende."""
        R = self.svc.rep
        return t >= self.until and R._today() < AUTO_DAY and not R._slot(AUTO_MINUTE)

    def verify(self, t):
        """Una richiesta alla volta: prima chi non e' mai stato controllato, poi le segnalazioni."""
        R, s, who = self.svc.rep, self.settings(), self.attackers(t)
        if not R or not (s["vt"] or s["report"]): return
        known = {r["target"]: r for r in self.store.rows("SELECT target, ts, bad, odd, total FROM reputation")}
        face = {r["ip"]: r for r in self.store.rows("SELECT * FROM faces")}
        try:
            for ip in sorted(who, key=lambda x: -who[x][0]):
                k, f = known.get(ip), face.get(ip) or {}
                again = k and f.get("sent") and k["ts"] < f["sent"] and t > f["sent"] + 3600  # dopo la segnalazione si riguarda una volta
                if (not k or k["ts"] < t - WEEK or again) and self.ready(t):
                    R._read(ip)
                    return
            if not s["report"] or t < self.hold: return
            today = t - t % DAY
            begun = sum((f.get("sent") or 0) >= today for f in face.values())
            for ip in sorted(who, key=lambda x: -((face.get(x) or {}).get("step") or 0)):  # chi e' a meta' prima di tutti
                last, ks, cves = who[ip]
                k, f = known.get(ip), face.get(ip) or {}
                step = f.get("step") or 0
                if not f or step >= len(STEPS) or not k: continue
                if not step and (k["bad"] or t - last < QUIET or begun >= DAILY or f["sure"] and STUDY.search(f["host"]) or self.svc.known.find(ip)): continue
                if not self.ready(t): return
                R._today(1)
                try: R.engine.send(ip, STEPS[step], self.text(last, ks, cves))
                except RepError as e:
                    self.hold, self.refused = t + 900, str(e)  # le verifiche continuano
                    return
                self.refused = None
                self.store.write("UPDATE faces SET step=?, sent=COALESCE(sent, ?) WHERE ip=?", (step + 1, t, ip))
                if step + 1 == len(STEPS): self.svc.audit(f"Trappola: {ip} segnalato a VirusTotal", "trappola")
                return
        except RepError as e:
            self.until = t + 900
            raise
        finally:
            if t >= self.until: self.error = None

    @staticmethod
    def text(last, ks, cves):
        ks = [k for k in WORDS if k in ks]
        return f"Attacked a honeypot on {datetime.fromtimestamp(last, timezone.utc):%Y-%m-%d}: {', '.join(WORDS[k] for k in ks)}{' (' + ', '.join(sorted(cves)[:5]) + ')' if cves else ''}. Automatic report. #honeypot {' '.join(TAGS[k] for k in ks)}"

    def save(self, b):
        s = self.settings()
        if not self.svc.rep: raise RuleError("VirusTotal non è collegato. Nel container esegui: ezyopn --enable-virustotal")
        for k in ("vt", "report"):
            if k in b: s[k] = b[k] is True
        self.store.set_meta("faces", s)
        if "report" in b: self.svc.audit("Segnalazioni a VirusTotal " + ("accese" if s["report"] else "spente"), "app")
        self.wake.set()
        return self.view()

    def of(self, ips):
        """Per la pagina: nome e giudizio di ciascun indirizzo."""
        rep, out = self.svc.rep, {}
        for ip in set(ips):
            f, r = self.store.one("SELECT * FROM faces WHERE ip=?", (ip,)) or {}, self.store.one("SELECT * FROM reputation WHERE target=?", (ip,)) if rep else None
            out[ip] = {"known": self.svc.known.find(ip), "host": f.get("host") or "", "sure": bool(f.get("sure")), "study": bool(f.get("sure") and STUDY.search(f["host"])), "sent": f.get("sent") if (f.get("step") or 0) >= len(STEPS) else None, "vt": rep.show(r) if r else None}
        return out

    def view(self):
        t = time.time()
        who = self.of(self.attackers(t))
        n = lambda f: sum(1 for x in who.values() if f(x))
        return {"linked": bool(self.svc.rep), **self.settings(), "error": self.error or self.refused, "n": len(who), "bad": n(lambda x: x["vt"] and x["vt"]["verdict"] == "bad"), "doubt": n(lambda x: x["vt"] and x["vt"]["bad"] and x["vt"]["verdict"] == "doubt"),
                "new": n(lambda x: x["vt"] and not x["vt"]["bad"]), "wait": n(lambda x: not x["vt"]), "sent": n(lambda x: x["sent"]), "today": self.svc.rep._today() if self.svc.rep else 0}

    def run(self):
        while not self.svc.stop.is_set():
            self.wake.wait(20)
            self.wake.clear()
            if not self.svc.trap: continue
            try:
                self.resolve(time.time())
                self.verify(time.time())
            except RepError as e: self.error = str(e)
            except Exception: log.exception("attaccanti")
