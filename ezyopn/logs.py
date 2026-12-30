"""Registro degli eventi: gli eventi del SIEM conservati in casa, nel plugin con VictoriaLogs o con Splunk, e la ricerca per l'app e per Claude."""
import re, time
from datetime import datetime, timedelta
from .apps import Plugin, PluginError  # noqa: F401
from .inventory import clean
from .rules import RuleError

KINDS = {"blocks": "Blocchi", "passes": "Consentiti", "alarms": "Allarmi", "changes": "Modifiche"}
SETS = {"opnsense.firewall": "blocks", "ezyopn.alarm": "alarms", "ezyopn.audit": "changes"}
HOURS = (1, 24, 168, 720, 2160, 8760)
PAGE = 100


class Logs(Plugin):
    def read(self, fn, *a, **k):
        """Per l'app: un guasto del plugin diventa un messaggio, non un errore del servizio."""
        try: return fn(*a, **k)
        except PluginError as e: raise RuleError(f"Il registro non risponde: {e}") from None

    def insert(self, events): return self.call("/insert", {"events": events}, wait=30)

    def licence(self, now=None):
        """(stato, spiegazione, rimedio) della licenza di Splunk, per la pagina Stato."""
        s, now = self.status(), now or time.time()
        fix = "Le possibilità sono nella guida di Splunk, su GitHub: docs/splunk.it.md"
        if "licence" not in s: return None  # VictoriaLogs non ne ha bisogno
        if s["licence"] == "Free": return "warn", "Licenza Free: chi è in casa apre Splunk senza password", fix
        if not s.get("until"): return "ok", "", ""
        left = int((s["until"] - now) // 86400)
        if left < 0: return "bad", "La prova di Splunk è finita: le ricerche si fermano finché non cambi licenza", fix
        return ("warn" if left < 14 else "ok"), f"La prova di Splunk finisce tra {left} giorni" if left != 1 else "La prova di Splunk finisce domani", fix

    def keep(self, days): return self.call("/days", {"days": days})
    def wipe(self): return self.call("/wipe")

    def search(self, text="", kind=None, mac=None, hours=24, skip=0, limit=PAGE, end=None, count=True):
        if kind and kind not in KINDS: raise RuleError("Tipo di evento non valido.")
        if hours not in HOURS: raise RuleError("Periodo non valido.")
        end = int(end or time.time() + 1)
        return self.call("/search", {"text": str(text or "")[:200], "kind": kind, "mac": mac, "start": end - hours * 3600, "end": end, "step": 300 if hours == 1 else 3600, "skip": skip, "limit": limit, "count": count})


def said(r):
    """Per il SIEM l'azione resta in inglese; qui si legge in italiano."""
    text, act = clean(r.get("_msg"), 400), {"block": "bloccato", "reject": "rifiutato", "pass": "passato"}
    v = act.get(r.get("event.action")) if r.get("event.dataset") in SETS and "firewall" in str(r.get("event.dataset")) else None
    return text.replace(f": {r['event.action']} ", f": {v} ", 1) if v else text


def rows(found, names):
    """names: {mac: nome attuale}. I testi arrivano da un altro programma: si ripuliscono comunque."""
    out = []
    for r in found:
        macs = [str(r.get(k, "")).replace("-", ":").lower() for k in ("source.mac", "destination.mac")]
        mac = next((m for m in macs if m in names), None)
        kind = SETS.get(r.get("event.dataset"), "")
        if kind == "blocks" and r.get("event.action") == "pass": kind = "passes"
        out.append({"ts": stamp(r["_time"]), "kind": kind, "text": said(r), "mac": mac, "name": names.get(mac), "ip": clean(r.get("source.ip"), 60)})
        if kind in ("blocks", "passes") and (p := pair(r)): out[-1] |= p
    return out


def pair(r):
    """Le due parti di una riga del firewall: {act, proto, src, dst}, ognuna {ip, mac, port}. None se la riga non ha la forma attesa."""
    a, b = clean(r.get("source.ip"), 60), clean(r.get("destination.ip"), 60)
    m = a and b and re.fullmatch(r".*: (block|reject|pass) ([\w-]{1,20}) \S+ .*?" + re.escape(b) + r"(?::(\d{1,5}))?", str(r.get("_msg")), re.S)
    if not m: return None
    mac = lambda k: str(r.get(k, "")).replace("-", ":").lower()
    return {"act": m[1], "proto": m[2], "src": {"ip": a, "mac": mac("source.mac")}, "dst": {"ip": b, "mac": mac("destination.mac"), "port": m[3]}}


def label(found, names, house, mine, known, resolve, outside):
    """Mette il nome accanto a ogni indirizzo. names: {mac: nome}, house: {ip: nome} per chi non ha un MAC nella riga. Vero se qualche nome deve ancora arrivare."""
    sides = [s for r in found if "src" in r for s in (r["src"], r["dst"])]
    far = {s["ip"] for s in sides if not s["mac"] and s["ip"] not in mine and s["ip"] not in house and outside(s["ip"])}
    dns, wait = resolve(far) if far else ({}, False)
    for s in sides:
        ip, m = s["ip"], s.pop("mac")
        if ip in mine: s["mine"] = True; continue
        n = names.get(m) or house.get(ip) or (ip in far and (clean(dns.get(ip), 120) or (known(ip) or {}).get("name"))) or ""
        s["name"] = "" if n == ip else n
    return wait


def stamp(t):
    """VictoriaLogs scrive fino ai nanosecondi, che Python non legge."""
    head, _, rest = str(t).rstrip("Z").partition(".")
    return datetime.fromisoformat(head + "+00:00").timestamp() + float("0." + (rest[:6] or "0"))


def chart(hits, hours, end, tz):
    """Colonne pronte per il grafico: cinque minuti, un'ora o un giorno di casa."""
    if hours <= 24:
        step = 300 if hours == 1 else 3600
        first = int(end - hours * 3600) // step * step
        xs = list(range(first, int(end), step))
        slot = lambda t: int(t) // step * step
    else:
        step = 86400 if hours <= 2160 else 7 * 86400
        def slot(t):
            d = datetime.fromtimestamp(t, tz).replace(hour=0, minute=0, second=0, microsecond=0)
            return int((d if step == 86400 else d - timedelta(days=d.weekday())).timestamp())
        xs, t = [], end - hours * 3600
        while t < end + 86400 and (s := slot(t)) <= end:
            if not xs or s != xs[-1]: xs.append(s)
            t += 43200
    at, out = {x: i for i, x in enumerate(xs)}, {k: [0] * len(xs) for k in ("blocks", "alarms", "changes")}
    for name, items in hits.items():
        if not (k := SETS.get(name)): continue
        for t, n in items:
            i = at.get(slot(stamp(t)))
            if i is not None: out[k][i] += int(n)
    return {"times": xs, "step": step, **out, "total": sum(map(sum, out.values()))}
