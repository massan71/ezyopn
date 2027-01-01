"""Controllo di salute prima di ogni aggiornamento: EzyOpn, OPNsense, access point e switch, controller Omada, MISP. Se qualcosa e' rosso l'aggiornamento non parte."""
import logging, os, shutil, time
from . import health
from .inventory import plain
from .rules import RuleError

log = logging.getLogger("preflight")
ROOM, FULL, HOT, RECENT = 600e6, .95, 90, 3 * 86400  # spazio libero per EzyOpn; disco pieno; memoria di OPNsense; copia recente
SKIP = {"space", "backup"}  # hanno gia' una riga loro


def part(fn, *a):
    """Una riga che non si riesce a controllare e' un dubbio, non un via libera."""
    try: return fn(*a)
    except Exception as e:
        log.info("%s: %s", getattr(fn, "__name__", "?"), e)
        return [("Un controllo non è riuscito", None, plain(str(e))[:120] or "Motivo sconosciuto")]


class Preflight:
    def __init__(self, svc): self.svc = svc

    def running(self, but=""):
        """Cosa si sta gia' aggiornando."""
        s, out = self.svc, []
        if but != "ezyopn" and s.updates.view().get("busy"): out.append("EzyOpn")
        if s.control and but != "opnsense" and s.upgrade.busy(): out.append("OPNsense")
        if run := s.store.meta("omada_fw_run"): out.append(f"«{next(iter(run.values()))['name']}»")
        return out

    def common(self, kind):
        s, out = self.svc, []
        r = self.running(kind)
        out.append(("Altri aggiornamenti", not r, "Nessuno in corso" if not r else f"Si sta aggiornando {', '.join(r)}: aspetta che finisca"))
        alive = not s.fw_error and s.last_sync and time.time() - s.last_sync < 600
        out.append(("OPNsense", True if alive else None if kind == "ezyopn" else False, "Risponde" if alive else "Non risponde a EzyOpn"))
        if s.line:
            down = s.line.view()["down"]
            out.append(("Linea Internet", not down, "Funziona" if not down else "È giù: l'aggiornamento non si scaricherebbe"))
        return out

    def parts(self):
        bad = [x["name"] for x in self.svc.health.check() if x["state"] == "bad" and x["key"] not in SKIP]
        return [("Le altre funzioni", None if bad else True, "Già ferme prima di cominciare: " + ", ".join(bad) if bad else "Funzionano tutte")]

    def copy(self, now=False):
        b = self.svc.backup.view()
        if now and b["on"] and not b["error"]: return [("Copia di sicurezza", True, "La faccio prima di cominciare")]
        fresh = b["last"] and time.time() - b["last"]["ts"] < RECENT
        return [("Copia di sicurezza", True if b["on"] and fresh and not b["error"] else None, "Recente" if b["on"] and fresh and not b["error"] else "Spenta: si accende da Impostazioni" if not b["on"] else "L'ultima non è riuscita" if b["error"] else "L'ultima ha più di tre giorni")]

    def ezyopn(self):
        s = self.svc
        d, (total, free) = shutil.disk_usage(os.path.dirname(os.path.abspath(s.cfg.get("database", "/var/lib/ezyopn/ezyopn.db")))), health.memory()
        out = [("Spazio nel container", d.free > ROOM and d.used / d.total < FULL, f"{d.free / 1e9:.1f} GB liberi".replace(".", ","))]
        if total: out.append(("Memoria del container", True if free > 60 else None, f"{free} MB liberi su {total}"))
        return out + self.copy(True) + [("Ritorno indietro", True, "La versione di adesso resta da parte")]

    def opnsense(self):
        s = self.svc
        can, _ = s.upgrade.snapshots()
        m = s.system.get("mem_usage")
        out = [("Punto di ripristino", True if can else None, "Lo creo prima di cominciare" if can else "Non posso crearlo: fai prima una copia della macchina in Proxmox")]
        if m is not None: out.append(("Memoria di OPNsense", True if m < HOT else None, f"Usata al {round(m)}%"))
        return out + self.copy()

    def apparatus(self, m):
        o = self.svc.omada
        d = next((d for d in o.devices if d["mac"] == m), None)
        if not d: return [("Apparecchio", False, "Non trovato")]
        good = not o.error and d["state"] == "ok"
        alone = d["type"] == "ap" and sum(x["type"] == "ap" and x["state"] == "ok" for x in o.devices) <= 1
        out = [("Controller Omada", not o.error, "Risponde" if not o.error else plain(o.error)), ("Apparecchio", good, "Collegato" if good else "Adesso non risponde")]
        if d["type"] == "ap": out.append(("Wi-Fi durante l'aggiornamento", None if alone else True, "È l'unico access point: il Wi-Fi si ferma per tutti, anche per telecamere e allarme" if alone else "Gli altri access point restano accesi"))
        return out

    def controller(self):
        o = self.svc.omada
        v = o.upkeep.view(o.version)
        out = [(x["what"], x["ok"], x["text"]) for x in v["checks"]]
        if v.get("fresh") is False: out.append(("Container del controller", False, "Non ancora controllato: usa il comando qui sotto"))
        if v["api"] is not None: out.append(("Comandi usati da EzyOpn", True if v["api"] else None, "Ci sono tutti nella documentazione di questa versione" if v["api"] else "Non verificati con questa versione"))
        gone = [d["name"] for d in o.devices if d["state"] != "ok"]
        return [("Controller Omada", not o.error, "Risponde" if not o.error else plain(o.error))] + out + [("Access point e switch", None if gone else True, "Non collegati: " + ", ".join(gone) if gone else "Tutti collegati")]

    def misp(self):
        M = self.svc.misp
        v = M.upkeep.view(M.version)
        out = [("MISP", not M.error, "Risponde" if not M.error else plain(M.error))] + [(x["what"], x["ok"], x["text"]) for x in v["checks"]]
        if v.get("fresh") is False: out.append(("Container di MISP", False, "Non ancora controllato: usa il comando qui sotto"))
        if v["api"] is not None: out.append(("Comandi usati da EzyOpn", True if v["api"] else None, "Stessa serie, la 3.0: non dovrebbero cambiare" if v["api"] else "Non verificati con questa versione"))
        return out

    def view(self, q):
        kind, m = q.get("kind"), str(q.get("mac") or "").lower()
        if kind not in ("ezyopn", "opnsense", "omada", "controller", "misp"): raise KeyError("kind")
        if kind in ("omada", "controller") and not self.svc.omada: raise RuleError("Omada non è collegato.")
        if kind == "misp" and not self.svc.misp: raise RuleError("MISP non è collegato.")
        if kind == "opnsense": self.svc.need()
        own = {"ezyopn": self.ezyopn, "opnsense": self.opnsense, "controller": self.controller, "misp": self.misp}.get(kind)
        rows = part(self.common, kind) + (part(own) if own else part(self.apparatus, m)) + part(self.parts)
        word = "stop" if any(ok is False for _, ok, _ in rows) else "warn" if any(ok is None for _, ok, _ in rows) else "ready"
        return {"word": word, "items": [{"what": a, "ok": b, "text": c} for a, b, c in rows]}

    def need(self, kind, m=""):
        """Ferma un aggiornamento se qualcosa e' rosso."""
        red = [f"{x['what']}, {x['text']}" for x in self.view({"kind": kind, "mac": m})["items"] if x["ok"] is False]
        if red: raise RuleError("Prima di aggiornare sistema questo: " + "; ".join(red) + ".")
