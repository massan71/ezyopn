"""Cio' che Splunk riceve in piu': i nomi delle regole di OPNsense, e un riassunto di ogni visita alla trappola. E cio' che manda: i suoi avvisi, sul telefono.

Dalla trappola escono solo parole nostre, numeri e impronte. Restano qui i testi scritti da chi attacca, i nomi utente e le password provate:
quei testi possono contenere istruzioni per l'AI che un giorno leggera' il registro.
"""
import collections, hashlib, json, logging, threading, time
from . import events, flaws, trap
from .apps import PluginError
from .inventory import clean
from .opnsense import INCOMING, OpnError

log = logging.getLogger("registro")
EVERY, HOUR, QUIET, STEP, RING, MOST = 300, 3600, 300, 200, 60, 12  # una visita si racconta quando tace da cinque minuti
KNOWN = {"02f4bab031b57d1e30553ce08e0ec131": "Default deny / state violation rule", "0": "Not a rule: dropped by OPNsense", "ezyopn-misp": "Allowed, but reported by MISP"}

# i nostri avvisi: titolo e frase, con i campi della riga che li ha fatti scattare
OURS = {"Port scan": ("Scansione di porte", "{src} ha provato {ports} porte in un'ora"),
        "Shared scan": ("Scansione divisa tra vicini", "{addresses} indirizzi della rete {net} hanno provato {ports} porte in un giorno"),
        "Device out of its average": ("Dispositivo fuori dalla sua media", "{src_host}: {count} blocchi nell'ultima ora, di solito {average}"),
        "Sudden peak": ("Picco improvviso di blocchi", "{count} blocchi nell'ultima ora, di solito {average}"),
        "Trap: AI agent or someone inside": ("Trappola", "{src} ha toccato la trappola"),
        "Ports on the rise": ("Una porta è molto cercata", "Porta {dest_port}: {today} indirizzi nelle ultime 24 ore, di solito {usual}"),
        "Regular contacts": ("Contatti a intervalli regolari", "{src_host} cerca {dest} ogni {minutes} minuti, e viene bloccato"),
        "OPNsense changed outside EzyOpn": ("OPNsense cambiato a mano", "{user} ha cambiato la configurazione di OPNsense da {src}"),
        "Reported address": ("Indirizzo segnalato da MISP", "{src_host} ha cercato {dest}, segnalato da: {threat}"),
        "No events": ("Splunk non riceve eventi", "Da mezz'ora non arriva nulla nel registro. Apri la pagina Stato")}


def words(x):
    """(titolo, testo) di un avviso di Splunk. I testi arrivano da un altro programma: si ripuliscono."""
    row, name, said = {clean(k, 60): clean(v, 120) for k, v in x["row"]}, clean(x["name"], 100), clean(x["message"], 300)
    title, text = OURS.get(name.removeprefix("EzyOpn - "), ("", "")) if name.startswith("EzyOpn - ") else ("", "")
    try: text = text.format(**row)
    except (KeyError, IndexError): text = ""
    return title or ("Splunk: " + name if name else "Splunk"), said or text or ", ".join(f"{k}: {v}" for k, v in list(row.items())[:6]) or "Un avviso di Splunk è scattato"


def visit(r, dev, names, host):
    """Una riga della trappola come evento. names: i programmi delle firme, gli unici nomi che possono uscire."""
    x, inside = json.loads(r["data"]), bool(r["inside"])
    course, prints = x.get("course") or {}, x.get("prints") or {}
    cves = [f for f in x.get("flaws") or [] if flaws.CVE.fullmatch(str(f.get("cve")))]
    t = {"visit": r["id"], "verdict": r["verdict"], "inside": inside, "attempts": int(r["n"]), "logins": int(x.get("logins") or 0), "seconds": round(r["last"] - r["first"]),
         "ports": [int(p) for p in x.get("ports") or []], "services": sorted({trap.OFFER[int(p)][0] if int(p) in trap.OFFER else f"port {int(p)}" for p in x.get("ports") or []}),
         "tags": [k for k in x.get("tags") or [] if k in trap.TAGS], "tools": sorted({n for n in x.get("names") or [] if n in names}), "flaws": [f["cve"] for f in cves], "fooled": [f["cve"] for f in cves if f.get("fooled") is True],
         "opened": [k for k in trap.LURES if k in course], "used": [k for k in trap.LURES if k in course and course[k][1]], "stage": max((i for i, k in enumerate(trap.TRAIL, 1) if k in course), default=0),
         "home_baits": len(x.get("baits") or []), "linked": len(x.get("links") or [])}
    for k, name in (("tls", "ja4"), ("ssh", "hassh")):
        if k in prints and trap.PRINT[k][1].fullmatch(str(prints[k])): t[name] = prints[k]
    return events.trap(r["ip"], r["last"], dev, t, host)


class Feed(threading.Thread):
    def __init__(self, svc):
        super().__init__(daemon=True, name="registro-in-piu")
        self.svc, self.store, self.names_at, self.names = svc, svc.store, 0, []
        self.level, self.rung = 0, collections.deque(maxlen=MOST)

    def rules(self):
        """[[codice, nome]] di tutte le regole che OPNsense lascia leggere."""
        c, cfg, out = self.svc.control, self.svc.cfg.get("control", {}), dict(KNOWN)
        for net in dict.fromkeys([cfg.get("wan", "wan"), *(c.nets() if c else ())]):
            for r in self.svc.fw.table(INCOMING + net):
                i, n = str(r.get("uuid") or "")[:64], clean(r.get("description") or r.get("descr"), 200)
                if i and n: out[i] = n
        return sorted(map(list, out.items()))

    def tell_rules(self, status):
        if time.time() - self.names_at > HOUR:
            try: self.names, self.names_at = self.rules(), time.time()
            except OpnError as e: log.warning("nomi delle regole: %s", e)
        if not self.names: return
        stamp = hashlib.sha256(json.dumps(self.names).encode()).hexdigest()[:16]
        said = self.store.meta("feed_rules") or {}
        if said.get("stamp") == stamp and said.get("there") == status.get("rules"): return
        r = self.svc.logs.call("/rules", {"rows": self.names})
        self.store.set_meta("feed_rules", {"stamp": stamp, "there": r.get("rules")})

    def tell_trap(self):
        after, now = self.store.meta("feed_trap") or 0, time.time()
        signs = self.store.meta("trap_signs") or {}
        names = {str(i[3]) for i in signs.get("items") or []} | set((signs.get("ips") or {}).values()) | {"ARTEX"}
        while rows := self.store.rows("SELECT * FROM trap WHERE last>? AND last<=? ORDER BY last LIMIT ?", (after, now - QUIET, STEP)):
            w = self.svc.world()
            dev = lambda r: {**w.devices[r["mac"]], "name": w.name(r["mac"])} if r["mac"] in w.devices else None
            out = []
            for r in rows:
                try: out.append(visit(r, dev(r), names, self.svc.name))
                except (KeyError, TypeError, ValueError): log.warning("visita non leggibile")
            self.store.push(out)
            after = rows[-1]["last"]
            self.store.set_meta("feed_trap", after)
            if len(rows) < STEP or self.svc.stop.is_set(): break

    def tick(self):
        """Il registro leggero non ne ha bisogno: lo riceve Splunk, quando il suo plugin sa cosa farne, o un SIEM esterno."""
        if self.svc.logs:
            s = self.svc.logs.status()
            self.level = s.get("feed") or 0
            if not s.get("feed"): return
            self.tell_rules(s)
        if self.svc.trap: self.tell_trap()

    def ring(self):
        """Gli avvisi di Splunk diventano notifiche. Un avviso si toglie da la' solo dopo averlo preso; se il plugin cade in mezzo, non si ripete."""
        took = self.store.meta("feed_rung") or []
        found = self.svc.logs.call("/fired")["rows"]
        if not found: return
        new, now, more = [x for x in found if x["id"] not in took and time.time() - x["ts"] < 86400], time.time(), 0
        for x in new:
            if len(self.rung) == MOST and now - self.rung[0] < HOUR: more += 1; continue
            title, text = words(x)
            self.svc.notify.push("splunk", title, text, "status" if x["name"] == "EzyOpn - No events" else "logs")
            self.rung.append(now)
        if more: log.warning("avvisi di Splunk oltre i %s all'ora, non inviati: %s", MOST, more)
        ids = [x["id"] for x in found]
        self.store.set_meta("feed_rung", (took + ids)[-200:])
        self.svc.logs.call("/fired", {"done": ids})

    def run(self):
        self.svc.stop.wait(20)
        due = 0
        while not self.svc.stop.is_set():
            try:
                if time.time() >= due:
                    due = time.time() + EVERY
                    self.tick()
                if self.level >= 2: self.ring()
            except PluginError as e: log.info("registro: %s", e)
            except Exception: log.exception("registro")
            self.svc.stop.wait(RING)
