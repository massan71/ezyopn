"""Controlli periodici: comportamenti insoliti, riepilogo del mattino, regole inutili, sicurezza."""
import json, logging, re, threading, time
from datetime import datetime
from . import ettore, rules
from .opnsense import FORWARDS, INCOMING, NDP, OpnError
from .traffic import outside

log = logging.getLogger("watch")
MB = 1_000_000
UNUSED = 30 * 86400


def size(n):
    for unit, k in (("TB", 1e12), ("GB", 1e9), ("MB", 1e6)):
        if n >= k: return f"{n / k:.1f} {unit}".replace(".", ",")
    return f"{n / 1000:.0f} kB"


# --- regole inutili o in conflitto
def covers(a, b, w):
    """Vero se la regola a vale in tutti i casi in cui vale b. Nel dubbio, falso."""
    x, y = a["who"], b["who"]
    if x["type"] == "devices": who = y["type"] == "devices" and set(y["macs"]) <= set(x["macs"])
    else: who = y.get("net") == x["net"] if y["type"] == "network" else all(m in w.devices and w.nets.get(x["net"]) and w.devices[m].get("interface") == w.nets[x["net"]] for m in y["macs"])
    x, y = a["what"], b["what"]
    if x["type"] == "internet": what = y["type"] == "internet" or (y["type"] == "address" and all(outside(i) for i in y["list"]))
    elif x["type"] == "network": what = y == x
    elif "list" in (x["type"], y["type"]): what = x == y
    else: what = y["type"] == "address" and set(y["list"]) <= set(x["list"])
    return who and what and a["ports"] in ("all", b["ports"]) and (a["when"] is None or a["when"] == b["when"])


def cleanup(store, w, live=None, now=None):
    """Consigli sulle regole: [{id, sentence, why}]. Non cambia niente."""
    now, out = now or time.time(), {}
    rs = [{**r, "s": json.loads(r["spec"])} for r in store.rows("SELECT * FROM rules ORDER BY id")]
    on = [r for r in rs if r["active"]]
    for r in rs:
        macs = r["s"]["who"].get("macs", [])
        gone = [m for m in macs if m not in w.devices or (w.devices[m]["last_seen"] or 0) < now - 60 * 86400]
        if live is not None and r["id"] not in live: out[r["id"]] = "In OPNsense non c'è più."
        elif macs and len(gone) == len(macs): out[r["id"]] = "I suoi dispositivi non si vedono da almeno due mesi."
    for b in on:
        for a in on:
            if a is b or b["id"] in out or a["id"] in out or not covers(a["s"], b["s"], w): continue
            if a["s"]["action"] == b["s"]["action"]:
                if not covers(b["s"], a["s"], w) or a["id"] < b["id"]: out[b["id"]] = f"È già compresa in: {rules.sentence(a['s'], w)}."
            elif a["s"]["action"] == "pass": out[b["id"]] = f"Non blocca nulla, perché viene prima: {rules.sentence(a['s'], w)}."
    since = store.meta("hits_since")
    for r in on:
        if r["id"] not in out and since and max(since, r["created"], r["last_hit"] or 0) < now - UNUSED: out[r["id"]] = "Non entra in funzione da almeno 30 giorni."
    return [{"id": r["id"], "sentence": rules.sentence(r["s"], w), "why": out[r["id"]]} for r in rs if r["id"] in out]


class Watch(threading.Thread):
    def __init__(self, svc):
        super().__init__(daemon=True, name="watch")
        self.svc, self.store = svc, svc.store

    def line(self):
        self.svc.speed.tick(self.svc.metered(), bool(self.svc.line and self.svc.line.down))

    def run(self):
        n, h = 0, self.svc.habits
        while not self.svc.stop.wait(60):
            n += 1
            for every, job in ((5, self.unusual), (1, self.line), (30, self.hits), (1, self.morning), (360, self.svc.updates.check), (1, h.offline), (5, h.beacon), (5, h.long), (5, h.night), (10, h.plan), (15, h.ports), (1440, h.clean)):
                if n % every and not (every == 360 and n == 1): continue  # gli aggiornamenti anche appena acceso
                try: job()
                except Exception as e: log.warning("%s: %s", job.__name__, e)

    def _once(self, kind, mac, hours=24):
        return not self.store.one("SELECT 1 FROM alarms WHERE kind=? AND mac=? AND ts>?", (kind, mac, time.time() - hours * 3600))

    def unusual(self, hour=None):
        """Confronta l'ora in corso con le abitudini dell'ultima settimana. Prima di tre giorni di dati non giudica."""
        hour = hour or int(time.time() // 3600)
        own = self.svc.world().my_mac  # le prove di velocita' inviano molto
        def scan(table, col, floor, kind, text):
            start = self.store.one(f"SELECT MIN(hour) h FROM {table}")["h"]
            if start is None or start > hour - 72: return
            by, span = {}, min(168, hour - start)
            for r in self.store.rows(f"SELECT mac, hour, SUM({col}) s FROM {table} WHERE hour BETWEEN ? AND ? AND mac<>'' GROUP BY hour, mac", (hour - 168, hour)): by.setdefault(r["mac"], {})[r["hour"]] = r["s"]
            for mac, h in by.items():
                now, before = h.pop(hour, 0), list(h.values())
                usual = sum(before) / span
                if not self.svc.carrier(mac) and not (kind == "upload" and mac == own) and before and now > max(floor, 5 * usual, 1.5 * max(before)) and self._once(kind, mac): self.svc.alarm(kind, mac, text(now, usual))
        scan("usage", "up", 200 * MB, "upload", lambda n, u: f"Invia molti più dati del solito: {size(n)} in quest'ora, di solito {size(u)}")
        scan("blocks", "n", 300, "blocks", lambda n, u: f"Molti più blocchi del solito: {n} in quest'ora, di solito {u:.0f}")

    def hits(self):
        """OPNsense azzera i contatori a ogni ricarica: qui si ricorda l'ultima volta che una regola e' servita."""
        c = self.svc.control
        if not c or not c.ready: return
        stats, now = self.svc.fw.rule_stats(), time.time()
        if not self.store.meta("hits_since"): self.store.set_meta("hits_since", now)
        for r in self.store.rows("SELECT id FROM rules"):
            if (stats.get(c._id(f"rule:r{r['id']}")) or {}).get("packets"): self.store.write("UPDATE rules SET last_hit=? WHERE id=?", (now, r["id"]))

    # --- riepilogo del mattino
    def facts(self):
        s, now = self.store, time.time()
        h, w = int(now // 3600) - 24, self.svc.world()
        out, day = [], self.svc.traffic.day() if self.svc.traffic else {"down": 0, "up": 0, "top": []}
        out.append(f"{s.one('SELECT COUNT(*) n FROM devices WHERE last_seen>?', (now - 86400,))['n']} dispositivi visti nelle ultime 24 ore")
        if day["down"] or day["up"]:
            top = day["top"][0]
            out.append(f"{size(day['down'])} scaricati e {size(day['up'])} inviati; il più attivo è {w.name(top['mac']) if top['mac'] in w.devices else 'sconosciuto'} con {size(top['down'] + top['up'])}")
        b = s.one("SELECT COALESCE(SUM(n),0) n FROM blocks WHERE hour>?", (h,))["n"]
        out.append(f"{b} collegamenti bloccati")
        new = s.rows("SELECT mac FROM devices WHERE first_seen>? AND EXISTS(SELECT 1 FROM alarms a WHERE a.mac=devices.mac AND a.kind='new_device')", (now - 86400,))
        if new: out.append(("Un dispositivo nuovo: " if len(new) == 1 else f"{len(new)} dispositivi nuovi: ") + ", ".join(w.name(d["mac"]) for d in new[:4] if d["mac"] in w.devices))
        cuts = s.rows("SELECT * FROM outages WHERE start>? OR stop>? OR stop IS NULL", (now - 86400,) * 2)
        if cuts: out.append(f"Internet è mancato {len(cuts)} volt{'a' if len(cuts) == 1 else 'e'}, in tutto {sum((c['stop'] or now) - c['start'] for c in cuts) / 60:.0f} minuti")
        calls = s.rows("SELECT * FROM phone WHERE start>? OR stop>? OR stop IS NULL", (now - 86400,) * 2) if self.svc.phone else []
        if calls: out.append(f"Il telefono non è stato operativo {len(calls)} volt{'a' if len(calls) == 1 else 'e'}")
        if a := s.one("SELECT COUNT(*) n FROM alarms WHERE handled=0")["n"]: out.append(f"{a} allarm{'e' if a == 1 else 'i'} da vedere")
        if c := cleanup(s, w): out.append(f"{len(c)} regol{'a' if len(c) == 1 else 'e'} da rivedere")
        return out

    def morning(self, force=False):
        at, now = self.svc.house.settings()["brief"], datetime.now(self.svc.tz)
        day = now.strftime("%Y-%m-%d")
        late = (now.hour * 60 + now.minute) - (int(at[:2]) * 60 + int(at[3:])) if at else -1
        if not force and (not 0 <= late < 240 or self.store.one("SELECT 1 FROM briefs WHERE day=?", (day,))): return  # se il container era spento, vale per quattro ore
        facts, text = self.facts(), ""
        if self.svc.ettore and self.svc.ettore.auto:
            try: text = self.svc.ettore.brief(facts)
            except ettore.AiError as e: log.info("riepilogo senza Ettore: %s", e)
        self.store.write("INSERT INTO briefs VALUES(?,?,?,?) ON CONFLICT DO UPDATE SET ts=excluded.ts, text=excluded.text, facts=excluded.facts", (day, time.time(), text, json.dumps(facts, ensure_ascii=False)))
        self.store.write("DELETE FROM briefs WHERE ts<?", (time.time() - 30 * 86400,))
        self.svc.notify.push("brief", "Buongiorno dalla tua rete", text or ". ".join(facts) + ".", "home")

    # --- controllo di sicurezza
    def security(self):
        """[{level: ok|warn|info, title, detail}]. Solo letture; un permesso che manca non e' un errore."""
        s, fw, w, out, c = self.store, self.svc.fw, self.svc.world(), [], self.svc.cfg
        add = lambda level, title, detail="": out.append({"level": level, "title": title, "detail": detail})
        def optional(title, what, fn):
            try: fn()
            except OpnError as e:
                if "HTTP 403" in str(e): add("info", title, f"Per controllarlo aggiungi all'utente ezyopn il permesso «{what}».")
                else: add("info", title, "Non leggibile adesso.")
        by_ip = {d["ip"]: m for m, d in w.devices.items() if d["ip"]}
        def forwards():
            for x in (self.store.meta("doors_open") or {}).values(): add("info", f"Porta {x['out']} aperta da te", f"Porta a {w.name(x['mac'])}" + (f", si chiude il {datetime.fromtimestamp(x['until'], self.svc.tz).strftime('%d/%m alle %H:%M')}." if x["until"] else ". Non ha una scadenza: chiudila quando non serve più."))
            ours = self.svc.control.own_nats() if self.svc.control else set()
            rs = [r for r in fw.table(FORWARDS) if str(r.get("disabled", "0")) != "1" and str(r.get("nordr", "0")) != "1" and not r.get("is_automatic") and r.get("uuid") not in ours]
            for r in rs[:20]:
                t = str(r.get("target") or "")
                add("warn", f"Porta {r.get('destination.port') or 'qualsiasi'} aperta da Internet", f"Porta a {w.name(by_ip[t]) if t in by_ip else t or 'un indirizzo'}" + (f", porta {r['local-port']}" if r.get("local-port") else "") + ". Se non la usi, toglila in Firewall, NAT, Destination NAT.")
            if not rs and not self.store.meta("doors_open"): add("ok", "Nessuna porta inoltrata da Internet")
        optional("Porte inoltrate da Internet", "Firewall: NAT: Destination NAT", forwards)
        def incoming():
            wan = c.get("control", {}).get("wan", "wan")
            ours = self.svc.control.own_nats() if self.svc.control else set()
            rs = [r for r in fw.table(INCOMING + wan) if r.get("uuid") not in ours and str(r.get("enabled", "1")) == "1" and r.get("action") == "pass" and str(r.get("direction", "in")) != "out" and r.get("interface")
                  and str(r.get("interfacenot", "0")) != "1" and not r.get("is_automatic")]
            for r in rs[:20]:
                add("warn", "Una regola lascia entrare da Internet", f"«{str(r.get('description') or 'senza descrizione')[:80]}», verso {r.get('destination_net') or 'qualsiasi'}" + (f", porta {r['destination_port']}" if r.get("destination_port") else "") + ".")
            if not rs: add("ok", "Nessun'altra regola lascia entrare da Internet" if self.store.meta("doors_open") else "Nessuna regola lascia entrare da Internet")
        optional("Regole in entrata da Internet", "Firewall: Rules", incoming)
        def updates():
            i = fw.get("/api/diagnostics/system/system_information")
            v, t = str((i.get("versions") or [""])[0]), str(i.get("updates") or "")
            old = (m := re.search(r"\b(\d{2}\.\d{1,2})\b", v)) and self.svc.life.system("opnsense", m[1])
            if old and old["state"] == "ended": add("warn", "Questa versione di OPNsense è finita", self.svc.life.say(old) + " Passa alla successiva da Impostazioni, Aggiornamento di OPNsense.")
            if re.search("pending|in sospeso|in attesa", t, re.I): add("warn", "OPNsense ha aggiornamenti", f"{v}. Installali da Impostazioni, Aggiornamento di OPNsense.")
            elif re.search("check for|verifica|controlla", t, re.I): add("ok", "Nessun aggiornamento noto per OPNsense", v)
            else: add("info", "Aggiornamenti di OPNsense", f"{v}. Controlla in Impostazioni, Aggiornamento di OPNsense.")
        optional("Aggiornamenti di OPNsense", "Lobby: Dashboard", updates)
        two = self.svc.login.two.view()
        if not two["on"]: add("info", "Si entra con la sola password", "Accendi la verifica in due passaggi in Impostazioni: serve anche un codice dal telefono.")
        elif two["spare"] < 3: add("warn", "Codici di riserva quasi finiti", f"Ne restano {two['spare']}. Creane di nuovi in Impostazioni, Verifica in due passaggi.")
        else: add("ok", "Verifica in due passaggi accesa")
        n = self.svc.leaks.state(self.svc.login.mark())
        if n: add("warn", "La password dell'app è già stata rubata altrove", f"Compare {n} volte tra quelle finite in rete. Cambiala dalla shell di Proxmox, con l'ID del container al posto di ID: pct exec ID -- /usr/local/sbin/ezyopn --set-password")
        elif n == 0: add("ok", "La password dell'app non compare tra quelle rubate")
        for x in self.svc.life.checks(w): add(*x)
        m = self.svc.mirror.view()
        strange = [str(p["port"]) for p in m["ports"] or [] if p["state"] == "strange"]
        if not m["on"]: add("info", "Non sai come ti vede Internet", "Accendi il controllo in Sicurezza, Visto da Internet: EzyOpn chiede a Shodan quali porte risultano aperte sul tuo indirizzo.")
        elif strange: add("warn", "Da Internet si vedono porte che non risultano aperte da te", "Porte " + ", ".join(strange[:8]) + ". Dettagli in Visto da Internet.")
        elif m["ts"]: add("ok", "Da Internet non si vedono porte inattese")
        i = self.svc.impostors
        if not i.on(): add("info", "Nessuno controlla gli impostori", "Accendi il controllo in Sicurezza, Impostori: ti avvisa se in casa qualcuno finge di essere il router o un altro dispositivo.")
        elif f := i.found(): add("warn", "Un possibile impostore in casa" if len(f) == 1 else f"{len(f)} possibili impostori in casa", next(iter(f.values()))["text"] + ". Dettagli in Impostori.")
        elif not i.trouble(): add("ok", "Nessun impostore in casa")
        q = [w.name(m) for m, d in w.devices.items() if d.get("quarantine")]
        if q: add("warn", "Un dispositivo in quarantena" if len(q) == 1 else f"{len(q)} dispositivi in quarantena", ", ".join(q[:5]) + ". Decidi se accettare o lasciare isolato.")
        elif self.svc.control: add("ok" if self.svc.house.quarantine() else "info", "Quarantena dei nuovi dispositivi " + ("attiva" if self.svc.house.quarantine() else "spenta"), "" if self.svc.house.quarantine() else "Accendila in Impostazioni: chi arriva resta isolato finché non lo accetti.")
        blind = [w.name(m) for m, d in w.devices.items() if d["online"] and not d.get("custom_name") and not d.get("name") and not d.get("vendor")]
        if blind: add("info", "Un dispositivo senza nome" if len(blind) == 1 else f"{len(blind)} dispositivi senza nome", ", ".join(blind[:5]) + ". Con un nome riconoscerai subito gli estranei.")
        f = self.svc.house.settings()["filters"].get("all", [])
        if self.svc.filters: add("ok" if "threats" in f else "info", "Filtro siti pericolosi " + ("attivo" if "threats" in f else "spento"), "" if "threats" in f else "Lo accendi in Filtri.")
        if self.svc.exposed and not c.get("access", {}).get("enabled"): add("info", "App nella rete locale", "Si apre solo da casa. Non inoltrare mai la sua porta da Internet.")
        optional("Dispositivi IPv6", "Diagnostics: NDP Table", lambda: fw.get(NDP) and None)
        risks = {}
        for m, name, port, why in self.svc.census.risks(): risks.setdefault(m, []).append((name, port, why))
        for m, f in risks.items():
            if m in w.devices: add("warn", f"{w.name(m)}: {f[0][0]} aperto", f"Porta {f[0][1]}. {f[0][2]}" + (f". E altri {len(f) - 1} servizi da vedere" if len(f) > 1 else "") + ". Dettagli in Scansione della rete.")
        if self.svc.nuclei:
            for m, f in self.svc.nuclei.open(): add("warn", f"{w.name(m) if m in w.devices else 'Un dispositivo'}: " + ("un problema" if len(f) == 1 else f"{len(f)} problemi"), f[0]["name"] + (" e altri" if len(f) > 1 else "") + ". I dettagli sono nella pagina del dispositivo, Controllo di sicurezza.")
        order = {"warn": 0, "info": 1, "ok": 2}
        return sorted(out, key=lambda x: order[x["level"]])
