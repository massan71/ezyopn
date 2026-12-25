"""Modifiche a OPNsense: pausa, blocco e regole. Tocca solo oggetti creati da EzyOpn."""
import json, logging, secrets, threading, time, uuid
from datetime import datetime
from zoneinfo import ZoneInfo
from . import rules
from .opnsense import OpnError

log = logging.getLogger("control")
TRIAL = 120  # secondi per confermare una regola nuova
NOBODY = "02:00:00:00:00:00"  # mai usato: tiene viva la tabella quando l'elenco e' vuoto


class Control:
    def __init__(self, cfg, fw, store, world, audit):
        self.fw, self.store, self.world, self.audit = fw, store, world, audit
        self.wan, self.tz = cfg.get("wan", "wan"), ZoneInfo(cfg.get("timezone", "Europe/Rome"))
        self.lock, self.ready, self.error, self._nets = threading.RLock(), False, None, (0, {})
        ns = store.one("SELECT v FROM meta WHERE k='control_ns'")
        self.ns = uuid.UUID(ns["v"]) if ns else uuid.uuid4()
        if not ns: store.write("INSERT INTO meta VALUES('control_ns',?)", (str(self.ns),))
        self.tag = "ezyopn_" + self.ns.hex[:4]

    # --- oggetti in OPNsense, con identificativi decisi da noi
    def _id(self, name):
        """Sempre lo stesso per lo stesso nome. OPNsense accetta solo la forma della versione 4."""
        return str(uuid.UUID(bytes=uuid.uuid5(self.ns, name).bytes, version=4))

    def _alias(self, name, kind, items, about):
        self.fw.save(f"/api/firewall/alias/set_item/{self._id('alias:' + name)}",
                     {"alias": {"enabled": "1", "name": name, "type": kind, "content": "\n".join(items), "description": "EzyOpn: " + about}})

    def _rule(self, name, body, seq, about, on):
        self.fw.save(f"/api/firewall/filter/set_rule/{self._id('rule:' + name)}",
                     {"rule": {**body, "enabled": "1" if on else "0", "sequence": str(seq), "description": ("EzyOpn: " + about).encode()[:240].decode("utf-8", "ignore")}})

    def _drop(self, name, aliases):
        self.fw.save(f"/api/firewall/filter/del_rule/{self._id('rule:' + name)}", {}, ok=("deleted", "not found"))
        self.fw.save("/api/firewall/filter/apply", {}, ok=None)
        for a in aliases: self.fw.save(f"/api/firewall/alias/del_item/{self._id('alias:' + a)}", {}, ok=("deleted", "not found"))

    def _reload(self): self.fw.save("/api/firewall/alias/reconfigure", {}, ok=("ok",))  # ricarica anche le regole
    def _apply(self): self.fw.save("/api/firewall/filter/apply", {}, ok=None)

    def nets(self):
        t, n = self._nets
        if time.monotonic() - t > 300 or not n:
            n = self.fw.networks()
            if self.wan not in n: raise OpnError(f"interfaccia WAN «{self.wan}» non trovata: correggi [control] wan")
            n.pop(self.wan)
            self._nets = (time.monotonic(), n)
        return n

    def prepare(self):
        """Crea (o ripara) le due regole di base."""
        with self.lock:
            self.nets()
            self._alias(self.tag + "_local", "network", rules.LOCAL, "indirizzi locali")
            for mode in ("block", "pause"): self._members(mode)
            self._reload()
            base = {"action": "block", "quick": "1", "interfacenot": "1", "interface": self.wan, "direction": "in", "ipprotocol": "inet46",
                    "protocol": "any", "source_not": "0", "log": "1"}
            self._rule("block", {**base, "source_net": self.tag + "_block", "destination_net": "any", "destination_not": "0"}, 1, "dispositivi bloccati", True)
            self._rule("pause", {**base, "source_net": self.tag + "_pause", "destination_net": self.tag + "_local", "destination_not": "1"}, 2, "Internet in pausa", True)
            self._apply()
            self.ready, self.error = True, None

    def _need(self):
        if not self.ready: raise rules.RuleError("Le modifiche non sono ancora disponibili: " + (self.error or "sto preparando OPNsense, riprova tra poco."))

    def _members(self, mode, macs=None):
        if macs is None: macs = [r["mac"] for r in self.store.rows("SELECT mac FROM holds WHERE mode=?", (mode,))]
        self._alias(f"{self.tag}_{mode}", "mac", sorted(macs) or [NOBODY], {"block": "dispositivi bloccati", "pause": "dispositivi in pausa"}[mode])

    # --- pausa e blocco
    def hold(self, mac, mode, minutes=None, who="app"):
        """mode: 'pause', 'block' oppure None per liberare."""
        with self.lock:
            self._need()
            w = self.world()
            if mac not in w.devices: raise rules.RuleError("Dispositivo non conosciuto.")
            if mode and mac == w.my_mac: raise rules.RuleError("Bloccare il container di EzyOpn ti farebbe perdere il controllo.")
            if mode and w.devices[mac]["ip"] == w.firewall_ip: raise rules.RuleError("Questo è OPNsense: non si può bloccare.")
            if mode not in (None, "pause", "block") or (minutes is not None and not 1 <= minutes <= 10080): raise rules.RuleError("Durata non valida.")
            now = {m: {r["mac"] for r in self.store.rows("SELECT mac FROM holds WHERE mode=?", (m,))} for m in ("pause", "block")}
            want = {m: (s - {mac}) | ({mac} if m == mode else set()) for m, s in now.items()}
            changed = [m for m in now if now[m] != want[m]]
            try:
                for m in changed: self._members(m, want[m])
                if changed: self._reload()
            except OpnError:
                for m in changed:  # si torna allo stato precedente, per quanto possibile
                    try: self._members(m, now[m])
                    except OpnError: pass
                raise
            self.store.write("DELETE FROM holds WHERE mac=?", (mac,))
            if mode: self.store.write("INSERT INTO holds VALUES(?,?,?)", (mac, mode, time.time() + minutes * 60 if minutes else None))
            name = w.name(mac)
            text = {"pause": f"Internet in pausa per {name}" + (f", {minutes} minuti" if minutes else ""), "block": f"{name} bloccato", None: f"{name} di nuovo libero"}[mode]
            self.audit(text, who)
            return {"ok": True, "message": text, "closed": self._close([mac], w) if mode else True}

    def _close(self, macs, w):
        """Chiude i collegamenti gia' aperti, altrimenti continuerebbero."""
        ok = True
        for m in macs:
            if ip := w.devices.get(m, {}).get("ip"):
                try: self.fw.save("/api/diagnostics/firewall/kill_states", {"filter": ip}, ok=("ok",))
                except OpnError as e: ok = False; log.warning("collegamenti di %s non chiusi: %s", ip, e)
        return ok

    # --- regole
    def _names(self, n, spec):
        aliases, body = rules.build(spec, f"{self.tag}_r{n}", self.wan)
        if body["destination_net"] is None: body["destination_net"] = self.tag + "_local"
        return aliases, body

    def list(self):
        w, out = self.world(), []
        live = self.fw.our_rules() if self.ready else {}
        for r in self.store.rows("SELECT * FROM rules ORDER BY id DESC"):
            s = json.loads(r["spec"])
            out.append({"id": r["id"], "sentence": rules.sentence(s, w), "active": bool(r["active"]), "running": bool(r["applied"]),
                        "scheduled": bool(s["when"]), "action": s["action"], "trial_left": max(0, int(r["trial_until"] - time.time())) if r["trial_until"] else None,
                        "missing": bool(live) and self._id(f"rule:r{r['id']}") not in live})
        return out

    def add(self, spec, who="app"):
        with self.lock:
            self._need()
            w = self.world()
            spec = rules.check(spec, w)
            if self.store.one("SELECT COUNT(*) n FROM rules")["n"] >= 100: raise rules.RuleError("Hai già 100 regole: eliminane qualcuna.")
            text = json.dumps(spec, sort_keys=True)
            if self.store.one("SELECT 1 FROM rules WHERE spec=?", (text,)): raise rules.RuleError("Questa regola esiste già.")
            n = self.store.insert("INSERT INTO rules(spec,active,applied,trial_until,created) VALUES(?,0,0,NULL,?)", (text, time.time()))
            aliases, body = self._names(n, spec)
            on = rules.in_window(spec["when"], datetime.now(self.tz))
            try:
                for a in aliases: self._alias(*a, f"regola {n}")
                if aliases: self._reload()
                self._rule(f"r{n}", body, (10 if spec["action"] == "pass" else 1000) + n, rules.sentence(spec, w), on)
                self._apply()
                self.fw.arp()  # OPNsense risponde ancora?
            except OpnError:
                try: self._drop(f"r{n}", [a[0] for a in aliases])
                except OpnError as e: log.error("regola %s non ripulita: %s", n, e)
                self.store.write("DELETE FROM rules WHERE id=?", (n,))
                raise
            self.store.write("UPDATE rules SET active=1, applied=?, trial_until=? WHERE id=?", (int(on), time.time() + TRIAL, n))
            self.audit("Regola creata: " + rules.sentence(spec, w), who)
            if on and spec["action"] == "block": self._close(spec["who"].get("macs", []), w)
            return {"ok": True, "id": n, "trial": TRIAL}

    def _get(self, n):
        r = self.store.one("SELECT * FROM rules WHERE id=?", (int(n),))
        if not r: raise rules.RuleError("Regola non trovata.")
        return r, json.loads(r["spec"])

    def confirm(self, n):
        with self.lock:
            r, s = self._get(n)
            if not r["trial_until"]: raise rules.RuleError("Tempo scaduto: la regola è già stata spenta." if not r["active"] else "Regola già confermata.")
            self.store.write("UPDATE rules SET trial_until=NULL WHERE id=?", (r["id"],))
            self.audit("Regola confermata: " + rules.sentence(s, self.world()), "app")
            return {"ok": True}

    def toggle(self, n, on, who="app"):
        with self.lock:
            self._need()
            r, s = self._get(n)
            w = self.world()
            if on: rules.check(s, w)  # dispositivi e reti possono essere cambiati
            run = on and rules.in_window(s["when"], datetime.now(self.tz))
            self._switch(r, s, run, w)
            self.store.write("UPDATE rules SET active=?, trial_until=? WHERE id=?", (int(on), time.time() + TRIAL if on else None, r["id"]))
            self.audit(f"Regola {'accesa' if on else 'spenta'}: " + rules.sentence(s, w), who)
            return {"ok": True}

    def _switch(self, r, s, run, w):
        self.fw.save(f"/api/firewall/filter/toggle_rule/{self._id('rule:r%d' % r['id'])}/{int(run)}", {}, ok=("Enabled", "Disabled"))
        self._apply()
        self.store.write("UPDATE rules SET applied=? WHERE id=?", (int(run), r["id"]))
        if run and s["action"] == "block": self._close(s["who"].get("macs", []), w)

    def delete(self, n):
        with self.lock:
            self._need()
            r, s = self._get(n)
            self._drop(f"r{r['id']}", [a[0] for a in self._names(r["id"], s)[0]])
            self.store.write("DELETE FROM rules WHERE id=?", (r["id"],))
            self.audit("Regola eliminata: " + rules.sentence(s, self.world()), "app")
            return {"ok": True}

    def remove_all(self):
        """Toglie da OPNsense tutto cio' che EzyOpn ha creato."""
        with self.lock:
            for r in self.store.rows("SELECT * FROM rules"):
                self._drop(f"r{r['id']}", [a[0] for a in self._names(r["id"], json.loads(r["spec"]))[0]])
            self._drop("block", [])
            self._drop("pause", [f"{self.tag}_{x}" for x in ("block", "pause", "local")])
            self._reload()
            self.store.write("DELETE FROM rules")
            self.store.write("DELETE FROM holds")
            self.ready = False

    def tick(self):
        """Fine delle pause, delle prove e degli orari."""
        with self.lock:
            if not self.ready: return self.prepare()
            now = time.time()
            for h in self.store.rows("SELECT * FROM holds WHERE until<=?", (now,)): self.hold(h["mac"], None, who="orario")
            for r in self.store.rows("SELECT id FROM rules WHERE trial_until<=?", (now,)): self.toggle(r["id"], False, who="mancata conferma")
            local = datetime.now(self.tz)
            for r in self.store.rows("SELECT * FROM rules WHERE active=1"):
                s = json.loads(r["spec"])
                if s["when"] and (run := rules.in_window(s["when"], local)) != bool(r["applied"]): self._switch(r, s, run, self.world())

    def loop(self, stop):
        while not stop.is_set():
            try:
                self.tick()
                self.error = None
            except Exception as e:
                if str(e) != self.error: log.warning("modifiche: %s", e)
                self.error = str(e)
                stop.wait(20)
            stop.wait(5)
