"""Modifiche a OPNsense: pausa, blocco e regole. Tocca solo oggetti creati da EzyOpn."""
import hashlib, json, logging, secrets, threading, time, uuid
from datetime import datetime
from zoneinfo import ZoneInfo
from . import rules, shaper
from .household import COUNTRIES, VPN
from .opnsense import OURS, OpnError

log = logging.getLogger("control")
SINGLE = 24  # paesi con una regola ciascuno
TRIAL = 120  # secondi per confermare una regola nuova


def trial(spec): return 3 * TRIAL if spec["what"]["type"] == "list" else TRIAL  # i filtri DNS impiegano un paio di minuti ad arrivare


NOBODY = "02:00:00:00:00:00"  # mai usato: tiene viva la tabella quando l'elenco e' vuoto


class Control:
    def __init__(self, cfg, fw, store, world, audit, home=None):
        self._codes = {}
        self.fw, self.store, self.world, self.audit, self.home = fw, store, world, audit, home
        self.applied, self.was, self.vpn_error, self.vpn_applied, self.geo_error, self.geo_applied = {"block": None, "pause": None}, None, None, None, None, None
        self.lists_error, self.touched = None, lambda: None
        self.slow_error, self.slow_applied, self.free_error, self.free_applied, self.free_dns = None, None, None, None, True
        self.plug_mac = ""  # scheda di casa del container di gluetun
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

    def _alias(self, name, kind, items, about, **more):
        self.fw.save(f"/api/firewall/alias/set_item/{self._id('alias:' + name)}",
                     {"alias": {"enabled": "1", "name": name, "type": kind, "content": "\n".join(items), "description": "EzyOpn: " + about, **more}})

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
            n.pop((self.store.meta("vpn_plug") or {}).get("if"), None)  # la rete del modulo VPN non e' una rete di casa
            self._nets = (time.monotonic(), n)
        return n

    def own_nats(self):
        """Le nostre deviazioni: quelle sulle reti di casa, e le porte aperte dalla persona con la loro regola."""
        from .doors import ids
        return {*(self._id("nat:" + n) for n in ("dnsall", "ntpall", "freedns", "vpndns")), *(i for i, n in ids(self).items() if str(n) in (self.store.meta("doors_open") or {}))} if self.ready else set()

    def fresh_nets(self): self._nets = (0, {})

    def prepare(self):
        """Crea (o ripara) le due regole di base."""
        with self.lock:
            self.nets()
            self._alias(self.tag + "_local", "network", rules.LOCAL, "indirizzi locali")
            want = self.wanted(self.world())
            for mode in want: self._members(mode, want[mode])
            self._reload()
            base = {"action": "block", "quick": "1", "interfacenot": "1", "interface": self.wan, "direction": "in", "ipprotocol": "inet46",
                    "protocol": "any", "source_not": "0", "log": "1"}
            self._rule("block", {**base, "source_net": self.tag + "_block", "destination_net": "any", "destination_not": "0"}, 1, "dispositivi bloccati", True)
            self._rule("pause", {**base, "source_net": self.tag + "_pause", "destination_net": self.tag + "_local", "destination_not": "1"}, 2, "Internet in pausa", True)
            self._apply()
            self.ready, self.error, self.applied = True, None, want

    def _need(self):
        if not self.ready: raise rules.RuleError("Le modifiche non sono ancora disponibili: " + (self.error or "sto preparando OPNsense, riprova tra poco."))

    def _members(self, mode, macs):
        self._alias(f"{self.tag}_{mode}", "mac", sorted(macs) or [NOBODY], {"block": "dispositivi bloccati", "pause": "dispositivi in pausa"}[mode])

    # --- pausa e blocco
    def wanted(self, w):
        """Chi deve stare nei due elenchi adesso: scelte a mano, quarantena, persone e modalita'."""
        out = {m: {r["mac"] for r in self.store.rows("SELECT mac FROM holds WHERE mode=?", (m,))} for m in ("block", "pause")}
        out["block"] |= {r["mac"] for r in self.store.rows("SELECT mac FROM devices WHERE quarantine=1")}
        if self.home:
            for g in self.home.groups():
                if g["paused"] and not g["slowed"]: out["pause"] |= set(g["macs"])
        safe = {w.my_mac} | {m for m, d in w.devices.items() if d["ip"] == w.firewall_ip or d.get("safe")} | self.rescued()
        return {m: {x for x in s if x in w.devices} - safe for m, s in out.items()}

    # --- accesso d'emergenza: per un po' niente blocca il dispositivo
    def rescued(self): return {m for m, t in (self.store.meta("emergency") or {}).items() if t > time.time()}

    def rescue(self, mac, minutes):
        """minutes: 0 per finire subito."""
        with self.lock:
            self._need()
            w = self.world()
            if mac not in w.devices: raise rules.RuleError("Dispositivo non conosciuto.")
            if w.devices[mac].get("quarantine"): raise rules.RuleError("È in quarantena: accettalo, invece di dargli l'accesso d'emergenza.")
            if minutes and not 5 <= minutes <= 1440: raise rules.RuleError("Durata non valida.")
            old = self.store.meta("emergency") or {}
            new = {m: t for m, t in old.items() if m != mac and t > time.time()} | ({mac: time.time() + minutes * 60} if minutes else {})
            def all_():
                self.push(w)
                self._free(w)
                self._vpn(w)
                self._slow(w)
            self.store.set_meta("emergency", new)
            try: all_()
            except OpnError:
                self.store.set_meta("emergency", old)
                try: all_()
                except OpnError: pass  # ci riprova tick()
                raise
            if not minutes: self._close({mac}, w)
            self.audit(f"Accesso d'emergenza {'per ' + str(minutes) + ' minuti a' if minutes else 'finito per'} {w.name(mac)}", "app")
            return {"ok": True, "dns": self.free_dns}

    def _free(self, w):
        """Una regola che fa passare tutto verso Internet, prima di ogni blocco, e un DNS senza filtri."""
        want = sorted(self.rescued() & set(w.devices))
        if want == self.free_applied or not want and not self.store.meta("free_made"): return
        name, nat = self.tag + "_free", self._id("nat:freedns")
        self.free_applied = None
        self.store.set_meta("free_made", True)
        self._alias(name, "mac", want or [NOBODY], "accesso d'emergenza")
        self._reload()
        self._rule("free", {"action": "pass", "quick": "1", "interfacenot": "1", "interface": self.wan, "direction": "in", "ipprotocol": "inet46", "protocol": "any", "log": "0", "source_net": name, "source_not": "0", "destination_net": self.tag + "_local", "destination_not": "1"}, 7, "accesso d'emergenza", bool(want))
        self._apply()
        try:
            if want: self.fw.save(f"/api/firewall/d_nat/set_rule/{nat}", {"rule": {"disabled": "0", "sequence": "1", "interface": ",".join(self.nets()), "ipprotocol": "inet", "protocol": "tcp/udp", "source": {"network": name, "not": "0"}, "destination": {"network": "any", "port": "53"},
                                   "target": "9.9.9.10", "local-port": "53", "pass": "pass", "natreflection": "disable", "descr": "EzyOpn: DNS senza filtri, accesso d'emergenza"}})
            else: self.fw.save(f"/api/firewall/d_nat/del_rule/{nat}", {}, ok=("deleted", "not found"))
            self.fw.save("/api/firewall/d_nat/apply", {}, ok=None)
            self.free_dns = True
        except OpnError as e:  # senza il permesso cadono tutti i blocchi tranne i filtri DNS
            log.warning("accesso d'emergenza, DNS: %s", e)
            self.free_dns = False
        if not want:
            if "vpnfree" in self._vpn_parts(): return  # la sua copia per la VPN usa ancora l'elenco: si toglie al prossimo giro
            self._drop("free", [name])
            self._reload()
            self.store.set_meta("free_made", False)
        self.fw.arp()  # OPNsense risponde ancora?
        self.free_applied = want

    # --- linea lenta
    def slowed(self, w):
        """Chi va rallentato adesso: scelto a mano, o in un gruppo che a tempo scaduto rallenta invece di fermarsi."""
        out = {r["mac"] for r in self.store.rows("SELECT mac FROM holds WHERE mode='slow'")}
        if self.home:
            for g in self.home.groups():
                if g["slowed"]: out |= set(g["macs"])
        want = self.wanted(w)
        return {m for m in out if m in w.devices} - want["block"] - want["pause"] - self.rescued() - {w.my_mac, self.plug_mac} - {m for m, d in w.devices.items() if d["ip"] == w.firewall_ip or d.get("safe")}

    def _slow(self, w):
        nets, places = {v: k for k, v in self.nets().items()}, {}
        for m in self.slowed(w):
            d = w.devices[m]
            if d.get("interface") in nets and (ips := [x for x in [d["ip"], *w.v6.get(m, [])] if x]): places.setdefault(nets[d["interface"]], []).extend(ips)
        places = {k: sorted(set(v)) for k, v in places.items()}
        if places == self.slow_applied or not places and not self.store.meta("shape_slow"): return
        self.slow_applied = None
        shaper.slow(self.fw, self.store, self._id, places)
        self.slow_applied = places

    def push(self, w=None):
        """Porta OPNsense allo stato voluto. Restituisce False se qualche collegamento aperto non si e' chiuso."""
        w = w or self.world()
        want = self.wanted(w)
        changed = [m for m in want if want[m] != self.applied[m]]
        if not changed: return True
        fresh = set().union(*(want[m] - (self.applied[m] or set()) for m in changed))
        for m in changed: self.applied[m] = None  # se si interrompe a meta', si riscrive tutto
        for m in changed: self._members(m, want[m])
        self._reload()
        for m in changed: self.applied[m] = want[m]
        return self._close(fresh, w)

    def attempt(self, change, undo):
        """Cambia i dati, poi OPNsense. Se OPNsense rifiuta, tutto torna come prima."""
        with self.lock:
            self._need()
            r = change()
            try: return r, self.push()
            except OpnError:
                undo()
                try: self.push()
                except OpnError: pass  # ci riprova tick()
                raise

    def hold(self, mac, mode, minutes=None, who="app"):
        """mode: 'pause', 'block' oppure None per liberare."""
        with self.lock:
            self._need()
            w = self.world()
            if mac not in w.devices: raise rules.RuleError("Dispositivo non conosciuto.")
            if mode and mac == w.my_mac: raise rules.RuleError("Bloccare il container di EzyOpn ti farebbe perdere il controllo.")
            if mode and w.devices[mac]["ip"] == w.firewall_ip: raise rules.RuleError("Questo è OPNsense: non si può bloccare.")
            if mode and w.devices[mac].get("safe"): raise rules.RuleError(f"{w.name(mac)} è intoccabile: per farlo, spegni prima «Intoccabile» nella sua pagina.")
            if mode not in (None, "pause", "block", "slow") or (minutes is not None and not 1 <= minutes <= 10080): raise rules.RuleError("Durata non valida.")
            old, q = self.store.one("SELECT * FROM holds WHERE mac=?", (mac,)), w.devices[mac].get("quarantine", 0)
            def put(row, quarantine):
                self.store.write("DELETE FROM holds WHERE mac=?", (mac,))
                if row: self.store.write("INSERT INTO holds VALUES(?,?,?)", row)
                self.store.write("UPDATE devices SET quarantine=? WHERE mac=?", (quarantine, mac))
            row = (mac, mode, time.time() + minutes * 60 if minutes else None) if mode else None
            _, closed = self.attempt(lambda: put(row, q if mode or who == "orario" else 0), lambda: put(tuple(old.values()) if old else None, q))
            if mode == "slow" or old and old["mode"] == "slow":
                try: self._slow(w)
                except OpnError:
                    put(tuple(old.values()) if old else None, q)
                    try: self.push(w), self._slow(w)
                    except OpnError: pass  # ci riprova tick()
                    raise
            name = w.name(mac)
            text = {"pause": f"Internet in pausa per {name}" + (f", {minutes} minuti" if minutes else ""), "block": f"{name} bloccato", "slow": f"Linea lenta per {name}" + (f", {minutes} minuti" if minutes else ""), None: f"{name} di nuovo libero"}[mode]
            self.audit(text, who)
            return {"ok": True, "message": text, "closed": closed if mode else True}

    def shield(self, mac, on):
        """Intoccabile: niente pausa, blocco, linea lenta, quarantena o regole di blocco con il suo nome, nemmeno per sbaglio."""
        with self.lock:
            self._need()
            w = self.world()
            if mac not in w.devices: raise rules.RuleError("Dispositivo non conosciuto.")
            d = w.devices[mac]
            if on:
                if d.get("quarantine"): raise rules.RuleError("È in quarantena: prima accettalo.")
                if self.store.one("SELECT 1 FROM holds WHERE mac=?", (mac,)): raise rules.RuleError("Adesso è fermo o rallentato: prima riattivalo.")
                named = [s for r in self.store.rows("SELECT spec FROM rules") if (s := json.loads(r["spec"]))["action"] == "block" and mac in s["who"].get("macs", [])]
                if named: raise rules.RuleError("Una regola lo blocca: «" + rules.sentence(named[0], w) + "». Prima eliminala, o toglilo da lì.")
            was, put = int(d.get("safe") or 0), lambda v: self.store.write("UPDATE devices SET safe=? WHERE mac=?", (v, mac))
            if was == int(on): return {"ok": True}
            self.attempt(lambda: put(int(on)), lambda: put(was))
            self.audit(f"{w.name(mac)} {'è intoccabile' if on else 'non è più intoccabile'}", "app")
            return {"ok": True}  # la linea lenta di un gruppo la riallinea tick()

    def _close(self, macs, w):
        """Chiude i collegamenti gia' aperti, altrimenti continuerebbero."""
        ok = True
        for m in macs:
            for ip in [x for x in [w.devices.get(m, {}).get("ip"), *w.v6.get(m, [])] if x]:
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
                        "scheduled": bool(s["when"]), "by_mode": not r["active"] and bool(r["applied"]), "action": s["action"], "trial_left": max(0, int(r["trial_until"] - time.time())) if r["trial_until"] else None,
                        "missing": s["what"]["type"] != "list" and bool(live) and self._id(f"rule:r{r['id']}") not in live})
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
            on = rules.in_window(spec["when"], datetime.now(self.tz))
            if spec["what"]["type"] == "list":
                self.store.write("UPDATE rules SET active=1, applied=?, trial_until=? WHERE id=?", (int(on), time.time() + trial(spec), n))
                try: self._lists(w)
                except OpnError:
                    self.store.write("DELETE FROM rules WHERE id=?", (n,))
                    try: self._lists(w)
                    except OpnError as e: log.error("regola %s non ripulita: %s", n, e)
                    raise
                self.touched()
                self.audit("Regola creata: " + rules.sentence(spec, w), who)
                if on: self._close(self._who(spec, w), w)
                return {"ok": True, "id": n, "trial": trial(spec)}
            aliases, body = self._names(n, spec)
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
            run = on and rules.in_window(s["when"], datetime.now(self.tz)) or r["id"] in self._by_mode()
            self._switch(r, s, run, w)
            self.store.write("UPDATE rules SET active=?, trial_until=? WHERE id=?", (int(on), time.time() + trial(s) if on else None, r["id"]))
            self.audit(f"Regola {'accesa' if on else 'spenta'}: " + rules.sentence(s, w), who)
            return {"ok": True}

    def _by_mode(self):
        """Regole che la modalita' attiva tiene accese."""
        if not self.home: return ()
        s = self.home.settings()
        k, _ = self.home.mode(s=s)
        return s["modes"][k]["rules"] if k else ()

    def _who(self, s, w): return s["who"].get("macs", [])  # per una rete intera i collegamenti aperti si lasciano finire

    def _switch(self, r, s, run, w):
        if s["what"]["type"] == "list":
            self.store.write("UPDATE rules SET applied=? WHERE id=?", (int(run), r["id"]))
            try: self._lists(w)
            except OpnError:
                self.store.write("UPDATE rules SET applied=? WHERE id=?", (r["applied"], r["id"]))
                raise
            self.touched()
            if run: self._close(self._who(s, w), w)
            return
        self.fw.save(f"/api/firewall/filter/toggle_rule/{self._id('rule:r%d' % r['id'])}/{int(run)}", {}, ok=("Enabled", "Disabled"))
        self._apply()
        self.store.write("UPDATE rules SET applied=? WHERE id=?", (int(run), r["id"]))
        if run and s["action"] == "block": self._close(s["who"].get("macs", []), w)

    def delete(self, n):
        with self.lock:
            self._need()
            r, s = self._get(n)
            if s["what"]["type"] != "list":
                self._twin_off(r["id"])
                self._drop(f"r{r['id']}", [a[0] for a in self._names(r["id"], s)[0]])
            self.store.write("DELETE FROM rules WHERE id=?", (r["id"],))
            if s["what"]["type"] == "list":
                self.touched()
                try: self._lists(self.world())
                except OpnError as e: self.lists_error = str(e)  # ci riprova tick()
            self.audit("Regola eliminata: " + rules.sentence(s, self.world()), "app")
            return {"ok": True}

    def remove_all(self):
        """Toglie da OPNsense tutto cio' che EzyOpn ha creato."""
        with self.lock:
            self._vpn_off()
            if self.store.meta("free_made"):
                self.fw.save(f"/api/firewall/d_nat/del_rule/{self._id('nat:freedns')}", {}, ok=("deleted", "not found"))
                self.fw.save("/api/firewall/d_nat/apply", {}, ok=None)
                self._drop("free", [self.tag + "_free"])
                self.store.set_meta("free_made", False)
                self.store.set_meta("emergency", {})
            shaper.turn_off(self.fw, self.store, self._id)
            if self.store.meta("doors_open"):
                from .doors import turn_off
                turn_off(self)
            if self.store.meta("fixed"):
                from .fixed import turn_off
                turn_off(self.fw, self.store, self._id)
            if self.store.meta("ntp_nat"):
                from .clock import turn_off
                turn_off(self.fw, self.store, self._id, self.tag)
            self._lists(None)
            for r in self.store.rows("SELECT * FROM rules"):
                if json.loads(r["spec"])["what"]["type"] == "list": continue
                self._drop(f"r{r['id']}", [a[0] for a in self._names(r["id"], json.loads(r["spec"]))[0]])
            if self.store.meta("feeds_made", False):
                from .protect import FEEDS, OLD
                self._geo_drop([f"bad_{k}" for k in (*FEEDS, *OLD)])
                self.store.set_meta("feeds_made", False)
            if self.store.meta("crowd_made", False):
                self._geo_drop(["bad_crowd", "bad_crowdin"])
                self.store.set_meta("crowd_made", False)
            if self.store.meta("dot_made") or self.store.meta("dot_nat") or self.store.meta("safe_was") is not None:
                from .cipher import turn_off
                turn_off(self.fw, self.store, self._id, self.tag)
            if self.store.meta("ts_was"):
                from .tail import turn_off
                turn_off(self.fw, self.store, self._id)
            for k in ("mine", "shield"):
                if not self.store.meta(f"{k}_made", False): continue
                self._geo_drop([f"bad_{k}", f"bad_{k}in"])
                self.store.set_meta(f"{k}_made", False)
            self.store.set_meta("shield_ips", {})
            if parts := self._geo_parts():
                self._geo_drop([*parts, "geofree"])
                self.store.set_meta("geo_parts", [])
                self.store.set_meta("geo_made", False)
            self._drop("block", [])
            self._drop("pause", [f"{self.tag}_{x}" for x in ("block", "pause", "local")])
            self._reload()
            self.store.write("DELETE FROM rules")
            self.store.write("DELETE FROM holds")
            self.store.write("UPDATE devices SET quarantine=0")
            self.ready = False

    def tick(self):
        """Fine delle pause, delle prove e degli orari."""
        with self.lock:
            if not self.ready: return self.prepare()
            now = time.time()
            for h in self.store.rows("SELECT * FROM holds WHERE until<=?", (now,)): self.hold(h["mac"], None, who="orario")
            for r in self.store.rows("SELECT id FROM rules WHERE trial_until<=?", (now,)): self.toggle(r["id"], False, who="mancata conferma")
            local = datetime.now(self.tz)
            extra, w, failed = self._by_mode(), self.world(), None
            self._announce()
            self.push(w)
            for what, name, field in ((self._free, "accesso d'emergenza", "free_error"), (self._slow, "linea lenta", "slow_error")):
                try:
                    what(w)
                    setattr(self, field, None)
                except OpnError as e:
                    if str(e) != getattr(self, field): log.warning("%s: %s", name, e)
                    setattr(self, field, str(e))
            for r in self.store.rows("SELECT * FROM rules"):
                s = json.loads(r["spec"])
                run = bool(r["active"]) and rules.in_window(s["when"], local) or r["id"] in extra
                if run != bool(r["applied"]):
                    try: self._switch(r, s, run, w)
                    except OpnError as e: failed = e  # una regola tolta da OPNsense non ferma le altre
            try:
                t = self.home and self.home.settings()["geo_trial"]
                if t and t <= now: self.geo_undo("mancata conferma")
                self._geo(w)
                self.geo_error = None
            except OpnError as e:
                if str(e) != self.geo_error: log.warning("paesi: %s", e)
                self.geo_error = str(e)
            try:
                self._lists(w)
                self.lists_error = None
            except OpnError as e:
                if str(e) != self.lists_error: log.warning("elenchi: %s", e)
                self.lists_error = str(e)
            try:
                self._vpn(w)
                self.vpn_error = None
            except OpnError as e:
                if str(e) != self.vpn_error: log.warning("VPN: %s", e)
                self.vpn_error = str(e)
            if failed: raise failed

    def _announce(self):
        """Scrive nello storico le pause decise da orari, limiti e modalita'."""
        if not self.home: return
        now = {g["id"]: (g["name"], g["paused"]) for g in self.home.groups()}
        for i, (name, why) in now.items():
            before = self.was.get(i, (name, None))[1] if self.was is not None else why
            if bool(why) != bool(before) and "a mano" not in (why, before): self.audit(f"Internet {'in pausa' if why else 'di nuovo attivo'} per {name}", why or before)
        self.was = now

    # --- elenchi della persona: la parte con gli indirizzi. Quella con i siti la fanno i filtri DNS
    def _lists_want(self, w):
        """({nome: (tipo, contenuto, descrizione)}, {nome: (regola, posto, descrizione, accesa)})"""
        A, R, s = {}, {}, self.home.settings()
        base = {"action": "block", "quick": "1", "interfacenot": "1", "interface": self.wan, "direction": "in", "ipprotocol": "inet46", "source_not": "0", "destination_not": "0", "log": "1"}
        safe = {w.my_mac} | {m for m, d in w.devices.items() if d["ip"] == w.firewall_ip}
        def body(k, source):
            x, n = w.lists[k], f"{self.tag}_l{k.removeprefix('mio')}"
            A[n + "n"] = ("network", x["nets"], "elenco " + x["name"])
            if x["ports"]: A[n + "p"] = ("port", [p.replace("-", ":") for p in x["ports"]], "porte dell'elenco " + x["name"])
            return {**base, "source_net": source, "destination_net": n + "n", "protocol": "TCP/UDP" if x["ports"] else "any", "destination_port": n + "p" if x["ports"] else ""}
        def people(name, macs, about):
            A[name] = ("mac", sorted(set(macs) & set(w.devices) - safe) or [NOBODY], about)
            return name
        groups, i = {str(g["id"]): g for g in self.home.groups()}, 0
        for scope, keys in sorted(s["filters"].items()):
            for k in keys:
                if not w.lists.get(k, {}).get("nets") or scope != "all" and scope not in groups: continue
                source = "any" if scope == "all" else people(f"{self.tag}_lg{scope}", groups[scope]["macs"], "gruppo " + groups[scope]["name"])
                R[f"l{k.removeprefix('mio')}_{scope}"] = (body(k, source), 75000 + i, f"elenco {w.lists[k]['name']}, " + ("tutta la casa" if scope == "all" else groups[scope]["name"]), True)
                i += 1
        for r in self.store.rows("SELECT * FROM rules ORDER BY id"):
            x = json.loads(r["spec"])
            if x["what"]["type"] != "list" or not w.lists.get(x["what"]["list"], {}).get("nets"): continue
            n, who = r["id"], x["who"]
            source = who["net"] if who["type"] == "network" else people(f"{self.tag}_r{n}_src", who["macs"], f"regola {n}")
            R[f"r{n}"] = (body(x["what"]["list"], source), 1000 + n, rules.sentence(x, w), bool(r["applied"]))
        return A, R

    def _lists(self, w):
        """Porta OPNsense agli elenchi voluti, scrivendo solo cio' che cambia. Senza w toglie tutto."""
        if not self.home: return
        A, R = self._lists_want(w) if w else ({}, {})
        sign = lambda x: hashlib.sha256(json.dumps(x, sort_keys=True).encode()).hexdigest()[:16]
        want = {**{"a:" + k: sign(v) for k, v in A.items()}, **{"r:" + k: sign(v) for k, v in R.items()}}
        have = self.store.meta("lists_fw") or {}
        if want == have: return
        note = lambda: self.store.set_meta("lists_fw", have)
        new = [k for k in want if want[k] != have.get(k)]
        have |= {k: "?" for k in new}  # se si interrompe, si sa comunque cosa c'e' da riscrivere o togliere
        note()
        lists, laws = [k[2:] for k in new if k[0] == "a"], [k[2:] for k in new if k[0] == "r"]
        for k in lists: self._alias(k, *A[k])
        if lists: self.fw.save("/api/firewall/alias/reconfigure", {}, ok=("ok",), timeout=170)
        for k in laws:
            b, seq, about, on = R[k]
            self._rule(k, b, seq, about, on)
        gone = [k for k in have if k not in want]
        for k in gone:
            if k[0] == "r": self.fw.save(f"/api/firewall/filter/del_rule/{self._id('rule:' + k[2:])}", {}, ok=("deleted", "not found"))
        if laws or any(k[0] == "r" for k in gone): self._apply()
        dead = [k[2:] for k in gone if k[0] == "a"]
        for k in dead: self.fw.save(f"/api/firewall/alias/del_item/{self._id('alias:' + k)}", {}, ok=("deleted", "not found"))
        if dead: self._reload()
        if w: self.fw.arp()  # OPNsense risponde ancora?
        have.clear()
        have.update(want)
        note()

    # --- blocco per paese, per tutta la casa
    def geo_codes(self):
        """{identificativo della regola: paese}, per riconoscere i blocchi nei log. Oltre i primi 24 i paesi stanno in una regola sola, e il paese e' vuoto."""
        if not self._codes: self._codes = {self._id("rule:geo"): "", **{self._id("rule:geo_" + c): c for c in COUNTRIES}}
        return self._codes

    def _geo_drop(self, parts):
        for p in parts: self.fw.save(f"/api/firewall/filter/del_rule/{self._id('rule:' + p)}", {}, ok=("deleted", "not found"))
        self._apply()
        for p in parts: self.fw.save(f"/api/firewall/alias/del_item/{self._id('alias:' + self.tag + '_' + p)}", {}, ok=("deleted", "not found"))

    def _geo_parts(self): return self.store.meta("geo_parts") or (["geo"] if self.store.meta("geo_made", False) else [])  # nella 0.6 la regola era una sola

    def _geo(self, w):
        if not self.home: return
        g, have = self.home.settings()["geo"], self._geo_parts()
        on = sorted(set(g["on"]))
        free = sorted((set(g["free"]) & set(w.devices)) | ({w.my_mac} - {""})) if on else []  # EzyOpn resta fuori: gli servono avvisi e tunnel
        if self.geo_applied == (on, free) or (not on and not have): return
        want = {"geo_" + c: [c] for c in on[:SINGLE]} | ({"geo": on[SINGLE:]} if on[SINGLE:] else {})
        self.geo_applied = None
        self.store.set_meta("geo_parts", sorted(set(have) | set(want)))
        if on:
            for p, cs in want.items(): self._alias(f"{self.tag}_{p}", "geoip", cs, "paesi bloccati " + ", ".join(cs), proto="IPv4,IPv6")
            self._alias(self.tag + "_geofree", "mac", free or [NOBODY], "dispositivi esclusi dal blocco per paese")
            self.fw.save("/api/firewall/alias/reconfigure", {}, ok=("ok",), timeout=170)  # la prima volta gli elenchi sono lunghi
            for n, (p, cs) in enumerate(want.items()):  # dopo le regole scelte dalla persona, prima della VPN
                self._rule(p, {"action": "block", "quick": "1", "interfacenot": "1", "interface": self.wan, "direction": "in", "ipprotocol": "inet46", "protocol": "any", "log": "1",
                               "source_net": self.tag + "_geofree", "source_not": "1", "destination_net": f"{self.tag}_{p}", "destination_not": "0"}, 80000 + n, "paesi bloccati " + ", ".join(cs), True)
            self._apply()
            self.fw.arp()  # OPNsense risponde ancora?
        if old := sorted(set(have) - set(want)):
            self._geo_drop(old)
            if not on: self.fw.save(f"/api/firewall/alias/del_item/{self._id('alias:' + self.tag + '_geofree')}", {}, ok=("deleted", "not found"))
            self._reload()
        self.store.set_meta("geo_parts", sorted(want))
        self.store.set_meta("geo_made", False)
        self.geo_applied = (on, free)

    def geo_save(self, on, free):
        with self.lock:
            self._need()
            s = self.home.settings()
            old, trial = s["geo"], s["geo_trial"]
            stricter = bool(set(on) - set(old["on"]) or (on and set(old["free"]) - set(free)))
            if stricter and not trial: self.store.set_meta("geo_prev", old)
            self.home.change(geo={"on": on, "free": free}, geo_trial=time.time() + TRIAL if stricter else trial if on else None)
            try: self._geo(self.world())
            except OpnError:
                self.home.change(geo=old, geo_trial=trial)
                self.geo_applied = None
                raise
            if stricter: self.home.change(geo_trial=time.time() + TRIAL)  # il tempo parte da quando il blocco e' attivo
            self.audit("Paesi bloccati: " + (", ".join(on) or "nessuno"), "app")

    def geo_confirm(self):
        with self.lock:
            if not self.home.settings()["geo_trial"]: raise rules.RuleError("Tempo scaduto: è già tornato tutto come prima.")
            self.home.change(geo_trial=None)
            self.audit("Paesi bloccati: confermati", "app")

    def geo_undo(self, who="app"):
        with self.lock:
            if not self.home.settings()["geo_trial"]: return
            self.home.change(geo=self.store.meta("geo_prev", {"on": [], "free": []}), geo_trial=None)
            self.audit("Paesi bloccati: tornati come prima", who)
            self._geo(self.world())

    # --- elenchi di indirizzi pericolosi, scaricati da OPNsense
    def feeds(self, on, feeds, more={}):
        with self.lock:
            self._need()
            names = [f"bad_{k}" for k in feeds]
            def drop():
                self._geo_drop(names)
                self._reload()
                self.store.set_meta("feeds_made", False)
            if not on: return drop() if self.store.meta("feeds_made") else None
            self.store.set_meta("feeds_made", True)
            try:
                for k, (title, urls, days) in feeds.items(): self._alias(f"{self.tag}_bad_{k}", "urltable", urls, title, **{"updatefreq": days, **more.get(k, {})})
                self.fw.save("/api/firewall/alias/reconfigure", {}, ok=("ok",), timeout=170)
                for n, (k, f) in enumerate(feeds.items()):
                    self._rule(f"bad_{k}", {"action": "block", "quick": "1", "interfacenot": "1", "interface": self.wan, "direction": "in", "ipprotocol": "inet46", "protocol": "any", "log": "1",
                                            "source_net": "any", "source_not": "0", "destination_net": f"{self.tag}_bad_{k}", "destination_not": "0"}, 70000 + n, "pericolosi: " + f[0], True)
                self._apply()
                time.sleep(1)
                self.fw.arp()  # OPNsense risponde ancora? Altrimenti si torna indietro
            except OpnError:
                try: drop()
                except OpnError as e: log.error("elenchi non ripuliti: %s", e)
                raise

    def feeds_drop(self, keys):
        with self.lock:
            self._need()
            self._geo_drop([f"bad_{k}" for k in keys])
            self._reload()

    def crowd(self, on):
        """Elenco di CrowdSec: l'alias con le credenziali lo crea la persona in OPNsense, qui si crea solo un gruppo che lo richiama."""
        with self.lock:
            self._need()
            parts, name = ["bad_crowd", "bad_crowdin"], f"{self.tag}_bad_crowd"
            def drop():
                self._geo_drop(parts)
                self._reload()
                self.store.set_meta("crowd_made", False)
            if not on: return drop() if self.store.meta("crowd_made") else None
            if not self.fw.has_crowdsec(): raise OpnError("in OPNsense manca l'alias «crowdsec»")
            self.store.set_meta("crowd_made", True)
            try:
                self._alias(name, "networkgroup", ["crowdsec"], "indirizzi segnalati da CrowdSec")
                self.fw.save("/api/firewall/alias/reconfigure", {}, ok=("ok",), timeout=170)
                body = {"action": "block", "quick": "1", "interfacenot": "1", "direction": "in", "ipprotocol": "inet46", "protocol": "any", "source_not": "0", "destination_not": "0"}
                self._rule("bad_crowd", {**body, "interface": self.wan, "log": "1", "source_net": "any", "destination_net": name}, 70050, "pericolosi: CrowdSec", True)
                # e da Internet verso casa: serve a chi ha porte aperte. Senza registro, sarebbe solo rumore
                self._rule("bad_crowdin", {**body, "interface": ",".join(self.nets()), "log": "0", "source_net": name, "destination_net": "any"}, 70051, "pericolosi in entrata: CrowdSec", True)
                self._apply()
                time.sleep(1)
                self.fw.arp()
            except OpnError:
                try: drop()
                except OpnError as e: log.error("CrowdSec non ripulito: %s", e)
                raise

    def mine(self, ips, before, mac="", kind="mine"):
        """Indirizzi bloccati a mano, o dallo scudo della trappola (kind «shield»). Se OPNsense rifiuta, torna l'elenco di prima."""
        with self.lock:
            self._need()
            parts, name, about, first = [f"bad_{kind}", f"bad_{kind}in"], f"{self.tag}_bad_{kind}", {"mine": "indirizzi bloccati a mano", "shield": "scudo della trappola"}[kind], {"mine": 70060, "shield": 70062}[kind]
            def put(items):
                if not items:
                    self._geo_drop(parts)
                    self._reload()
                    return self.store.set_meta(f"{kind}_made", False)
                made = self.store.meta(f"{kind}_made")
                self.store.set_meta(f"{kind}_made", True)
                self._alias(name, "network" if any("/" in x for x in items) else "host", items, about)  # «host» non accetta le reti
                self._reload()
                if made: return
                body = {"action": "block", "quick": "1", "interfacenot": "1", "direction": "in", "ipprotocol": "inet46", "protocol": "any", "source_not": "0", "destination_not": "0"}
                self._rule(parts[0], {**body, "interface": self.wan, "log": "1", "source_net": "any", "destination_net": name}, first, about, True)
                self._rule(parts[1], {**body, "interface": ",".join(self.nets()), "log": "0", "source_net": name, "destination_net": "any"}, first + 1, about + ", in entrata", True)
                self._apply()
            try:
                put(ips)
                self.fw.arp()
            except OpnError:
                if not before: self.store.set_meta(f"{kind}_made", False)
                try: put(before)
                except OpnError as e: log.error("%s, elenco non ripristinato: %s", about, e)
                raise
            if mac:
                w = self.world()
                if mac in w.devices and mac != w.my_mac: self._close([mac], w)

    def reason_codes(self):
        """Regola -> motivo del blocco, per le statistiche."""
        out = {self._id(f"rule:bad_{k}"): "feeds" for k in ("rp", "drop", "et", "crowd", "mine", "shield")} | {k: "geo" for k in self.geo_codes()}
        return out | {self._id(f"rule:r{r['id']}"): "rule" for r in self.store.rows("SELECT id FROM rules")} | {self._id("rule:" + k[2:]): "rule" for k in self.store.meta("lists_fw") or {} if k.startswith("r:l")} | {self._id("rule:block"): "hold", self._id("rule:pause"): "hold", self._id("rule:vpnstop"): "vpn", self._id("rule:vpnout"): "vpn", self._id("rule:vpndns6"): "vpn"}

    def feed_codes(self, feeds): return {self._id(f"rule:bad_{k}"): k for k in feeds}

    def feed_sizes(self, feeds):
        rows = {r.get("name"): r for r in self.fw.table(OURS)}
        return {k: int(rows.get(f"{self.tag}_bad_{k}", {}).get("current_items") or 0) for k in feeds}

    # --- uscita dalla VPN
    def _vpn_parts(self): return self.store.meta("vpn_parts") or (["vpnstop", "vpn"] if self.store.meta("vpn_made", False) else [])  # fino alla 0.19 le regole erano sempre due

    def _vpn_remove(self, parts):
        if not parts: return
        if "vpndns" in parts:
            self.fw.save(f"/api/firewall/d_nat/del_rule/{self._id('nat:vpndns')}", {}, ok=("deleted", "not found"))
            self.fw.save("/api/firewall/d_nat/apply", {}, ok=None)
        for p in parts:
            if p != "vpndns": self.fw.save(f"/api/firewall/filter/del_rule/{self._id('rule:' + p)}", {}, ok=("deleted", "not found"))
        self._apply()

    def _vpn_off(self):
        """L'ordine conta: chi blocca si toglie per ultimo, e l'elenco dei dispositivi dopo le regole che lo usano."""
        parts = self._vpn_parts()
        if not parts: return
        self._vpn_remove(sorted(parts, key=lambda p: p in ("vpnstop", "vpnout")))
        self.fw.save(f"/api/firewall/alias/del_item/{self._id('alias:' + self.tag + '_vpn')}", {}, ok=("deleted", "not found"))
        self._reload()
        self.store.set_meta("vpn_parts", [])
        self.store.set_meta("vpn_made", False)

    def _twin_off(self, n):
        """La copia per la VPN di una regola «Consenti» usa gli stessi elenchi: va tolta prima della regola."""
        parts, p = self._vpn_parts(), f"vpnr{n}"
        if p not in parts: return
        self._vpn_remove([p])
        self.store.set_meta("vpn_parts", [x for x in parts if x != p])
        self.vpn_applied = None

    def _vpn_want(self, w):
        """(gateway, elenco, chi non e' in elenco?, DNS nella VPN, scheda, regole «Consenti» accese), oppure None. Con il plugin l'uscita e' garantita: vedi _vpn."""
        from .tunnel import NAME
        v = {**VPN, **self.home.settings()["vpn"]}
        if not v["gateway"]: return None
        free = bool(self.rescued())
        safe = ({w.my_mac} | {m for m, d in w.devices.items() if d["ip"] == w.firewall_ip}) - {""}
        if v["gateway"] != NAME:
            macs = sorted(set(v["macs"]) & set(w.devices) - safe)
            return (v["gateway"], macs, False, False, "", [], False) if macs else None
        plug = self.store.meta("vpn_plug") or {}
        if not (v["on"] and plug.get("ready")): return None
        if self.plug_mac: safe.add(self.plug_mac)  # il container del plugin deve uscire dalla linea normale, o il tunnel passerebbe da se stesso
        allow = [r["id"] for r in self.store.rows("SELECT id, spec FROM rules WHERE applied=1 ORDER BY id") if json.loads(r["spec"])["action"] == "pass"]
        if v["all"]: return (NAME, sorted(set(v["free"]) & set(w.devices) | safe), True, v["dns"], plug["if"], allow, free)
        macs = sorted(set(v["macs"]) & set(w.devices) - safe - set(v["free"]))  # «Mai dalla VPN» vince sempre
        return (NAME, macs, False, v["dns"], plug["if"], allow, free) if macs else None

    def _vpn(self, w):
        if not self.home: return
        want, have = self._vpn_want(w), self._vpn_parts()
        if want == self.vpn_applied and (want or not have): return
        first, before, self.vpn_applied = self.vpn_applied is None and bool(have), self.vpn_applied, None
        inside = lambda x: set() if not x else set(w.devices) - set(x[1]) if x[2] else set(x[1])
        if not want: self._vpn_off()
        else:
            gateway, macs, others, dns, nic, allow, free = want
            name, mark = self.tag + "_vpn", self.tag + "_via"
            who = {"source_net": name, "source_not": "1" if others else "0"}
            out = {**who, "destination_net": self.tag + "_local", "destination_not": "1"}
            base = {"quick": "1", "interfacenot": "1", "interface": self.wan, "direction": "in", "protocol": "any"}
            rows = {"vpnstop": ({**base, **out, "action": "block", "ipprotocol": "inet46", "log": "1"}, 90001, "niente Internet fuori dalla VPN"),
                    "vpn": ({**base, **out, "action": "pass", "ipprotocol": "inet", "gateway": gateway, "log": "0"}, 90000, "Internet tramite VPN")}
            if nic:
                # Il contrassegno resta sul pacchetto: se una regola lo lasciasse passare senza la VPN, per esempio perche' qualcuno ha spento il gateway, si ferma in uscita.
                rows = {"vpnout": ({**base, "interface": nic, "direction": "out", "source_net": "any", "source_not": "0", "destination_net": "any", "destination_not": "0", "tagged": mark, "action": "block", "ipprotocol": "inet46", "log": "1"}, 3, "chi usa la VPN esce solo da li'"),
                        "vpntag": ({**base, **out, "quick": "0", "action": "pass", "ipprotocol": "inet46", "tag": mark, "log": "0"}, 4, "contrassegna chi usa la VPN"), **rows}
                for n in allow:  # le regole «Consenti» vengono prima della VPN: per questi dispositivi valgono, ma passando dalla VPN
                    r = self.store.one("SELECT spec FROM rules WHERE id=?", (n,))
                    rows[f"vpnr{n}"] = ({**self._names(n, json.loads(r["spec"]))[1], "ipprotocol": "inet", "gateway": gateway, "tagged": mark}, 5, f"regola {n}, tramite VPN")
                if free: rows["vpnfree"] = ({**base, "source_net": self.tag + "_free", "source_not": "0", "destination_net": self.tag + "_local", "destination_not": "1", "action": "pass", "ipprotocol": "inet", "gateway": gateway, "tagged": mark, "log": "0"}, 5, "accesso d'emergenza, tramite VPN")
                if dns: rows["vpndns6"] = ({**base, **who, "destination_net": "any", "destination_not": "0", "destination_port": "53", "protocol": "TCP/UDP", "action": "block", "ipprotocol": "inet6", "log": "0"}, 6, "DNS solo nella VPN")
            self.store.set_meta("vpn_parts", sorted(set(have) | set(rows) | ({"vpndns"} if nic and dns else set())))
            self._alias(name, "mac", macs or [NOBODY], "dispositivi fuori dalla VPN" if others else "dispositivi in VPN")
            self._reload()
            for k, (body, seq, about) in rows.items(): self._rule(k, body, seq, about, True)
            self._apply()
            if nic and dns:
                self.fw.save(f"/api/firewall/d_nat/set_rule/{self._id('nat:vpndns')}", {"rule": {"disabled": "0", "sequence": "1", "interface": ",".join(self.nets()), "ipprotocol": "inet", "protocol": "tcp/udp", "source": {"network": name, "not": who["source_not"]},
                             "destination": {"network": "any", "port": "53"}, "target": "172.31.77.2", "local-port": "53", "pass": "pass", "natreflection": "disable", "descr": "EzyOpn: DNS nella VPN"}})
                self.fw.save("/api/firewall/d_nat/apply", {}, ok=None)
            keep = set(rows) | ({"vpndns"} if nic and dns else set())
            self._vpn_remove(sorted(set(have) - keep))
            self.store.set_meta("vpn_parts", sorted(keep))
            self.fw.arp()  # OPNsense risponde ancora?
        old, new = inside(before), inside(want)
        moved = old | new if before and want and (before[0], before[3]) != (want[0], want[3]) else old ^ new  # cambiando gateway o DNS riguarda tutti
        if not first: self._close(moved - {w.my_mac, self.plug_mac} - {m for m, d in w.devices.items() if d["ip"] == w.firewall_ip}, w)
        self.vpn_applied = want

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
