"""Uscita da una VPN con il plugin di gluetun. Facoltativo: senza il plugin questo modulo non parte.

In OPNsense crea una scheda, un gateway e nient'altro; le regole stanno in control.py. Le credenziali passano di qui verso il plugin e non si conservano.
"""
import logging, threading, time, uuid
from .apps import Plugin, PluginError
from .household import VPN
from .inventory import clean
from .opnsense import OpnError
from .rules import RuleError

log = logging.getLogger("tunnel")
NAME = "EzyOpnVPN"  # nome della scheda e del gateway in OPNsense: EzyOpn tocca solo questi
EVERY, PATIENCE = 15, 150  # secondi tra due letture; secondi di VPN ferma prima di avvisare
SHORTEST, LONGEST, TRIES = 5, 7 * 1440, 3  # minuti tra due cambi di indirizzo; tentativi per averne uno diverso
FIELDS = ("provider", "type", "name", "place", "city", "secrets")


class Gluetun(Plugin):
    def providers(self): return self.call("/providers", wait=90)["providers"]
    def places(self, p, t): return self.call("/places", {"provider": p, "type": t}, wait=90)
    def attempt(self, b): return self.call("/try", b).get("ok")
    def another(self): return self.call("/another").get("ok")


def help_for(e):
    """Dice quale permesso manca, invece del percorso rifiutato."""
    t = str(e)
    if "HTTP 403" in t:
        for path, name in (("interfaces/assignment", "Interfaces: Assign network ports"), ("routing/settings", "System: Gateways"), ("firewall/d_nat", "Firewall: NAT: Destination NAT")):
            if path in t: return f"in OPNsense aggiungi all'utente ezyopn il permesso «{name}»"
    if "HTTP 404" in t and "interfaces/assignment" in t:
        return f"questa versione di OPNsense non sa assegnare la scheda da sola: fallo a mano in Interfaces, Assignments, con nome {NAME}, IPv4 statico 172.31.77.1/30 e nessun gateway, poi riprova"
    return t


def wait_for(fn, secs=20):
    end = time.monotonic() + secs
    while not (r := fn()):
        if time.monotonic() > end: return None
        time.sleep(1)
    return r


def link(fw, store, nic, say=lambda t: None):
    """Prepara OPNsense: scheda, poi gateway. Si puo' ripetere: riparte da cio' che c'e' gia'."""
    say("Cerco la scheda in OPNsense")
    find = lambda: next((k for k, v in fw.networks().items() if v == NAME), None)
    try: rows = fw.assignments()
    except OpnError as e:
        if "HTTP 404" not in str(e) or not find(): raise  # OPNsense meno recente: va bene la scheda assegnata a mano
        rows = None
    if rows is not None:
        mine, pending = next((r for r in rows if r.get("descr") == NAME), None), [r for r in rows if r.get("pending_action") and r.get("descr") != NAME]
        stuck = "in OPNsense ci sono modifiche alle interfacce lasciate a metà. Apri Interfaces, Assignments, controllale e applicale o annullale, poi riprova"
        if pending or (not mine and fw.assign_pending()): raise OpnError(stuck)
        if not mine:
            dev = next((k for k, v in fw.ports().items() if nic.lower() in v.lower()), None)
            if not dev: raise OpnError("OPNsense non vede ancora la scheda nuova: riavvialo quando Internet può mancare per qualche minuto, poi riprova")
            if used := next((r for r in rows if r.get("if") == dev), None): raise OpnError(f"la scheda del modulo in OPNsense è già assegnata a «{clean(used.get('descr'), 40)}»: liberala in Interfaces, Assignments")
            say("Assegno la scheda")
            fw.save("/api/interfaces/assignment/add_item", {"interface": {"if": dev, "descr": NAME, "enable": "1", "lock": "0", "type4": "staticv4", "ipaddr": "172.31.77.1/30"}})
            rows = fw.assignments()
            if any(r.get("pending_action") and r.get("descr") != NAME for r in rows): raise OpnError(stuck)  # applicare toccherebbe anche schede non nostre
            mine = next((r for r in rows if r.get("descr") == NAME), None) or {"pending_action": "update"}
        if mine.get("pending_action"): fw.save("/api/interfaces/assignment/reconfigure", {}, ok=("ok",), timeout=120)
    if not (name := wait_for(find)): raise OpnError("la scheda è stata assegnata ma non compare tra le reti: riprova tra un minuto")
    plug = {"if": name, "gw": (store.meta("vpn_plug") or {}).get("gw") or str(uuid.uuid4())}
    store.set_meta("vpn_plug", {**plug, "ready": False})
    say("Creo il gateway")
    # force_down: OPNsense non lo sceglie mai come uscita per tutta la casa, nemmeno se la linea principale perde il suo. Le regole che lo nominano funzionano lo stesso.
    fw.save(f"/api/routing/settings/set_gateway/{plug['gw']}", {"gateway_item": {"disabled": "0", "name": NAME, "descr": "EzyOpn: uscita dalla VPN, solo per i dispositivi scelti", "interface": name, "ipprotocol": "inet", "gateway": "172.31.77.2",
                                                                                "defaultgw": "0", "fargw": "0", "monitor_disable": "1", "force_down": "1", "priority": "255", "weight": "1"}})
    fw.save("/api/routing/settings/reconfigure", {}, ok=("ok",), timeout=120)
    if not wait_for(lambda: NAME in fw.gateways()): raise OpnError("il gateway è stato creato ma le regole non lo vedono ancora: riprova tra un minuto")
    fw.arp()  # OPNsense risponde ancora?
    store.set_meta("vpn_plug", {**plug, "ready": True})


def unlink(fw, store):
    """Toglie gateway e scheda. Le regole che li usano vanno gia' tolte. Solleva OpnError se la scheda e' ancora assegnata."""
    plug = store.meta("vpn_plug") or {}
    if plug.get("gw"):
        if NAME in fw.gateways(): fw.save(f"/api/routing/settings/del_gateway/{plug['gw']}", {}, ok=("deleted",))  # per uno gia' tolto risponde «failed»
        fw.save("/api/routing/settings/reconfigure", {}, ok=("ok",), timeout=120)
    mine = next((r for r in fw.assignments() if r.get("descr") == NAME), None)
    if mine:
        if any(r.get("pending_action") for r in fw.assignments()): raise OpnError("in OPNsense ci sono modifiche alle interfacce lasciate a metà. Apri Interfaces, Assignments, applicale o annullale, poi riprova")
        fw.save(f"/api/interfaces/assignment/del_item/{mine['uuid']}", {}, ok=("deleted",))
        fw.save("/api/interfaces/assignment/reconfigure", {}, ok=("ok",), timeout=120)
        if not wait_for(lambda: all(r.get("descr") != NAME for r in fw.assignments())): raise OpnError("la scheda risulta ancora assegnata: riprova tra un minuto")
    store.set_meta("vpn_plug", None)


class Tunnel(threading.Thread):
    def __init__(self, svc, plugin, nic):
        super().__init__(daemon=True, name="tunnel")
        self.svc, self.store, self.plugin, self.nic = svc, svc.store, plugin, nic
        self.info, self.error, self.step, self.failed, self.known = None, None, "", None, None
        self.wake, self.busy, self.down, self.told = threading.Event(), threading.Lock(), None, False
        self.turn = None  # cambio di indirizzo in corso

    def plug(self): return self.store.meta("vpn_plug") or {}
    def settings(self): return {**VPN, **self.svc.house.settings()["vpn"]}

    # --- stato
    def poll(self, now=None):
        now = now or time.time()
        self.info = {**self.plugin.status(), "ts": now}
        self.watch(self.info.get("up"), now)

    def watch(self, up, now):
        """Avvisa una volta sola se la VPN resta ferma mentre qualcuno ne ha bisogno."""
        v = self.settings()
        if up or not (v["on"] and v["gateway"] == NAME):
            if up and self.told: self.svc.audit("VPN di nuovo collegata", "EzyOpn")
            self.down, self.told = None, False
            return
        self.down = self.down or now
        if not self.told and now - self.down >= PATIENCE:
            self.told = True
            self.svc.alarm("vpn", None, "La VPN non risponde. " + ("I dispositivi della casa sono senza Internet, tranne le eccezioni" if v["all"] else "I dispositivi scelti sono senza Internet") + ": non passano dalla linea normale.", page="vpn")

    # --- rotazione dell'indirizzo di uscita
    def _next(self, v): return (self.store.meta("vpn_turn") or 0) + v["every"] * 60

    def _swap(self):
        """Un altro server: nello stesso luogo, o nel paese che tocca. Senza credenziali nella richiesta il plugin tiene quelle salvate."""
        c, places = self.info["config"], self.settings()["places"]
        if places:
            now = self.turn.get("place") or c.get("place")
            self.turn["place"] = places[(places.index(now) + 1) % len(places)] if now in places else places[0]
        if places and self.turn["place"] != c.get("place"): ok = self.plugin.attempt({"provider": c["provider"], "type": c["type"], "place": self.turn["place"]})
        else: ok = self.plugin.another()
        if ok: self.info = {**self.info, "busy": "Cambio indirizzo"}
        return ok

    def rotate(self, now=None):
        """Dopo ogni lettura: cambia indirizzo quando e' ora, e controlla che sia davvero un altro."""
        now, i, v = now or time.time(), self.info, self.settings()
        if not (v["every"] and v["on"] and v["gateway"] == NAME and i.get("on") and i.get("config") and i["config"]["provider"] != "custom"):
            self.turn = None
            return
        if i.get("busy"): return
        if not self.turn:
            if not i.get("up") or now < self._next(v): return  # se la VPN e' ferma ci pensa gluetun, che cerca gia' un altro server
            self.turn = {"was": i.get("ip"), "tries": 1}
            if not self._swap(): self.turn = None
            return
        t = self.turn
        same = i.get("up") and i.get("ip") and i["ip"] == t["was"]
        if (same or not i.get("up")) and t["tries"] < TRIES:
            t["tries"] += 1
            self._swap()
            return
        self.turn = None
        self.store.set_meta("vpn_turn", int(now))
        row = {"ts": int(now), "ip": i.get("ip", ""), "country": i.get("country", ""), "result": "same" if same else "ok" if i.get("up") else "down"}
        self.store.set_meta("vpn_turns", [row, *(self.store.meta("vpn_turns") or [])][:10])

    def rotation(self, b):
        """Ogni quanti minuti cambiare indirizzo (0: mai) e, se scelti, i paesi in cui farlo a turno."""
        every, places = b.get("every"), b.get("places") or []
        if type(every) is not int or every and not SHORTEST <= every <= LONGEST: raise RuleError(f"Scegli un numero di minuti tra {SHORTEST} e {LONGEST}.")
        c = (self.info or {}).get("config")
        if every:
            if not c: raise RuleError("Prima configura la VPN.")
            if c["provider"] == "custom": raise RuleError("Una VPN personalizzata ha un server solo: non c'è un altro indirizzo da usare.")
            if places and (not isinstance(places, list) or not {str(p) for p in places} <= set(self.places(c)["places"])): raise RuleError("Uno dei paesi non è tra quelli del provider.")
            if len(places) == 1: raise RuleError("Scegli almeno due paesi, oppure nessuno per restare in quello di adesso.")
        self.turn = None
        self.store.set_meta("vpn_turn", int(time.time()))
        self.svc.house.change(vpn={**self.settings(), "every": every, "places": sorted({str(p) for p in places})})
        self.svc.audit(f"VPN: indirizzo nuovo ogni {every} minuti" if every else "VPN: indirizzo sempre lo stesso", "app")
        return {"ok": True}

    def _fresh(self):
        """Una scelta fatta a mano vale come cambio: la rotazione ricomincia a contare da qui."""
        self.turn = None
        self.store.set_meta("vpn_turn", int(time.time()))

    def run(self):
        while not self.svc.stop.is_set():
            try:
                self.poll()
                self.rotate()
                self.error = None
            except Exception as e:
                if str(e) != self.error: log.warning("plugin della VPN: %s", e)
                self.error = str(e)
                self.watch(False, time.time())
            self.wake.wait(3 if self.info and self.info.get("busy") and not self.error else EVERY)
            self.wake.clear()

    # --- app
    def _ask(self, fn, *a):
        try: r = fn(*a)
        except PluginError as e: raise RuleError(str(e)[:1].upper() + str(e)[1:] + ".") from None
        self.wake.set()
        return r

    def view(self):
        p, i = self.plug(), self.info or {}
        return {"ready": bool(p.get("ready")), "step": self.step, "failed": self.failed, "error": self.error, "seen": i.get("ts"),
                **{k: i.get(k) for k in ("on", "up", "since", "version", "wanted", "config", "ip", "country", "city", "rx", "tx", "busy", "detail")}, "last_error": i.get("error"),
                "next": self._next(v) if (v := self.settings())["every"] and v["on"] else None, "turns": self.store.meta("vpn_turns") or []}

    def brief(self):
        """Per la pagina principale."""
        i, v = self.info or {}, self.settings()
        on = bool(v["on"] and v["gateway"] == NAME)
        return {"on": on, "up": bool(on and i.get("up") and not self.error), "busy": i.get("busy") or "", "country": i.get("country", ""), "ip": i.get("ip", ""), "all": v["all"], "n": len(v["macs"]), "free": len(v["free"])}

    def providers(self, q):
        if not self.known or self.known[0] != (self.info or {}).get("version"): self.known = ((self.info or {}).get("version"), self._ask(self.plugin.providers))
        return self.known[1]

    def places(self, q): return self._ask(self.plugin.places, str(q.get("provider", "")), str(q.get("type", "")))

    def setup(self, b):
        """Prepara OPNsense in secondo piano: puo' volerci un minuto."""
        c = self.svc.need()
        c._need()
        if not self.busy.acquire(blocking=False): return {"ok": True}
        self.step, self.failed = "Preparo OPNsense", None
        def go():
            try:
                with c.lock: link(self.svc.fw, self.store, self.nic, lambda t: setattr(self, "step", t))
                c.fresh_nets()
                self.svc.audit("Modulo VPN: scheda e gateway creati in OPNsense", "app")
            except Exception as e:
                log.warning("modulo VPN: %s", e)
                self.failed = help_for(e)
            finally:
                self.step = ""
                self.busy.release()
        threading.Thread(target=go, daemon=True).start()
        return {"ok": True}

    def attempt(self, b):
        if not self.plug().get("ready"): raise RuleError("Prima prepara OPNsense.")
        body = {k: b[k] for k in FIELDS if b.get(k)}
        if not self._ask(self.plugin.attempt, body): raise RuleError("Il modulo è occupato: riprova tra poco.")
        self._fresh()
        self.info = {**(self.info or {}), "busy": "Provo la VPN", "error": ""}
        self.svc.audit("VPN: provo una configurazione nuova", "app")  # senza dettagli: le credenziali non lasciano traccia
        return {"ok": True}

    def who(self, b):
        """Chi passa dalla VPN. Se e' accesa vale subito."""
        known = {r["mac"] for r in self.store.rows("SELECT mac FROM devices")}
        x = {k: sorted({str(m).lower() for m in b.get(k, [])}) for k in ("macs", "free")}
        if not set(x["macs"]) | set(x["free"]) <= known: raise RuleError("Uno dei dispositivi non è conosciuto.")
        x["macs"] = [m for m in x["macs"] if m not in x["free"]]
        v = {**self.settings(), **x, "all": b.get("all") is True, "dns": b.get("dns") is True, "gateway": NAME}
        if v["on"] and not v["all"] and not v["macs"]: raise RuleError("Scegli almeno un dispositivo, oppure spegni la VPN.")
        self.svc.vpn_apply(v)
        self.svc.audit("VPN: " + ("tutta la casa" + (f", {len(v['free'])} eccezioni" if v["free"] else "") if v["all"] else f"{len(v['macs'])} dispositivi scelti"), "app")
        return {"ok": True}

    def never(self, b):
        """Dispositivi che non passano mai dalla VPN, qualunque sia la scelta. Escono dalla linea normale, anche se la VPN cade."""
        free, v = sorted({str(m).lower() for m in b["free"]}), self.settings()
        if not set(free) <= {r["mac"] for r in self.store.rows("SELECT mac FROM devices")}: raise RuleError("Uno dei dispositivi non è conosciuto.")
        macs = [m for m in v["macs"] if m not in free]
        if v["on"] and v["gateway"] == NAME and not v["all"] and not macs: raise RuleError("Così nessuno userebbe la VPN: spegnila, oppure scegli prima un altro dispositivo.")
        self.svc.vpn_apply({**v, "free": free, "macs": macs})
        self.svc.audit(f"VPN: {len(free)} dispositivi sempre dalla linea normale" if len(free) != 1 else "VPN: 1 dispositivo sempre dalla linea normale", "app")
        return {"ok": True}

    def power(self, b):
        on, v = b["on"] is True, self.settings()
        if on:
            if not self.plug().get("ready"): raise RuleError("Prima prepara OPNsense.")
            if not (self.info or {}).get("config"): raise RuleError("Prima configura la VPN.")
            if not v["all"] and not v["macs"]: raise RuleError("Prima scegli chi passa dalla VPN.")
        self._fresh()
        # prima le regole, poi il tunnel: accendendo nessuno esce dalla linea normale, spegnendo nessuno resta bloccato
        self.svc.vpn_apply({**v, "gateway": NAME, "on": on})
        self.svc.audit("VPN accesa" if on else "VPN spenta: i dispositivi tornano alla linea normale", "app")
        if on != bool((self.info or {}).get("on")):
            try:
                if not self._ask(self.plugin.power, on): raise RuleError("Il modulo è occupato: riprova tra poco.")
            except RuleError:
                if on: self.svc.vpn_apply(v)
                raise
        self.wake.set()
        return {"ok": True}

    def another(self, b):
        if not self._ask(self.plugin.another): raise RuleError("Il modulo è occupato: riprova tra poco.")
        self._fresh()
        self.info = {**(self.info or {}), "busy": "Cambio server"}
        return {"ok": True}

    def update(self, b):
        if not self._ask(self.plugin.update): raise RuleError("Il modulo è occupato: riprova tra poco.")
        self.info = {**(self.info or {}), "busy": "Aggiorno il modulo"}
        self.svc.audit("Modulo VPN: aggiornamento", "app")
        return {"ok": True}
