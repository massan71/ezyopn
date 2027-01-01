"""Aggiornamento di OPNsense: cosa cambia, un punto di ripristino, l'installazione e il controllo che torni su. Solo gli aggiornamenti normali: il salto di versione si fa da OPNsense."""
import html, logging, re, threading, time
from .inventory import clean
from .opnsense import FW_LOG, FW_RUN, FW_STATUS, SNAPS, SNAPS_OK, SYSTEM, OpnError
from .rules import RuleError

log = logging.getLogger("upgrade")
BASE, SNAP = "/api/core/firmware/", "/api/core/snapshots/"
EVERY, PATIENCE, KEEP = 86400, 45 * 60, 2  # un controllo al giorno; quanto aspettare OPNsense; quanti nostri punti di ripristino tenere
END = ("done", "failed")


def notes(page):
    """Le novita' in testo semplice: [righe]. La pagina arriva da fuori, quindi si tiene solo il testo."""
    t = re.sub(r"(?is)<(script|style).*?</\1>", "", page)
    t = html.unescape(re.sub(r"<[^>]*>", "", re.sub(r"(?i)<li[^>]*>", "\n• ", re.sub(r"(?i)<br\s*/?>|</(p|li|h\d|ul|div|pre)>", "\n", t))))
    return [x for x in (clean(l, 300) for l in t.splitlines()) if x and x != "•"][:120]


class Upgrade(threading.Thread):
    def __init__(self, svc):
        super().__init__(daemon=True, name="upgrade")
        self.svc, self.store, self.fw, self.lock, self.tick = svc, svc.store, svc.fw, threading.Lock(), 5
        self.checking, self.error, self.found, self.seen = False, None, None, 0

    def state(self): return self.store.meta("fw_update")
    def _say(self, step, text, **more): self.store.set_meta("fw_update", {**(self.state() or {}), "step": step, "text": text, "ts": time.time(), **more})

    def busy(self):
        s = self.state()
        return bool(s and s["step"] not in END)

    # --- cosa c'e' di nuovo
    def check(self):
        """Chiede a OPNsense di guardare se ci sono aggiornamenti, e legge la risposta."""
        self.checking, self.error = True, None
        try:
            self.fw.save(BASE + "check", {}, ok=("ok",))
            end = time.monotonic() + 40 * self.tick
            while time.monotonic() < end:
                if self.svc.stop.wait(self.tick): return
                if self.fw.get(FW_RUN).get("status") == "ready": break
            self.read()
            self.store.set_meta("fw_checked", time.time())
        except OpnError as e: self.error = str(e)
        finally: self.checking = False

    def read(self):
        r = self.fw.get(FW_STATUS)
        p, kind = r.get("product") or {}, r.get("status")
        packs = r.get("all_packages") or {}
        f = {"kind": kind if kind in ("update", "upgrade", "none") else "error", "now": clean(str(p.get("product_version") or ""), 40), "next": clean(str(p.get("product_latest") or ""), 40), "major": clean(str(r.get("upgrade_major_version") or ""), 40),
             "count": len(packs), "reboot": str(r.get("status_reboot")) == "1", "why": "" if kind in ("update", "upgrade", "none") else clean(str(r.get("status_msg") or ""), 200)}
        new = next((x.get("new") for x in (packs.values() if isinstance(packs, dict) else packs) if x.get("name") == "opnsense"), None)
        f["to"] = clean(str(new), 40) if new else ""
        self.found, self.seen, self.error = f, time.time(), None
        return f

    def news(self):
        """Le novita' della versione in arrivo."""
        v = re.split(r"_|p\d+$", (self.found or {}).get("to") or "")[0]
        if not re.fullmatch(r"\d{2}\.\d{1,2}(\.\d{1,3})?", v): return []
        try: r = self.fw.save(f"{BASE}changelog/{v}", {}, ok=None)
        except OpnError: return []
        return notes(str(r.get("html") or "")) if isinstance(r, dict) else []

    def snapshots(self):
        """(si puo' fare?, [punti di ripristino])"""
        try:
            if not self.fw.get(SNAPS_OK).get("supported"): return False, []
            return True, self.fw.table(SNAPS)
        except OpnError as e: return None if "403" in str(e) else False, []

    def view(self):
        s, denied = self.state(), False
        if not self.busy() and not self.checking and (not self.found or time.time() - self.seen > 600):
            try: self.read()
            except OpnError as e: denied, self.error = "403" in str(e), str(e)
        can, _ = (None, []) if denied or self.busy() else self.snapshots()
        return {"denied": denied or "403" in (self.error or ""), "error": self.error, "checking": self.checking, "busy": self.busy(), "last": s, "found": self.found, "snapshot": can, "checked": self.store.meta("fw_checked"), "auto": bool(self.store.meta("fw_auto"))}

    def save(self, b):
        self.svc.need()
        if self.busy(): raise RuleError("C'è già un aggiornamento in corso.")
        if "auto" in b:
            self.store.set_meta("fw_auto", b["auto"] is True)
            return {"ok": True}
        if b.get("news") is True: return {"news": self.news()}
        with self.lock:
            if self.checking: raise RuleError("Sto ancora controllando: aspetta qualche secondo.")
            if b.get("check") is True:
                self.checking = True
                threading.Thread(target=self.check, daemon=True, name="upgrade-check").start()
                return {"ok": True}
            if b.get("start") is not True: raise RuleError("Richiesta non valida.")
            f = self.read()
            if f["kind"] == "upgrade": raise RuleError("È un salto di versione: fallo da OPNsense, in System, Firmware.")
            if f["kind"] != "update": raise RuleError("Non ci sono aggiornamenti da installare. Controlla di nuovo.")
            if self.svc.updates and self.svc.updates.view().get("busy"): raise RuleError("Si sta aggiornando EzyOpn: riprova tra un minuto.")
            can, _ = self.snapshots()
            if not can and b.get("sure") is not True: raise RuleError("Non posso creare un punto di ripristino: conferma di voler continuare senza.")
            self.svc.preflight.need("opnsense")
            self.store.set_meta("fw_update", {"from": f["now"], "to": f["to"], "reboot": f["reboot"], "started": time.time()})
            self._say("snapshot" if can else "install", "Creo il punto di ripristino" if can else "Avvio l'aggiornamento", snapshot="")
        self.svc.audit(f"Aggiornamento di OPNsense avviato: da {f['now']} a {f['to'] or 'pacchetti nuovi'}", "app")
        threading.Thread(target=self.go, args=(can,), daemon=True, name="upgrade-go").start()
        return {"ok": True}

    # --- installazione
    def _snapshot(self):
        name = time.strftime("ezyopn-%Y%m%d-%H%M%S")
        try: self.fw.save(SNAP + "add", {"name": name, "note": "Creato da EzyOpn prima di un aggiornamento"}, ok=None, timeout=120)
        except OpnError as e: log.info("punto di ripristino: %s", e)  # conta solo se poi c'e' davvero
        rows = self.fw.table(SNAPS)
        if not any(r.get("name") == name for r in rows): raise OpnError("il punto di ripristino non è stato creato")
        ours = sorted((r for r in rows if re.fullmatch(r"ezyopn-\d{8}-\d{6}", str(r.get("name"))) and r["name"] != name and r.get("active") == "-"), key=lambda r: r["name"], reverse=True)
        for r in ours[KEEP - 1:]:
            try: self.fw.save(f"{SNAP}del/{r['uuid']}", {}, ok=("ok",), timeout=120)
            except OpnError as e: log.info("vecchio punto di ripristino non tolto: %s", e)
        return name

    def go(self, snapshot):
        try:
            if snapshot: self._say("snapshot", "Creo il punto di ripristino", snapshot=self._snapshot())
            self._say("install", "Scarico e installo")
            self.fw.save(BASE + "update", {}, ok=("ok",), timeout=120)
        except OpnError as e: return self._end(False, f"Non è partito, niente è cambiato: {e}")
        except Exception as e:
            log.exception("aggiornamento di OPNsense")
            return self._end(False, f"Non è partito: {e}")
        self.follow()

    def follow(self):
        """Segue l'installazione, anche se intanto OPNsense o EzyOpn si riavviano."""
        end, empty = (self.state().get("started") or time.time()) + PATIENCE, 0
        late = 0
        gone, reboot = False, self.state()["step"] == "reboot"
        while time.time() < end:
            if self.svc.stop.wait(self.tick): return  # EzyOpn si ferma: riprende run()
            try:
                r = self.fw.get(FW_LOG)
                if not isinstance(r, dict): continue
            except OpnError:
                gone = True
                continue
            text, how = str(r.get("log") or ""), r.get("status")
            if "Partial update failure" in text: return self._end(False, "OPNsense si è fermato a metà. Apri System, Firmware in OPNsense e ripeti l'aggiornamento.")
            if reboot and gone and "***REBOOT***" not in text: return self._end(True)  # si e' riavviato ed e' tornato
            if reboot and gone:  # il registro resta anche dopo il riavvio: tre minuti che risponde bastano
                late += 1
                if late > 36: return self._end(True)
            if how in ("done", "reboot") and "REQUEST TO UPDATE" not in text:  # e' ancora il registro del controllo di prima
                empty += 1
                if empty > 24: return self._end(False, "L'aggiornamento non è partito: OPNsense era occupato. Riprova tra poco.")
                continue
            if how == "done": return self._end(True)
            if how == "reboot" and not reboot:
                reboot, gone = True, False
                self._say("reboot", "OPNsense si riavvia")
            if how == "error" and not reboot:
                empty += 1
                if empty > 12: return self._end(False, "OPNsense non dice a che punto è. Controlla in System, Firmware.")
        self._end(False, "OPNsense non è tornato in tempo. Controlla dalla sua console." if gone or reboot else "Dura più del previsto. Controlla in OPNsense, System, Firmware.")

    def _end(self, ok, text=""):
        now, s = "", self.state()
        if ok:
            for _ in range(24):  # dopo un riavvio le pagine arrivano poco a poco
                try:
                    now = clean(str((self.fw.get(SYSTEM).get("versions") or [""])[0]), 60)
                    break
                except OpnError:
                    if self.svc.stop.wait(self.tick): return
            want = re.split("_", s.get("to") or "")[0]
            text = f"OPNsense aggiornato: {now}" if now else "OPNsense aggiornato"
            if want and now and want not in now: ok, text = False, f"OPNsense è tornato con {now}, non con la {want}. Controlla in System, Firmware."
        self._say("done" if ok else "failed", text, now=now)
        self.found = None
        self.svc.audit(text, "app")
        self.svc.notify.push("health", "Aggiornamento di OPNsense", text, page="opnsense", force=True)

    def run(self):
        if self.busy(): (self.follow if self.state()["step"] != "snapshot" else lambda: self._end(False, "Interrotto prima di cominciare: niente è cambiato."))()
        while not self.svc.stop.wait(600):
            try:
                if not self.store.meta("fw_auto") or self.busy() or self.checking or time.time() - (self.store.meta("fw_checked") or 0) < EVERY: continue
                self.check()
                if self.error: self.store.set_meta("fw_checked", time.time() - EVERY + 6 * 3600)  # riprova tra sei ore
                f = self.found or {}
                if f.get("kind") == "update" and f["to"] and self.store.meta("fw_told") != f["to"]:
                    self.store.set_meta("fw_told", f["to"])
                    self.svc.habits.tell("opnsense", None, f"OPNsense ha un aggiornamento: {f['to']}. Lo installi da Impostazioni", kind="health")
            except Exception: log.exception("controllo degli aggiornamenti di OPNsense")
