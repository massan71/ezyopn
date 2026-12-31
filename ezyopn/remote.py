"""Dove OPNsense manda i log. EzyOpn tiene aggiornata una destinazione: la sua, oppure una fatta a mano che la persona gli affida."""
import logging, time
from .opnsense import SYSLOG, OpnError
from .rules import RuleError

log = logging.getLogger("remote")
PAUSE = 300  # dopo un errore


class Remote:
    def __init__(self, svc): self.svc, self.store, self.fw, self.error, self.again, self.told = svc, svc.store, svc.fw, None, 0, False

    def port(self): return self.svc.udp.getsockname()[1]
    def _apply(self): self.fw.save("/api/syslog/service/reconfigure", {}, ok=("ok",), timeout=60)

    def rows(self): return [{"uuid": r.get("uuid"), "on": str(r.get("enabled", "1")) == "1", "host": str(r.get("hostname") or ""), "port": str(r.get("port") or "")} for r in self.fw.table(SYSLOG)]

    def view(self, ip):
        kept = self.store.meta("syslog_kept")
        try: rows = self.rows()
        except OpnError as e: return {"state": "denied" if "403" in str(e) else "error", "error": str(e), "kept": bool(kept)}
        mine = next((r for r in rows if r["uuid"] == kept), None)
        if mine: return {"state": "kept" if mine["host"] == ip and mine["on"] else "late", "error": self.error}
        own = self.svc.guard.uuid() if self.svc.control else None  # quella degli accessi non e' dei blocchi
        hand = [r for r in rows if r["port"] == str(self.port()) and r["on"] and r["uuid"] != own]
        r = next((r for r in hand if r["host"] == ip), hand[0] if len(hand) == 1 else None)  # con piu' candidate non si tira a indovinare
        return {"state": "hand" if r else "none", "host": r and r["host"]}

    def save(self, ip):
        """La persona affida a EzyOpn la destinazione che c'e', oppure ne fa creare una."""
        c = self.svc.need()
        v = self.view(ip)
        if v["state"] in ("denied", "error"): raise RuleError("Manca il permesso «System: Settings: Logging»." if v["state"] == "denied" else v["error"])
        if v["state"] == "hand": uuid = next(r["uuid"] for r in self.rows() if r["host"] == v["host"] and r["port"] == str(self.port()) and r["on"] and r["uuid"] != self.svc.guard.uuid())
        elif v["state"] == "none":
            uuid = c._id("syslog")
            self.fw.save(f"/api/syslog/settings/set_destination/{uuid}", {"destination": {"enabled": "1", "transport": "udp4", "program": "filterlog", "level": "", "facility": "", "hostname": ip, "port": str(self.port()), "rfc5424": "0", "description": "EzyOpn"}})
        else: uuid = self.store.meta("syslog_kept")
        self.store.set_meta("syslog_kept", uuid)
        self._point(uuid, ip)
        self.svc.audit("Log di OPNsense: EzyOpn tiene aggiornata la destinazione", "app")
        return {"ok": True}

    def _point(self, uuid, ip):
        self.fw.save(f"/api/syslog/settings/set_destination/{uuid}", {"destination": {"enabled": "1", "hostname": ip, "port": str(self.port())}})
        self._apply()
        self.store.set_meta("syslog_ip", ip)
        self.error = None

    def follow(self, ip):
        """Chiamata spesso: se l'indirizzo di EzyOpn e' cambiato, sposta i log."""
        uuid = self.store.meta("syslog_kept")
        if not uuid or self.store.meta("syslog_ip") == ip or time.time() < self.again: return
        try:
            if not any(r["uuid"] == uuid for r in self.rows()):  # tolta a mano: non si ricrea di nascosto
                self.store.set_meta("syslog_kept", None)
                return
            self._point(uuid, ip)
            self.told = False
            self.svc.audit(f"Log di OPNsense spostati su {ip}", "app")
        except OpnError as e:
            self.error, self.again = str(e), time.time() + PAUSE
            log.warning("destinazione dei log: %s", e)
            if not self.told:
                self.told = True
                self.svc.notify.push("health", "Log di OPNsense da sistemare", f"Non riesco a spostarli su {ip}: riprovo. Finché non arrivano mancano blocchi e avvisi.", page="address", force=True)
