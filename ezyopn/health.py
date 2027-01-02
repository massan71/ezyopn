"""Stato di ogni parte di EzyOpn: accesa, spenta o ferma, con il motivo e il rimedio. Avvisa se qualcosa resta ferma."""
import logging, os, shutil, subprocess, threading, time
from .apps import PluginError
from .inventory import plain
from .tunnel import NAME

log = logging.getLogger("health")
EVERY, PATIENCE, SLOW = 300, 1800, 3600
UNBOUND = "In OPNsense aggiungi all'utente ezyopn il permesso «Services: Unbound»"


def size(mb): return f"{mb / 1000:.1f} GB" if mb >= 2000 else f"{mb} MB"


def memory():
    """(MB in tutto, MB liberi) del container."""
    try:
        with open("/proc/meminfo") as f: m = {l.split(":")[0]: int(l.split()[1]) // 1024 for l in f if l.startswith(("MemTotal", "MemAvailable"))}
        return m["MemTotal"], m["MemAvailable"]
    except (OSError, KeyError, ValueError): return 0, 0


class Health(threading.Thread):
    def __init__(self, svc):
        super().__init__(daemon=True, name="health")
        self.svc, self.store, self.born, self.slow, self.at, self.since, self.told = svc, svc.store, time.time(), {}, 0, {}, set()

    def check(self):
        """[{key, name, state: ok|off|wait|warn|bad, text, fix, page}]"""
        s, now, out = self.svc, time.time(), []
        young = now - self.born < 300
        def add(key, name, state, text="", fix="", page=""): out.append({"key": key, "name": name, "state": state, "text": plain(text)[:300], "fix": fix, "page": page})
        def part(key, name, on, error, page, good="", fix="", off=""):
            fix = fix if not error or "403" in str(error) or not fix.startswith("In OPNsense aggiungi") else ""
            add(key, name, "off" if not on else "bad" if error else "ok", off if not on else error or good, fix if error else "", page)
        # le fondamenta
        if s.fw_error: add("firewall", "Collegamento con OPNsense", "bad", s.fw_error, "Controlla che OPNsense sia acceso. Se hai cambiato chiave o certificato, ripeti ezyopn --setup")
        elif not s.last_sync: add("firewall", "Collegamento con OPNsense", "wait", "In attesa della prima risposta")
        else: add("firewall", "Collegamento con OPNsense", "ok" if now - s.last_sync < 600 else "bad", "" if now - s.last_sync < 600 else "Nessuna lettura da più di dieci minuti")
        c = s.control
        add("control", "Pausa, blocchi e regole", "off" if not c else "ok" if c.ready and not c.error else "wait" if young and not c.error else "bad", "" if not c else c.error or ("" if c.ready else "OPNsense non le ha ancora preparate"), "Nel container: ezyopn --enable-control" if not c else "", "rules")
        heard = s.heard and now - s.heard < 6 * 3600
        add("log", "Log del firewall", "ok" if heard else "wait" if young else "warn", "" if heard else "Non arriva nulla da ore" if s.heard else "Non è ancora arrivato nulla", "" if heard else "In OPNsense, System, Settings, Logging, Remote: controlla che l'indirizzo sia quello di EzyOpn. Senza log mancano i blocchi e le statistiche")
        part("traffic", "Misura del traffico", s.traffic, s.traffic and s.traffic.error, "traffic", fix="In OPNsense aggiungi all'utente ezyopn il permesso «Diagnostics: Show States»")
        part("line", "Prova della linea", s.line, None, "line")
        if s.doors.open_now(): part("doors", "Porte verso Internet", True, s.doors.error, "doors")
        part("mirror", "Visto da Internet", s.mirror.on(), s.mirror.error, "mirror")
        part("impostors", "Impostori in casa", s.impostors.on(), s.impostors.trouble(), "impostors")
        part("guard", "Accessi a OPNsense", s.guard.on(), s.guard.error, "guard", fix="In OPNsense aggiungi all'utente ezyopn il permesso «System: Settings: Logging»")
        part("life", "Elenco degli apparecchi senza più aggiornamenti", True, s.life.error, "security")
        part("omada", "Wi-Fi e switch Omada", s.omada, s.omada and (s.omada.error or s.omada.partial), "omada", fix="Controlla che il controller Omada sia acceso. Per correggere i dati, nel container: ezyopn --enable-omada")
        part("phone", "Linea telefonica", s.phone, s.phone and s.phone.error, "phone", fix="Controlla che il FRITZ!Box sia acceso e che l'indirizzo non sia cambiato. Per correggere i dati, nel container: ezyopn --enable-phone")
        # filtri e siti
        h = s.house.settings()
        if s.filters: part("filters", "Filtri DNS", any(h["filters"].values()) or any(h["domains"].values()), s.filters.error, "filters", fix=UNBOUND)
        if c:
            x = s.cipher.settings()
            part("cipher", "DNS cifrato", x["on"], s.cipher.error or s.cipher.down and f"{s.cipher.title(x)} non risponde" + (": per ora le richieste passano senza cifratura" if x["fallback"] else ""), "dns", fix=UNBOUND)
            on, S, L = s.sites.settings()["on"] or s.lookout.active(), s.sites, s.lookout
            why = S.error or ("Le statistiche di Unbound sono spente" if S.off else "Le richieste arrivano tutte da OPNsense: i dispositivi non si distinguono" if S.blind else None)
            part("sites", "Siti visitati e avvisi", on, on and why, "sites" if s.sites.settings()["on"] else "watch", fix="In OPNsense, Reporting, Unbound DNS, scheda delle impostazioni: metti la spunta su Enabled" if S.off else UNBOUND if S.error else "")
            broken = [n for k, n in L.names().items() if (self.store.meta("lists", {}).get(k) or {}).get("error") and (k in L.settings()["on"] or k.startswith(("mio", "pro_")))]
            if broken: add("watchlists", "Elenchi di siti", "warn", "Non aggiornati: " + ", ".join(broken), "", "watch")
            if c.slow_error: add("slow", "Linea lenta", "bad", c.slow_error, "In OPNsense aggiungi all'utente ezyopn il permesso «Firewall: Shaper»" if "403" in c.slow_error else "", "people")
            if c.free_error: add("free", "Accesso d'emergenza", "bad", c.free_error)
            x = s.fluid.settings()
            part("fluid", "Linea fluida", x["on"], s.fluid.error if x["on"] else None, "line", fix="In OPNsense aggiungi all'utente ezyopn il permesso «Firewall: Shaper»")
            if c.lists_error: add("lists_fw", "Elenchi con indirizzi", "bad", c.lists_error, "", "watch")
            part("geo", "Blocco dei paesi", h["geo"]["on"], c.geo_error, "countries")
            v, T = h["vpn"], s.tunnel
            own = v["gateway"] == NAME
            part("vpn", "Uscita dalla VPN", v.get("on") if own else v["macs"], c.vpn_error or own and v.get("on") and T and (T.error or T.told and "La VPN non risponde: chi la usa è senza Internet"), "vpn")
            if T: add("tunnel_plugin", "Modulo VPN", "bad" if T.error or T.failed else "ok" if T.info else "wait", T.error or T.failed or "", "Sul nodo Proxmox controlla che il container ezyopn-gluetun sia acceso" if T.error else "", "vpn")
        # protezione
        p, P = s.protect.settings(), s.protect
        if c:
            for k, name in (("lists", "Indirizzi pericolosi"), ("crowd", "CrowdSec"), ("ids", "Suricata")):
                busy = P.busy == k or k == "ids" and p["ids"] and not self.store.meta("ids_ready")
                error = P.errors.get(k) or (P.errors.get("alerts") if k == "ids" else None)
                add(k, name, "off" if not p[k] else "bad" if error else "wait" if busy else "ok", (error or (P.step if busy else "")) if p[k] else "", "In OPNsense aggiungi all'utente ezyopn il permesso «Services: Intrusion Detection»" if error and k == "ids" and "403" in error else "Riprova dalla pagina Protezione" if p[k] and error else "", "protection")
            part("behave", "Comportamenti sospetti", p["behave"], None, "protection")
        if s.apps:
            on = s.apps.settings()["on"] or p["signs"]
            part("ntopng", "Plugin ntopng", on, s.apps.error or p["signs"] and s.apps.signs_error, "apps", fix="Sul nodo Proxmox controlla che il container ezyopn-ntopng sia acceso")
        else: add("ntopng", "Plugin ntopng", "off", "Facoltativo, non installato", "", "apps")
        if T := s.trap:
            i = T.info or {}
            bad = T.error or i.get("on") is False and "La trappola è ferma" or i.get("sealed") is False and "Il recinto non funziona: le porte verso Internet sono chiuse"
            add("trap", "Trappola", "bad" if bad else "wait" if not i else "warn" if T.signs_error else "ok", bad or T.signs_error and "Firme non aggiornate: " + T.signs_error or "", "Sul nodo Proxmox: controlla il container srv-web01 e ripeti systemctl restart ezyopn-trap-wall" if bad else "", "trap")
            z = s.shield.view() if s.control else {"on": False, "error": None}
            if s.misp: part("misp", "MISP", True, s.misp.error or s.misp.splunk_error, "trap")
            if s.share: part("share", "Lista nera per Red Pill", s.share.on(), s.share.error, "trap")
            part("shield", "Scudo della trappola", z["on"], z["error"], "trap")
            part("known", "Elenchi degli indirizzi noti", True, s.known.error, "trap")
        else: add("trap", "Trappola", "off", "Facoltativa, non installata", "", "trap")
        there = s.nuclei and os.path.exists(s.nuclei.path)
        add("nuclei", "Controllo dei dispositivi", "off" if not s.nuclei else "ok" if there else "bad", "" if there or not s.nuclei else "Il suo servizio non risponde", "" if there else "Nel container: " + ("systemctl restart ezyopn-scan" if s.nuclei else "ezyopn --enable-nuclei"), "")
        part("virustotal", "VirusTotal", s.rep, s.rep and s.rep.error, "protection")
        f = s.finger and s.finger.view()
        part("finger", "Riconoscimento dei dispositivi", f, f and f["error"], "names", "" if not f or f["heard"] else "Nessun annuncio DHCP finora: arrivano quando un dispositivo si ricollega")
        # verso fuori
        bad = [f"{n}: {x.error}" for n, x in s.notify.sinks.items() if x.error]
        part("notify", "Notifiche", s.notify.sinks, "; ".join(bad), "notify", fix="Prova un invio dalla pagina Notifiche")
        p = s.pulse.view()
        add("pulse", "Segnale di vita", "off" if not p["on"] else "warn" if p["error"] else "ok" if p["last"] else "wait", p["error"] or "", "", "pulse")
        for k, name, page in (("ai", "Ettore", "ettore"), ("claude", "Indagini con Claude", "claude"), ("tail", "Tailscale", "vpn"), ("tunnel", "Accesso con Cloudflare", "")):
            x = self.slow.get(k)
            on = {"ai": s.local_ai, "claude": s.claude_ai, "tail": c, "tunnel": s.cfg.get("access", {}).get("enabled")}[k]
            if not on: add(k, name, "off", "", "", page)
            elif not x: add(k, name, "wait", "Lo controllo tra poco", "", page)
            else: add(k, name, *x, page)
        state, text = s.sentry.health() if s.claude_ai else ("off", "")
        add("sentry", "Sentinella", state, text, "", "claude")
        if s.logs:
            part("siem", "Registro degli eventi", True, s.sender and s.sender.error, "logs", fix="Sul nodo Proxmox controlla che il container del registro (ezyopn-logs o ezyopn-splunk) sia acceso. Intanto gli eventi restano in coda")
            if "licence" in self.slow: add("licence", "Licenza di Splunk", *self.slow["licence"], "logs")
        elif s.siem_on: part("siem", "Invio al SIEM", True, s.sender.error, "", fix="Gli eventi restano in coda e partono appena torna")
        else: add("siem", "Registro degli eventi", "off", "Facoltativo, non installato", "", "logs")
        # se stesso
        if not s.login.ready(): add("password", "Password dell'app", "bad", "Non è impostata", "Nel container: ezyopn --set-password")
        b = s.backup.view()
        old = b["last"] and now - b["last"]["ts"] > 3 * 86400
        add("backup", "Copia di sicurezza", "off" if not b["on"] else "bad" if b["error"] else "warn" if old or b["note"] else "ok" if b["last"] else "wait", b["error"] or ("L'ultima ha più di tre giorni" if old else b["note"] or ("" if b["last"] or not b["on"] else "La prima parte tra poco")), "", "backup")
        dead = [n for n, t in s.parts.items() if t.ident and not t.is_alive()]
        if dead: add("threads", "Lavori in secondo piano", "bad", "Fermi: " + ", ".join(dead), "Nel container: systemctl restart ezyopn")
        total, free = memory()
        d = shutil.disk_usage(os.path.dirname(s.backup.folder) or "/")
        low, full = total and free < max(50, total * .08), d.free < 200e6 or d.used / d.total > .92
        add("space", "Memoria e disco del container", "warn" if low or full else "ok", f"Liberi {size(free)} di memoria su {size(total)}, {d.free / 1e9:.1f} GB di disco su {d.total / 1e9:.1f} GB".replace(".", ","), "Nella shell di Proxmox: pct set 105 --memory 1024" if low else "Nella shell di Proxmox: pct resize 105 rootfs +2G" if full else "")
        return out

    def look(self):
        """Controlli che chiedono qualcosa ad altri: una volta all'ora, e piu' spesso se qualcosa non va."""
        s = self.svc
        if s.local_ai:
            try: self.slow["ai"] = ("ok", "", "") if s.local_ai.model in s.local_ai.models() else ("bad", f"Ollama non ha più il modello «{s.local_ai.model}»", "Scaricalo di nuovo, o ripeti ezyopn --enable-ai")
            except Exception as e: self.slow["ai"] = ("bad", str(e), "Controlla che il computer con Ollama sia acceso")
        if s.logs:
            self.slow.pop("licence", None)
            try:
                if x := s.logs.licence(): self.slow["licence"] = x
            except PluginError: pass  # che non risponda lo dice gia' la riga del registro
        if s.claude_ai:
            v = s.claude_ai.view()
            self.slow["claude"] = ("bad", v["error"], "") if v["error"] else ("warn", "Il tetto di spesa del mese è quasi finito", "") if v["spent"]["usd"] > v["limit"] * .9 else ("ok", "", "")
        if s.control:
            try:
                t = s.tail.view()
                self.slow["tail"] = {"missing": ("off", "Facoltativo, non installato", ""), "denied": ("off", "Manca il permesso «Tailscale»", ""), "off": ("off", "", ""), "ready": ("ok", "", "")}.get(t["state"]) or ("warn", "Acceso, ma non ancora collegato", "Apri la pagina VPN per finire")
                if t["state"] == "ready" and t["waiting"]: self.slow["tail"] = ("warn", "Manca un'approvazione sul sito di Tailscale", "Apri la pagina VPN")
            except Exception as e: self.slow["tail"] = ("bad", str(e), "")
        if s.cfg.get("access", {}).get("enabled"):
            try: up = subprocess.run(["systemctl", "is-active", "--quiet", "ezyopn-tunnel"], timeout=10).returncode == 0
            except (OSError, subprocess.SubprocessError): up = False
            self.slow["tunnel"] = ("ok", "", "") if up else ("bad", "Il tunnel è fermo", "Nel container: systemctl restart ezyopn-tunnel")

    def view(self):
        x = self.check()
        return {"parts": x, "bad": sum(p["state"] in ("bad", "warn") for p in x), "since": {k: t for k, t in self.since.items()}}

    def tick(self):
        now = time.time()
        if now - self.at > (EVERY if any(x[0] == "bad" for x in self.slow.values()) else SLOW):
            self.at = now
            self.look()
        bad = {p["key"]: p for p in self.check() if p["state"] == "bad"}
        self.since = {k: self.since.get(k, now) for k in bad}
        self.told &= bad.keys()  # se torna a posto e si ferma di nuovo, si avvisa di nuovo
        for k, p in bad.items():
            if k == "firewall" or k in self.told or now - self.since[k] < PATIENCE: continue  # OPNsense che non risponde ha gia' il suo avviso
            self.told.add(k)
            self.svc.habits.tell("health-" + k, None, f"{p['name']}: non funziona da mezz'ora. {p['text']}", kind="health")

    def run(self):
        wait = 20
        while not self.svc.stop.wait(wait):
            wait = EVERY
            try: self.tick()
            except Exception: log.exception("stato")
