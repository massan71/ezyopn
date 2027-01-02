import argparse, base64, getpass, hashlib, json, logging, os, queue, signal, socket, ssl, sys, threading, time, tomllib
from datetime import datetime
from zoneinfo import ZoneInfo
from . import preflight, address, advice, api, apps, auth, backup, census, cipher, clock, console, control, detective, dns, doors, ettore, events, faces, feed, filterlog, fingerbank, fixed, globe, habits, health, household, impostor, inventory, knocks, known, lang, leaks, life, line, logs, lookout, mcp, mirror, misp, naming, notify, nuclei, omada, phone, protect, pulse, remote, reputation, rules, sentry, share, shaper, shield, sites, speed, stats, tail, traffic, trap, tunnel, update, upgrade, watch, signs
from .guard import Guard
from .opnsense import Opnsense, OpnError
from .siem import Sender
from .store import Store

log = logging.getLogger("ezyopn")
PASSWORD = "/etc/ezyopn/password"


def secret(name):
    v = os.environ.get(name, "")
    if len(v) < 16:
        sys.exit(f"{name} manca o e' troppo corta: impostala in /etc/ezyopn/secrets.env")
    return v


def client(p, key, key_secret):
    return Opnsense(p["url"], key, key_secret, p.get("dhcp", "none"), p.get("ca_file", ""), p.get("fingerprint", ""))


class Service:
    def __init__(self, cfg, key, key_secret, token):
        self.cfg, p = cfg, cfg["opnsense"]
        self.name = p.get("name", "opnsense")
        self.fw = client(p, key, key_secret)
        self.skip = [*p.get("skip_interfaces", ["WAN"]), tunnel.NAME]
        self.store = Store(cfg.get("database", "/var/lib/ezyopn/ezyopn.db"), cfg["siem"].get("max_queue", 200_000))
        self.stop, self.by_ip, self.inbox = threading.Event(), {}, queue.Queue(20_000)
        self.last_sync = self.fw_error = None
        self.heard, self.parts, self.wan = 0, {}, []
        self.system, self.blocked, self.lost = {}, 0, 0
        self.deciding = threading.Lock()
        self.siem_on = cfg["siem"].get("enabled", True)
        x = cfg.get("logs", {})
        self.logs = logs.Logs(x, secret("EZYOPN_LOGS_TOKEN"), lambda mac: (self.store.one("SELECT ip FROM devices WHERE mac=?", (mac,)) or {}).get("ip")) if x.get("enabled") else None
        x = cfg.get("trap", {})
        self.trap = trap.Trap(self, x, secret("EZYOPN_TRAP_TOKEN")) if x.get("enabled") else None
        self.sender = Sender(cfg["siem"], self.store, self.stop, self.logs) if self.siem_on else None
        self.login = auth.Login(cfg.get("password_file", PASSWORD), self.store, auth.own(cfg.get("database", "/var/lib/ezyopn/ezyopn.db")))
        self.login.changed = lambda: self.console and self.console.now and self.console._end(self.console.now, "La password è cambiata.")
        self.login.audit = lambda text, who: self.audit(text, who)
        self.login.tell = lambda n: self.alarm("threat", None, f"Qualcuno conosce la password dell'app: l'ha scritta giusta, ma ha sbagliato {n} codici di fila. Se non sei tu, cambia la password", page="password")
        self.leaks = leaks.Leaks(self.store)
        self.login.proved = self.leaks.look
        self.tz = ZoneInfo(cfg.get("control", {}).get("timezone", "Europe/Rome"))
        self.house, self.v6, self.fw_fails = household.Household(self.store, self.tz), {}, 0
        self.notify = notify.Notifier(cfg.get("notify", {}) if cfg.get("notify", {}).get("enabled") else {}, os.environ.get("EZYOPN_NTFY_TOKEN", ""), self.stop, lambda: self.house.settings()["notify"], lambda u: self.address.follow(u))
        self.login.lost.able, self.login.lost.send = self.notify.safe, self.send_code
        self.login.warn = lambda: self.alarm("threat", None, "La password dell'app è stata reimpostata con un codice di ntfy. Se non sei tu, reimpostala subito dal container", page="password")
        x = cfg.get("line", {})
        self.line = line.Line(x, self.store, self.stop, self.line_changed) if x.get("enabled", True) else None
        x = cfg.get("phone", {})
        self.phone = phone.Phone(phone.Fritz(phone.address(x["host"]), x["user"], base64.b64decode(secret("EZYOPN_PHONE_PASSWORD")).decode().rstrip("\n")), self.store, self.stop, self.phone_changed, lambda: bool(self.line and self.line.down)) if x.get("enabled") else None
        x = cfg.get("omada", {})
        self.omada = omada.Omada(omada.Controller(omada.address(x["host"]), int(x["port"]), x["fingerprint"], x["controller"], x["client"], secret("EZYOPN_OMADA_SECRET"), x["site"]), self.store, self.stop, self.omada_changed, self.omada_said, self.tz) if x.get("enabled") else None
        self.traffic = traffic.Traffic(self) if cfg.get("traffic", {}).get("enabled", True) else None
        self.updates = update.Updates()
        self.protect, self.habits = protect.Protect(self), habits.Habits(self)
        x = cfg.get("ntopng", {})
        self.apps = apps.Apps(self, apps.Plugin(x, secret("EZYOPN_NTOPNG_TOKEN"), lambda mac: (self.store.one("SELECT ip FROM devices WHERE mac=?", (mac,)) or {}).get("ip"))) if x.get("enabled") else None
        x = cfg.get("gluetun", {})
        self.tunnel = tunnel.Tunnel(self, tunnel.Gluetun(x, secret("EZYOPN_GLUETUN_TOKEN"), lambda mac: (self.store.one("SELECT ip FROM devices WHERE mac=?", (mac,)) or {}).get("ip")), x["nic"]) if x.get("enabled") and cfg.get("control", {}).get("enabled") else None
        self.nuclei = nuclei.Nuclei(self, cfg["nuclei"].get("socket") or nuclei.SOCK) if cfg.get("nuclei", {}).get("enabled") else None
        self.knocks = knocks.Knocks(self)
        self.globe = globe.World(self, os.path.dirname(os.path.abspath(cfg.get("database", "/var/lib/ezyopn/ezyopn.db"))))
        self.known = known.Known(self, os.path.dirname(os.path.abspath(cfg.get("database", "/var/lib/ezyopn/ezyopn.db"))))
        self.guard = Guard(self)
        self.impostors = impostor.Impostors(self, os.path.dirname(os.path.abspath(cfg.get("database", "/var/lib/ezyopn/ezyopn.db"))))
        self.names = naming.Names(self, os.path.dirname(os.path.abspath(cfg.get("database", "/var/lib/ezyopn/ezyopn.db"))))
        self.finger = fingerbank.Fingerbank(self, secret("EZYOPN_FINGERBANK_KEY"), cfg["fingerbank"].get("url") or fingerbank.URL) if cfg.get("fingerbank", {}).get("enabled") else None
        self.rep = reputation.Reputation(self, reputation.VirusTotal(secret("EZYOPN_VIRUSTOTAL_KEY"))) if cfg.get("virustotal", {}).get("enabled") else None
        self.census, self.cipher = census.Census(self), cipher.Cipher(self)
        self.doors, self.remote = doors.Doors(self), remote.Remote(self)
        self.feed = feed.Feed(self) if self.siem_on else None
        self.shield, self.mirror, self.advice = shield.Shield(self), mirror.Mirror(self), advice.Advisor(self)
        self.preflight = preflight.Preflight(self)
        self.life = life.Life(self, os.path.dirname(os.path.abspath(cfg.get("database", "/var/lib/ezyopn/ezyopn.db"))))
        self.faces = faces.Faces(self)
        x = cfg.get("share", {})
        self.share = share.Share(self, share.GitHub(x["repo"], secret("EZYOPN_SHARE_TOKEN"))) if x.get("enabled") else None
        x = cfg.get("misp", {})
        self.misp = misp.Bridge(self, misp.Misp(x["url"], secret("EZYOPN_MISP_KEY"), x["fingerprint"])) if x.get("enabled") else None
        self.fixed, self.upgrade = fixed.Fixed(self), upgrade.Upgrade(self)
        self.fluid, self.clock = shaper.Fluid(self), clock.Clock(self)
        self.lookout = lookout.Lookout(self, os.path.dirname(os.path.abspath(cfg.get("database", "/var/lib/ezyopn/ezyopn.db"))))
        self.tail = tail.Tailscale(self)
        self.backup = backup.Backup(self, os.path.join(os.path.dirname(os.path.abspath(cfg.get("database", "/var/lib/ezyopn/ezyopn.db"))), "copie"), cfg.get("config_path", "/etc/ezyopn/ezyopn.toml"))
        self.health = health.Health(self)
        self.pulse = pulse.Pulse(self)
        self.sites, self.stats = sites.Sites(self), stats.Stats(self)
        self.watch, self.speed = watch.Watch(self), speed.Speed(self.store, self.stop)
        reads = {"/api/status": lambda q: self.status(), "/api/home": self.home, "/api/devices": self.devices,
                 "/api/device": self.device, "/api/alarms": self.alarms}
        writes = {"/api/alarm": self.handle_alarm, "/api/device": self.rename, "/api/omada/exclude": self.omada_exclude, **{f"/api/omada/{k}": (lambda b, k=k: self.omada_do(k, b)) for k in ("guest", "reconnect", "reboot", "firmware", "tune", "auto")}, "/api/rule/preview": self.preview, "/api/ask": self.ask}
        reads |= {"/api/caps": self.caps, "/api/twofa": lambda q: self.login.two.view(), "/api/password": lambda q: self.login.lost.view(), "/api/pulse": lambda q: self.pulse.view(), "/api/phone": self.phone_page, "/api/omada": self.omada_page, "/api/omada/diary": self.omada_diary, "/api/preflight": self.preflight.view, "/api/rules": self.rules_page, "/api/people": self.people, "/api/settings": self.settings, "/api/filters": lambda q: self.filters.view() if self.filters else self.need(),
                  "/api/traffic": lambda q: self.traffic.day(q.get("mac")) if self.traffic else None, "/api/logs": self.logs_view, "/api/world": self.globe.view, "/api/knocks": self.knocks.view, "/api/shield": lambda q: self.shield.view(), "/api/review": lambda q: self.need() and self.advice.view(), "/api/mirror": lambda q: self.mirror.view(), "/api/impostors": lambda q: self.impostors.view(), "/api/guard": lambda q: self.need() and self.guard.view(), "/api/share": lambda q: self.share.view() if self.share else {"linked": False}, "/api/misp": lambda q: self.misp.view() if self.misp else {"linked": False}, "/api/trap/bait": lambda q: self.trap.bait(q) if self.trap else None, "/api/trap": lambda q: self.trap.view(q) if self.trap else None, "/api/where": lambda q: self.traffic.where(str(q["mac"]), q.get("by")) if self.traffic else None, "/api/line": lambda q: {**(self.line.view() if self.line else {"off": True}), "test": self.speed.view(self.metered())},
                  "/api/security": lambda q: self.watch.security(), "/api/vpn": self.vpn, "/api/vpn/providers": lambda q: self.module().providers(q), "/api/vpn/places": lambda q: self.module().places(q), "/api/health": lambda q: self.health.view(), "/api/address": lambda q: self.address.view(), "/api/census": lambda q: self.census.view(), "/api/cipher": lambda q: self.need() and self.cipher.view(), "/api/fluid": lambda q: self.need() and self.fluid.view(), "/api/clock": lambda q: self.clock.view(), "/api/ready": lambda q: self.need() and self.lookout.ready(), "/api/doors": lambda q: self.doors.view(), "/api/fixed": lambda q: self.need() and self.fixed.view(str(q["mac"])), "/api/opnsense": lambda q: self.need() and self.upgrade.view(), "/api/backup": lambda q: self.backup.view(), "/api/backup/file": self.backup.read, "/api/inquiry": lambda q: self.detective and self.detective.get(q), "/api/brain": lambda q: self.claude_view(), "/api/sentry": lambda q: self.sentry.view() if self.claude_ai else {"off": True}, "/api/tailscale": lambda q: self.need() and self.tail.view(), "/api/countries": self.countries, "/api/habits": lambda q: self.habits.view(), "/api/sites": self.sites.view, "/api/watch": lambda q: self.need() and self.lookout.view(), "/api/scan": lambda q: self.scanner().view(q), "/api/apps": lambda q: self.ntopng().view(q), "/api/stats/dns": lambda q: self.stats.dns(), "/api/stats/blocks": self.stats.blocks, "/api/protection": lambda q: self.need() and self.protect.view(), "/api/update": lambda q: self.updates.view(q.get("now") == "1"), "/api/proposals": self.proposals}
        guard = {"/api/logs": self.logs_save, "/api/shield": self.shield.save, "/api/misp": lambda b: self.misp.save(b) if self.misp else None, "/api/review": self.advice.keep, "/api/mirror": self.mirror.save, "/api/impostors": self.impostors.save, "/api/guard": self.guard.save, "/api/faces": self.faces.save, "/api/share": lambda b: self.share.save(b) if self.share else None, "/api/trap": lambda b: self.trap.save(b) if self.trap else None, "/api/trait": self.trait, "/api/hold": lambda b: self.need().hold(str(b["mac"]), b["mode"], int(b["minutes"]) if b.get("minutes") else None),
                 "/api/rule/add": lambda b: self.need().add(b["spec"]), "/api/rule/confirm": lambda b: self.need().confirm(b["id"]),
                 "/api/rule/toggle": lambda b: self.need().toggle(b["id"], b["on"] is True), "/api/rule/delete": lambda b: self.need().delete(b["id"])}
        guard |= {"/api/group/save": self.group_save, "/api/group/delete": self.group_delete, "/api/group/pause": self.group_pause, "/api/group/extra": self.group_extra,
                  "/api/mode": self.mode_set, "/api/mode/save": self.mode_save, "/api/settings": self.settings_save, "/api/names": self.names.save, "/api/filters": lambda b: self.need() and self.filters.save(b),
                  "/api/vpn": self.vpn_save, **{f"/api/vpn/{k}": (lambda b, k=k: getattr(self.module(), k)(b)) for k in ("setup", "attempt", "who", "never", "power", "another", "rotation", "update")}, "/api/backup": self.backup.save, "/api/address": lambda b: self.address.save(b), "/api/census": lambda b: self.census.save(b), "/api/cipher": lambda b: self.cipher.save(b), "/api/fluid": lambda b: self.fluid.save(b), "/api/clock": lambda b: self.clock.save(b), "/api/doors": self.doors.save, "/api/fixed": lambda b: self.fixed.save(b), "/api/opnsense": lambda b: self.upgrade.save(b), "/api/rescue": lambda b: self.need().rescue(str(b["mac"]), int(b["minutes"])), "/api/wake": self.wake, "/api/update/back": self.update_back, "/api/investigate": self.investigate, "/api/brain": self.claude_save, "/api/brain/key": self.claude_key, "/api/pulse": self.pulse.save, "/api/sentry": lambda b: self.guardian().save(b), "/api/sentry/now": lambda b: self.guardian().start_now(b), "/api/tailscale": lambda b: self.need() and self.tail.save(b), "/api/countries": self.countries_save, "/api/protection": self.protect.save, "/api/protection/block": self.protect.block, "/api/apps": lambda b: self.ntopng().save(b), "/api/apps/update": lambda b: self.ntopng().update(b), "/api/scan": lambda b: self.scanner().start(b), "/api/scan/stop": lambda b: self.scanner().stop(b), "/api/sites": lambda b: self.need() and self.sites.save(b), "/api/site": lambda b: self.need() and self.filters.choose(b), "/api/watch": lambda b: self.need() and self.lookout.save(b), "/api/list/save": lambda b: self.need() and self.lookout.list_save(b), "/api/list/add": lambda b: self.need() and self.lookout.list_add(b), "/api/ready": lambda b: self.need() and self.lookout.ready_save(b), "/api/list/delete": lambda b: self.need() and self.lookout.list_delete(b), "/api/update": self.update_start, "/api/countries/confirm": self.countries_end, "/api/accept": self.accept, "/api/proposal": self.decide, "/api/claude/can": self.claude_can}
        writes |= guard | {"/api/notify/test": self.notify_test, "/api/habits": self.habits.save, "/api/mute": self.mute, "/api/verify": self.verify, "/api/speed": lambda b: self.speed.start(), "/api/speed/auto": self.speed.save, "/api/brief/read": self.brief_read}
        c = cfg.get("control", {})
        self.control = control.Control(c, self.fw, self.store, self.world, self.audit, self.house) if c.get("enabled") else None
        if self.control and self.tunnel: self.control.plug_mac = self.tunnel.plugin.mac
        self.filters = dns.Filters(self.fw, self.store, self.house, self.control, self.audit, self.stop) if self.control else None
        if self.filters: self.filters.whole = self.lookout.whole
        if self.control: self.control.touched = self.filters.wake.set
        self.fw_ip = socket.gethostbyname(self.fw.host)
        x = cfg.get("ai", {})
        self.local_ai = ettore.Ettore(x, os.environ.get("EZYOPN_AI_KEY", "")) if x.get("enabled") else None
        x = cfg.get("claude", {})
        self.key_file, self.env_key = detective.KeyFile(cfg.get("database", "/var/lib/ezyopn/ezyopn.db")), secret("EZYOPN_CLAUDE_KEY") if x.get("enabled") else ""
        self.brain = detective.Claude(x, self.key_file.read() or self.env_key, self.store, self.house)  # quella scritta nell'app vale piu' di quella del container
        self.sleuth, self.sentry = detective.Detective(self, self.brain), sentry.Sentry(self, self.brain)
        self.wire()
        a, x = cfg.get("api", {}), cfg.get("access", {})
        self.exposed = a.get("bind", "127.0.0.1") != "127.0.0.1"
        ha = (secret("EZYOPN_HA_TOKEN"), self.ha_read, self.ha_write) if cfg.get("ha", {}).get("enabled") else None
        m = mcp.Server(self)
        tools = (secret("EZYOPN_MCP_TOKEN"), m.handle, m.seen) if cfg.get("mcp", {}).get("enabled") else None
        x = cfg.get("console", {})
        self.console = console.Console(x, self.fw.host, self.login, self.audit, self.stop) if x.get("enabled") else None
        x = cfg.get("access", {})
        reads["/api/claude"] = lambda q: self.claude(m)
        self.web = [api.make(a.get("bind", "127.0.0.1"), a.get("port", 8787), token, self.login, reads, writes, guarded=guard, private=("/api/brain/key",), ha=ha, mcp=tools, console=self.console,
                             tls=(a["cert_file"], a["key_file"]) if a.get("cert_file") else None)]
        self.address = address.Address(self, bool(a.get("cert_file")), self.web[0].server_port)
        if x.get("enabled"):  # senza configurazione completa il servizio non parte: mai un tunnel senza controllo
            check = auth.Access(x.get("team", ""), x.get("aud", ""), x.get("emails", []))
            self.web.append(api.make("127.0.0.1", x.get("port", 8788), token, self.login, reads, writes, check, guarded=guard, private=("/api/brain/key",)))
        s = cfg["syslog"]
        self.allowed = set(s["allow_from"])
        self.passes = s.get("include_pass", False)
        self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.udp.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
        self.udp.bind((s.get("bind", "0.0.0.0"), int(s.get("port", 5514))))
        self.udp.settimeout(1)

    def need(self):
        if not self.control: raise rules.RuleError("Le modifiche non sono attive. Nel container esegui: ezyopn --enable-control")
        return self.control

    def ntopng(self):
        if not self.apps: raise rules.RuleError("L'analisi delle app non è installata.")
        return self.apps

    def module(self):
        if not self.tunnel: raise rules.RuleError("Il modulo per la VPN non è installato.")
        return self.tunnel

    def scanner(self):
        if not self.nuclei: raise rules.RuleError("I controlli non sono attivi. Nel container esegui: ezyopn --enable-nuclei")
        return self.nuclei

    def audit(self, text, who):
        self.store.write("INSERT INTO audit(ts,who,message) VALUES(?,?,?)", (time.time(), who, text))
        if self.siem_on: self.store.push([events.audit(text, who, self.name)])

    def my_ip(self):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect((self.fw_ip, 9))
            return s.getsockname()[0]

    def world(self):
        me = self.by_ip.get(self.my_ip(), {})
        return rules.World(self.store.rows("SELECT * FROM devices"), self.control.nets() if self.control and self.control.ready else {}, self.fw_ip, me.get("mac", ""), me.get("interface", ""), v6=self.v6, lists=self.lookout.catalog())

    def metered(self): return bool(self.habits.settings()["plan"])

    def carrier(self, mac):
        """Il container della VPN porta il traffico degli altri: le sue abitudini non dicono nulla."""
        return bool(mac and self.tunnel and mac == self.tunnel.plugin.mac)

    def alarm(self, kind, mac, text, page=None, mute="", about=None):
        """Allarme nell'app, evento al SIEM e avviso sul telefono."""
        if self.trap and mac and mac == self.trap.mac and kind != "trap": return  # la trappola viene attaccata apposta: se ne occupa la sua pagina
        if kind in ("threat", "strange") and about and self.lookout.trusted(about): return  # resta nello storico
        n = self.store.insert("INSERT INTO alarms(ts,kind,mac,message,mute,about) VALUES(?,?,?,?,?,?)", (time.time(), kind, mac or "", text, mute, json.dumps(about) if about else ""))
        if kind == "threat" and mac: self.gather(n, mac)
        if kind == "site": return self.notify.push(kind, "Siti", "C'è un avviso sui siti. Aprilo in EzyOpn.")  # il sito e il dispositivo restano qui: niente SIEM, ntfy o webhook
        if kind == "threat" and about and self.rep: self.rep.later(about)
        d = self.store.one("SELECT * FROM devices WHERE mac=?", (mac,)) if mac else None
        who = d and (d["custom_name"] or d["name"] or d["vendor"] or d["ip"])
        if self.siem_on and kind != "new_device": self.store.push([events.alarm(kind, f"{who}: {text}" if who else text, d and {**d, "name": who}, self.name)])
        if kind != "line": self.notify.push(kind, {"new_device": "Nuovo dispositivo", "blocks": "Attività insolita", "upload": "Attività insolita", "firewall": "Firewall", "threat": "Protezione", "strange": "Attività insolita", "offline": "Dispositivo", "plan": "Limite dati", "port": "Attenzione al firewall", "vpn": "VPN", "phone": "Telefono non operativo", "trap": "Trappola", "wifi": "Rete di casa", "health": "Stato di EzyOpn"}.get(kind, "EzyOpn"),
                                            text if kind == "new_device" or not who else f"{who}. {text}", page or "alarms")

    def gather(self, n, mac, window=1800):
        """Cio' che lo stesso dispositivo ha fatto nella mezz'ora prima finisce dentro questo allarme: insieme si capisce meglio. Non dice che una cosa ha causato l'altra."""
        since = time.time() - window
        self.store.write("UPDATE alarms SET parent=?, handled=1 WHERE mac=? AND ts>? AND id<? AND kind IN ('site','strange') AND parent=0", (n, mac, since, n))
        doubts = self.store.rows(f"SELECT ts, text, detail FROM threats WHERE mac=? AND cat='other' AND ts>? AND text IN ({','.join('?' * len(signs.DOUBT))}) ORDER BY ts DESC LIMIT 5", (mac, since, *signs.DOUBT))
        if doubts: self.store.write("UPDATE alarms SET hints=? WHERE id=?", (json.dumps([{"ts": d["ts"], "text": d["text"] + (f": {d['detail']}" if d["detail"] else "")} for d in doubts]), n))

    def line_changed(self, down, start, stop):
        t = lambda x: datetime.fromtimestamp(x, self.tz).strftime("%H:%M")
        if down: return self.notify.push("line", "Internet non funziona", f"Dalle {t(start)}", "line", only="webhook")  # al telefono arriverebbe solo a guasto finito
        text = f"Internet è mancato dalle {t(start)} alle {t(stop)}, {max(1, round((stop - start) / 60))} min"
        self.alarm("line", None, text)
        self.notify.push("line", "Internet è tornato", text, "line")

    def phone_changed(self, number, start, stop):
        """Fuori dall'app, SIEM compreso, vanno solo le ultime quattro cifre."""
        t = lambda x: datetime.fromtimestamp(x, self.tz).strftime("%H:%M")
        n = phone.masked(number)
        gone = f"Il numero {n} non è operativo dalle {t(start)}"
        if not stop: return self.alarm("phone", None, gone, "phone")
        text = f"Il numero {n} non è stato operativo dalle {t(start)} alle {t(stop)}, {max(1, round((stop - start) / 60))} min"
        self.store.write("UPDATE alarms SET message=? WHERE kind='phone' AND message=? AND ts>=?", (text, gone, start))
        if self.siem_on: self.store.push([events.alarm("phone_up", text, None, self.name)])
        self.notify.push("phone", "Il telefono funziona di nuovo", text, "phone")

    def omada_changed(self, found, since):
        t = lambda x: datetime.fromtimestamp(x, self.tz).strftime("%H:%M")
        kind = {"ap": "L'access point", "switch": "Lo switch", "gateway": "Il gateway"}
        if since is None: return self.alarm("wifi", None, f"{kind.get(found[0]['type'], 'Un apparecchio')} «{found[0]['name']}» non è raggiungibile" if len(found) == 1 else f"{len(found)} apparecchi Omada non raggiungibili: " + ", ".join(d["name"] for d in found[:6]) + ("…" if len(found) > 6 else ""), "omada")
        text = f"{kind.get(found[0]['type'], 'L’apparecchio')} «{found[0]['name']}» è di nuovo collegato. Mancava dalle {t(since)}"
        if self.siem_on: self.store.push([events.alarm("wifi_up", text, None, self.name)])
        self.notify.push("wifi", "Rete di casa", text, "omada")

    def omada_said(self, text, push=False):
        """Quello che Omada ha fatto o trovato: resta nel registro, e sul telefono solo se serve."""
        self.audit(text, "app")
        if push: self.notify.push("wifi", "Rete di casa", text, "omada")

    def omada_do(self, what, b):
        o = self.omada
        if not o: raise rules.RuleError("Omada non è collegato.")
        m = str(b.get("mac") or "").lower()
        try:
            if what == "guest": self.audit(o.guest_save(b), "app")
            elif what == "reconnect":
                o.reconnect(m)
                self.audit("Ricollegato al Wi-Fi: " + self.world().name(m), "app")
            elif what == "reboot": self.audit(f"Riavvio dell'access point «{o.reboot(m)}»", "app")
            elif what == "firmware" and not m: o.firmware(); self.store.set_meta("omada_new_at", 0); o.mind(time.time())
            elif what == "firmware":
                self.preflight.need("omada", m)
                self.audit("Aggiornamento di «{}» alla {}".format(*o.install(m)), "app")
            elif what == "tune":
                o.tune()
                self.audit("Ottimizzazione dei canali Wi-Fi avviata", "app")
            else:
                self.store.set_meta("omada_auto", b.get("on") is True)
                self.audit("Ottimizzazione automatica del Wi-Fi " + ("accesa" if b.get("on") is True else "spenta"), "app")
        except omada.OmadaError as e: raise rules.RuleError(str(e)[:1].upper() + str(e)[1:]) from None
        return {"ok": True}

    def omada_exclude(self, b):
        if not self.omada: raise rules.RuleError("Omada non è collegato.")
        w, m, on = self.world(), str(b["mac"]).lower(), b.get("on") is True
        if m not in w.devices: raise rules.RuleError("Dispositivo non conosciuto.")
        if on and w.devices[m].get("safe"): raise rules.RuleError("È intoccabile: per escluderlo, spegni prima «Intoccabile» nella sua pagina.")
        try: self.omada.exclude(m, on, {w.my_mac} | {x for x, d in w.devices.items() if d["ip"] in (w.firewall_ip, self.cfg["omada"]["host"])})
        except omada.OmadaError as e: raise rules.RuleError(str(e)[:1].upper() + str(e)[1:]) from None
        self.audit(("Escluso dal Wi-Fi: " if on else "Riammesso nel Wi-Fi: ") + w.name(m), "app")
        return {"ok": True}

    def omada_page(self, q):
        if not self.omada: return {"none": True}
        w = self.world()
        return self.omada.view(lambda m: w.name(m) if m in w.devices else m)

    def omada_diary(self, q):
        """Gli eventi di access point e switch, letti al momento dal controller: EzyOpn non li conserva."""
        if not self.omada: return {"none": True}
        hours = int(q.get("hours") or 24)
        if hours not in (1, 24, 168): raise KeyError("hours")
        now, w = time.time(), self.world()
        names = {d["mac"]: d["name"] for d in self.omada.devices if not omada.MAC.fullmatch(d["name"])} | {m: w.name(m) for m, d in w.devices.items() if d.get("custom_name")}
        try: rows, full, partial = self.omada.box.diary(now - hours * 3600, now)
        except omada.OmadaError as e: return {"error": self._omada_logs(e), "rows": [], "hours": hours}
        return {"error": None, "hours": hours, "full": full, "partial": partial, "rows": [{**r, "text": omada.tell(r["text"], names.get)} for r in rows]}

    def _omada_logs(self, e): return "Al client di Omada manca il permesso di leggere i log" if e.code in omada.VIEWER else "Questa versione di Omada non dà gli eventi alle altre app" if e.code == 404 else str(e)

    def omada_client(self, m, hours):
        """Il collegamento di un dispositivo visto da Omada: adesso, i collegamenti finiti e gli eventi. Letto al momento, non si conserva. Una parte che manca non nasconde le altre."""
        o, w, now, wrong = self.omada, self.world(), time.time(), []
        say = lambda t: omada.tell(t, lambda x: w.name(x) if x in w.devices else None)
        def part(what, fn, *a):
            try: return fn(*a)
            except omada.OmadaError as e: wrong.append((what, self._omada_logs(e) if what == "Eventi" else str(e)))
        link = part("Collegamento", o.box.link, m)
        past, tale = part("Collegamenti finiti", o.box.past, m, now - hours * 3600) or (None, [])
        keeps = o.box.keeps() if past == [] else None
        rows, full, partial = part("Eventi", o.box.diary, now - hours * 3600, now, m) or (None, False, False)
        return {"link": link, "known": "Collegamento" not in dict(wrong), "past": past and [{**x, "why": say(x["why"])} for x in past], "tale": tale, "keeps": keeps, "rows": rows and [{**r, "text": say(r["text"])} for r in rows], "full": full, "partial": partial, "wrong": wrong, "now": now}

    def phone_page(self, q):
        if not self.phone: return {"none": True}
        d = self.store.one("SELECT mac FROM devices WHERE ip=? ORDER BY online DESC, last_seen DESC", (self.cfg["phone"]["host"],))
        v = {**household.VPN, **self.house.settings()["vpn"]}
        through = bool(d and (v["on"] or v["gateway"] != tunnel.NAME) and v["gateway"] and d["mac"] not in v["free"] and (v["all"] or d["mac"] in v["macs"]))
        return {**self.phone.view(), "vpn": through, "mac": d and d["mac"]}

    def caps(self, q):
        c = self.control
        return {"names": sorted(lang.keep), "version": events.VERSION, "control": bool(c), "twofa": self.login.two.on(), "control_error": c.error if c and not c.ready else None, "ai": self.ettore.model if self.ettore else None,
                "ai_cloud": bool(self.ettore and self.ettore.cloud), "pulse": bool(self.pulse.id()), "sentry": bool(self.claude_ai and self.sentry.settings()["on"]), "detective": self.detective.view() if self.detective else None, "nets": c.nets() if c and c.ready else {},
                "proposals": self.store.one("SELECT COUNT(*) n FROM proposals WHERE state='in attesa' AND kind<>'ban' AND ts>?", (time.time() - 86400,))["n"], "review": self.advice.count() if c else 0, "update": self.updates.available(), "traffic": bool(self.traffic), "line": bool(self.line), "phone": bool(self.phone), "omada": bool(self.omada), "logs": bool(self.logs), "trap": bool(self.trap),
                "notify": bool(self.notify.sinks), "nuclei": bool(self.nuclei), "virustotal": bool(self.rep), "apps": bool(self.apps), "console": bool(self.console), "ha": bool(self.cfg.get("ha", {}).get("enabled")), "mcp": bool(self.cfg.get("mcp", {}).get("enabled"))}

    def investigate(self, b):
        if not self.detective: raise rules.RuleError("Le indagini non sono attive. Aggiungi la chiave API nella pagina Claude.")
        return self.detective.start(b)

    def guardian(self):
        if not self.claude_ai: raise rules.RuleError("Claude non è attivo. Aggiungi la chiave API nella pagina Claude.")
        return self.sentry

    def wire(self):
        """Chi risponde, secondo i motori che ci sono adesso: la chiave di Claude puo' arrivare o andarsene senza riavviare."""
        self.claude_ai = self.brain if self.brain.key else None
        self.sleuth.brain = self.claude_ai or self.local_ai  # le indagini vanno a Claude, se c'e'
        self.detective = self.sleuth if self.sleuth.brain else None
        self.ettore = self.local_ai or self.claude_ai  # le domande restano al modello di casa, se c'e'

    def send_code(self, code):
        self.notify.code(code)
        self.audit("Codice per la password persa inviato con ntfy", "app")

    def claude_view(self):
        """Dice se la chiave c'e' e da dove viene, mai qual e'."""
        return {**self.claude_ai.view(), "key": "app" if self.brain.key != self.env_key else "container"} if self.claude_ai else {"off": True}

    def claude_key(self, b):
        if b.get("remove") is True:
            if not self.key_file.drop(): raise rules.RuleError("Questa chiave arriva dal container: per toglierla esegui lì ezyopn --disable-claude")
            self.sentry.save({"on": False})  # una chiave nuova non la fa ripartire da sola
            self.brain.key = self.env_key
            self.audit("Chiave di Claude tolta", "app")
        else:
            v = str(b["key"]).strip()
            if not self.key_file.SHAPE.fullmatch(v): raise rules.RuleError("Non sembra una chiave API di Anthropic: comincia con sk-ant- e si crea su platform.claude.com.")
            found = detective.Claude(self.cfg.get("claude", {}), v).models()  # la prova, prima di salvarla. Non costa nulla
            if not found: raise rules.RuleError("La chiave funziona, ma non vede nessun modello.")
            self.key_file.write(v)
            self.brain.key = v
            self.store.set_meta("claude_models", {"ts": time.time(), "list": found})
            if self.brain.model not in [m["id"] for m in found]: self.brain.save({"model": next((m["id"] for m in found if m["line"] == "sonnet"), found[0]["id"])})
            self.audit("Chiave di Claude salvata", "app")
        self.wire()
        self.health.at = 0
        self.health.slow.pop("claude", None)
        return self.claude_view()

    def claude_save(self, b):
        if not self.claude_ai: raise rules.RuleError("Claude non è attivo. Aggiungi la chiave API nella pagina Claude.")
        self.claude_ai.save(b)
        self.audit("Impostazioni di Claude cambiate", "app")
        return self.claude_ai.view()

    def rules_page(self, q):
        rs = self.need().list()
        return {"rules": rs, "cleanup": watch.cleanup(self.store, self.world(), {r["id"] for r in rs if not r["missing"]}), "history": self.store.rows("SELECT * FROM audit ORDER BY id DESC LIMIT 15")}

    def preview(self, b):
        self.need()
        w = self.world()
        s = rules.check(b["spec"], w)
        return {"sentence": rules.sentence(s, w), "effects": rules.effects(s, w), "trial": control.trial(s) // 60}

    def ask(self, b):
        if not self.ettore: raise ettore.AiError("Ettore non è attivo. Nel container esegui: ezyopn --enable-ai")
        w = self.world()
        a = self.ettore.ask(b["turns"], ettore.snapshot(self, w, datetime.now(self.tz)), w)
        if not self.control and (a.pop("rule", None) or a.pop("pause", None)): a["note"] = "Per applicare le proposte attiva prima le modifiche: ezyopn --enable-control"
        return a

    # --- persone, modalita', quarantena, VPN
    def people(self, q):
        s = self.house.settings()
        (k, until), w = self.house.mode(s=s), self.world()
        return {"groups": self.house.groups(), "modes": s["modes"], "mode": k, "mode_until": until, "names": {m: w.name(m) for m in w.devices}}

    def _applied(self, change, text=None):
        """Cambia persone o modalita' e porta subito OPNsense allo stato voluto."""
        c = self.need()
        with c.lock:
            old = {"meta": self.store.meta("settings", {}), **{t: self.store.rows(f"SELECT * FROM {t}") for t in ("groups", "members")}}
            def undo():
                with self.store.lock, self.store.db:
                    self.store.set_meta("settings", old["meta"])
                    for t in ("groups", "members"):
                        self.store.db.execute(f"DELETE FROM {t}")
                        for r in old[t]: self.store.db.execute(f"INSERT INTO {t}({','.join(r)}) VALUES({','.join('?' * len(r))})", tuple(r.values()))
            r, closed = c.attempt(change, undo)
        self.audit(text or r, "app")
        return {"ok": True, "message": text or r, "closed": closed}

    def group_save(self, b):
        out = {}
        def go(): out["id"] = self.house.save_group(b, [r["mac"] for r in self.store.rows("SELECT mac FROM devices")])
        r = self._applied(go, f"Gruppo salvato: {inventory.clean(b.get('name'), 40)}")
        if self.filters: self.filters.wake.set()
        return {**r, **out}

    def group_delete(self, b):
        g = self.house.group(int(b["id"]))
        r = self._applied(lambda: self.house.delete_group(g["id"]), f"Gruppo eliminato: {g['name']}")
        self.filters.wake.set()
        return r

    def group_pause(self, b): return self._applied(lambda: self.house.pause(int(b["id"]), None if b.get("minutes") is None else int(b["minutes"])))
    def group_extra(self, b): return self._applied(lambda: self.house.extra(int(b["id"]), int(b["minutes"])))
    def mode_set(self, b): return self._applied(lambda: self.house.set_mode(b["key"], b["on"] is True, int(b["minutes"]) if b.get("minutes") else None))
    def mode_save(self, b): return self._applied(lambda: self.house.save_mode(b["key"], b), "Modalità cambiata: " + household.MODES.get(str(b["key"]), {"name": "?"})["name"])

    def accept(self, b):
        mac = str(b["mac"])
        r = self.need().hold(mac, None)
        self.store.write("UPDATE alarms SET handled=1 WHERE mac=? AND kind='new_device'", (mac,))
        return r

    def house_country(self): return household.HOME

    def settings(self, q):
        s = self.house.settings()
        return {k: s[k] for k in ("quarantine", "brief", "notify")} | {"kinds": household.KINDS, "sinks": self.notify.view(), "finger": self.finger.view() if self.finger else None, "names": self.names.view(), "lang": lang.current}

    def speak(self):
        """Language chosen in the app, and the names of the home, which are never translated."""
        s = self.store
        names = {n for r in s.rows("SELECT name, custom_name FROM devices") for n in (r["name"], r["custom_name"]) if n} | {g["name"] for g in self.house.groups()}
        lang.use(s.meta("lang") or lang.DEFAULT, names)

    def settings_save(self, b):
        if b.get("lang") in lang.LANGS:
            self.store.set_meta("lang", b["lang"])
            self.speak()
            return self.settings(None)
        if b.get("quarantine"): self.need()
        self.house.save_settings(b)
        self.audit("Impostazioni cambiate", "app")
        return self.settings(None)

    def notify_test(self, b):
        if not self.notify.sinks: raise rules.RuleError("Le notifiche non sono attive. Nel container esegui: ezyopn --enable-notify")
        self.notify.push("test", "Prova di EzyOpn", "Se la leggi, le notifiche funzionano.", "notify", force=True)
        return {"ok": True}

    def vpn(self, q):
        c = self.need()
        v = {**household.VPN, **self.house.settings()["vpn"]}
        return {**v, "gateways": {k: x for k, x in self.fw.gateways().items() if k != tunnel.NAME}, "error": c.vpn_error and tunnel.help_for(c.vpn_error), "own": v["gateway"] == tunnel.NAME,
                "module": self.tunnel.view() if self.tunnel else None, "outside": sorted({c.world().my_mac, c.plug_mac} - {""})}

    def vpn_save(self, b):
        """Uscita da un gateway creato a mano in OPNsense, senza il plugin."""
        g = str(b.get("gateway") or "")
        known = {r["mac"] for r in self.store.rows("SELECT mac FROM devices")}
        macs = sorted({str(m).lower() for m in b.get("macs", [])})
        if g == tunnel.NAME or g and g not in self.fw.gateways(): raise rules.RuleError("Gateway non trovato.")
        if not set(macs) <= known: raise rules.RuleError("Uno dei dispositivi non è conosciuto.")
        if macs and not g: raise rules.RuleError("Scegli il gateway della VPN.")
        self.vpn_apply({**household.VPN, "gateway": g, "macs": macs})
        self.audit(f"VPN: {len(macs)} dispositivi tramite {g}" if macs else "VPN: nessun dispositivo", "app")
        return self.vpn(None)

    def vpn_apply(self, v):
        """Salva la scelta e porta subito OPNsense allo stato voluto. Se OPNsense rifiuta, torna quella di prima."""
        c = self.need()
        with c.lock:
            c._need()
            old = self.house.settings()["vpn"]
            self.house.change(vpn=v)
            try:
                c._vpn(self.world())
                c.vpn_error = None
            except OpnError as e:
                self.house.change(vpn=old)
                c.vpn_applied = None
                raise OpnError(tunnel.help_for(e)) from None

    def update_back(self, b):
        self.updates.back()
        self.audit("Ritorno alla versione precedente di EzyOpn richiesto", "app")
        return {"ok": True}

    def update_start(self, b):
        self.preflight.need("ezyopn")
        if self.store.meta("backup_key"):
            try: self.backup.make("aggiornamento")
            except backup.BackupError as e: log.warning("copia prima dell'aggiornamento: %s", e)  # non ferma l'aggiornamento
        self.updates.start()
        self.audit("Aggiornamento di EzyOpn richiesto", "app")
        return {"ok": True}

    # --- blocco per paese
    def countries(self, q):
        week = q.get("range") == "week"
        c, s, now = self.need(), self.house.settings(), int(time.time() // 3600)
        # 24 ore, oppure 7 giorni in blocchi di sei ore
        step, n = (6, 28) if week else (1, 24)
        last = now // step
        h, by = (last - n + 1) * step - 1, {}
        for r in self.store.rows("SELECT hour, country, SUM(n) n FROM geo WHERE hour>? GROUP BY hour, country", (h,)):
            if 0 <= (i := r["hour"] // step - last + n - 1) < n: by.setdefault(r["country"], [0] * n)[i] += r["n"]
        top = self.store.rows("SELECT dst, country, SUM(n) n FROM geo WHERE hour>? GROUP BY dst, country ORDER BY SUM(n) DESC LIMIT 8", (h,))
        names = self.traffic.resolve([t["dst"] for t in top]) if self.traffic else {}
        return {**s["geo"], "trial_left": max(0, int(s["geo_trial"] - time.time())) if s["geo_trial"] else None, "error": c.geo_error, "all": household.COUNTRIES, "home": household.HOME, "data": self.fw.countries(),
                "times": [(last - n + 1 + i) * step * 3600 for i in range(n)], "step": step * 3600, "by_country": by,
                "devices": self.store.rows("SELECT g.mac, d.name, d.custom_name, d.vendor, d.ip, SUM(g.n) n FROM geo g LEFT JOIN devices d USING(mac) WHERE hour>? GROUP BY g.mac ORDER BY SUM(g.n) DESC LIMIT 10", (h,)),
                "top": [{**t, "name": names.get(t["dst"], "")} for t in top]}

    def countries_save(self, b):
        c, on = self.need(), sorted({str(x).upper() for x in b["on"]})
        free, known = sorted({str(m).lower() for m in b.get("free", [])}), {r["mac"] for r in self.store.rows("SELECT mac FROM devices")}
        if household.HOME in on: raise rules.RuleError("L'Italia non si può bloccare.")
        if not set(on) <= set(household.COUNTRIES): raise rules.RuleError("Paese non valido.")
        if not set(free) <= known: raise rules.RuleError("Uno dei dispositivi non è conosciuto.")
        if on and not self.fw.countries()["count"]: raise rules.RuleError("OPNsense non ha ancora l'elenco degli indirizzi per paese.")
        c.geo_save(on, free)
        return {"ok": True}

    def countries_end(self, b):
        self.need().geo_confirm() if b["ok"] is True else self.need().geo_undo()
        return {"ok": True}

    # --- proposte arrivate da Claude
    def claude(self, server):
        a = self.cfg.get("api", {})
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect((self.fw_ip, 9))
            env = {"EZYOPN_URL": f"http{'s' if a.get('cert_file') else ''}://{s.getsockname()[0]}:{self.web[0].server_port}", "EZYOPN_TOKEN": "IL-TUO-TOKEN"}
        if a.get("cert_file"):
            with open(a["cert_file"]) as f: pem = f.read()
            env["EZYOPN_FINGERPRINT"] = hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem.split("-----END CERTIFICATE-----")[0] + "-----END CERTIFICATE-----\n")).hexdigest()
        return {"enabled": bool(self.cfg.get("mcp", {}).get("enabled")), "last": self.store.meta("mcp_last"), "refused": self.store.meta("mcp_refused"), "names": self.store.meta("mcp_names") is True, "sites": self.store.meta("mcp_sites") is True, "env": env,
                "tools": [{"name": k, "about": v[1], "reads": k.startswith("leggi_")} for k, v in server.tools.items()]}

    def proposals(self, q):
        self.store.write("UPDATE proposals SET state='scaduta' WHERE kind<>'ban' AND state='in attesa' AND ts<?", (time.time() - 86400,))
        self.advice.expire(time.time())
        self.store.write("DELETE FROM proposals WHERE ts<?", (time.time() - 30 * 86400,))
        return self.store.rows("SELECT id, ts, kind, sentence, reason, state FROM proposals ORDER BY state='in attesa' DESC, id DESC LIMIT 50")

    def claude_can(self, b):
        for k, what in (("names", "scrivere i nomi dei dispositivi"), ("sites", "leggere gli allarmi sui siti")):
            if k not in b: continue
            self.store.set_meta("mcp_" + k, b[k] is True)
            self.audit("Claude " + ("può " if b[k] is True else "non può più ") + what, "app")
        return {"ok": True}

    def decide(self, b):
        self.proposals(None)
        kind = (self.store.one("SELECT kind FROM proposals WHERE id=?", (int(b["id"]),)) or {}).get("kind")
        if kind != "names": self.need()  # i nomi non toccano OPNsense
        with self.deciding:
            p = self.store.one("SELECT * FROM proposals WHERE id=? AND state='in attesa'", (int(b["id"]),))
            if not p: raise rules.RuleError("Questa proposta non è più in attesa.")
            r, x = {"ok": True}, json.loads(p["body"])
            if b["ok"] is True:
                if p["kind"] == "ban":
                    if (r := self.protect.block({"ip": x["ip"], "on": True})).get("ask"): raise rules.RuleError(f"Lì ci sono indirizzi di {r['ask']}, un servizio usato da moltissimi: se vuoi bloccarli, fallo a mano da Protezione.")
                else: r = self.name_all(x["names"], "Claude, approvato") or r if p["kind"] == "names" else self.control.hold(x["mac"], x["mode"], x["minutes"], "Claude, approvato") if p["kind"] == "hold" else self.control.add(x, "Claude, approvato") if p["kind"] == "rule" else self.control.delete(x["id"])
            self.store.write("UPDATE proposals SET state=? WHERE id=?", ("approvata" if b["ok"] is True else "rifiutata", p["id"]))
        return {**r, "kind": p["kind"]}

    # --- Home Assistant: solo pausa di gruppi e dispositivi, e modalita'
    def ha_read(self, q):
        s, k = self.house.settings(), self.house.mode()[0]
        if not q.get("item"):
            return {"items": [{"item": f"group:{g['id']}", "name": f"Pausa {g['name']}"} for g in self.house.groups()] + [{"item": f"mode:{m}", "name": f"Modalità {v['name']}"} for m, v in s["modes"].items()],
                    "allarmi": self.store.one("SELECT COUNT(*) n FROM alarms WHERE handled=0")["n"], "internet": not self.line.view()["down"] if self.line else None}
        kind, _, i = q["item"].partition(":")
        if kind == "group": return {"on": bool(self.house.group(int(i))["paused"])}
        if kind == "mode" and i in s["modes"]: return {"on": k == i}
        if kind == "device" and (d := self.store.one("SELECT h.mode FROM devices d LEFT JOIN holds h USING(mac) WHERE d.mac=?", (i,))): return {"on": bool(d["mode"])}
        return None

    def ha_write(self, q, b):
        kind, _, i = q["item"].partition(":")
        on = b["on"] is True
        if self.ha_read(q) is None: return None
        if self.ha_read(q)["on"] != on:
            if kind == "group":
                if not on and self.house.group(int(i))["paused"] != "a mano": raise rules.RuleError("La pausa viene da un orario o da un limite: concedi altro tempo dall'app.")
                self.group_pause({"id": i, "minutes": 0 if on else None})
            elif kind == "mode": self.mode_set({"key": i, "on": on})
            else:
                if not on and self.store.one("SELECT 1 FROM holds WHERE mac=? AND mode='block'", (i,)): raise rules.RuleError("È bloccato: si sblocca solo dall'app.")
                self.need().hold(i, "pause" if on else None, who="Home Assistant")
        return self.ha_read(q)

    def status(self):
        return {"firewall": {"name": self.name, "connected": self.fw_error is None and self.last_sync is not None,
                            "error": self.fw_error, "last_sync": self.last_sync, "uptime": self.system.get("uptime"),
                            "loadavg": self.system.get("loadavg"), "mem_usage": self.system.get("mem_usage")},
                "blocked_since_start": self.blocked,
                "siem": {"enabled": False} if not self.siem_on else {
                         "enabled": True, "plugin": bool(self.logs), "connected": self.sender.error is None and self.sender.last_ok is not None,
                         "error": self.sender.error, "sent": self.sender.sent, "last_ok": self.sender.last_ok,
                         "queued": self.store.queued(), "dropped": self.store.dropped + self.lost}}

    def brief_read(self, b):
        """Letto: si cancella il contenuto. Il giorno resta, altrimenti il riepilogo si riscriverebbe."""
        self.store.write("UPDATE briefs SET text='', facts='' WHERE day=?", (str(b["day"]),))
        return {"ok": True}

    def home(self, q):
        now = int(time.time() // 3600)
        by = {r["hour"]: r["n"] for r in self.store.rows("SELECT hour, SUM(n) n FROM blocks WHERE hour>? GROUP BY hour", (now - 24,))}
        n = self.store.one("SELECT COUNT(*) total, COALESCE(SUM(online),0) online FROM devices")
        return {"status": self.status(), "devices": n, "brief": self.store.one("SELECT * FROM briefs WHERE ts>? AND facts<>'' ORDER BY day DESC LIMIT 1", (time.time() - 86400,)),
                "traffic": self.traffic.day() if self.traffic else None, "line": self.line.view() if self.line else None, "phone": self.phone.brief() if self.phone else None, "wifi": self.omada.brief() if self.omada else None, "speed": self.speed.view(self.metered()), "vpn": self.tunnel.brief() if self.tunnel else None,
                "alarms": self.store.one("SELECT COUNT(*) n FROM alarms WHERE handled=0")["n"], "broken": [p["name"] for p in self.health.check() if p["state"] == "bad" and p["key"] != "firewall"],
                "hours": [{"t": h * 3600, "n": by.get(h, 0)} for h in range(now - 23, now + 1)]}

    DEVICE = ("SELECT d.*, h.mode hold, h.until hold_until, COALESCE((SELECT SUM(n) FROM blocks b WHERE b.mac=d.mac AND b.hour>?),0) blocked FROM devices d"
              " LEFT JOIN holds h ON h.mac=d.mac ")

    def devices(self, q):
        return sorted(self.store.rows(self.DEVICE, (int(time.time() // 3600) - 24,)), key=lambda d: inventory.order(d["ip"]))

    def device(self, q):
        h, mac = int(time.time() // 3600) - 24, q["mac"]
        d = self.store.one(self.DEVICE + "WHERE d.mac=?", (h, mac))
        w = self.world() if d else None
        return d and {**d, "life": self.life.of(d), "emergency": (self.store.meta("emergency") or {}).get(mac, 0) if self.control and mac in self.control.rescued() else None, "slowed": bool(self.control and self.control.ready and mac in self.control.slowed(w)),
                      "spot": self.omada.spot(mac) if self.omada else None, "banned": self.omada.banned(mac) if self.omada else None, "wakeable": not w.my_net or d["interface"] == w.my_net, "destinations": self.store.rows(
            "SELECT dst, port, SUM(n) n FROM blocks WHERE mac=? AND hour>? GROUP BY dst, port ORDER BY n DESC LIMIT 12", (mac, h))}

    def kin(self, mac, before=None):
        """Quanti altri dispositivi della stessa marca erano gia' in casa. Zero se la marca non si conosce."""
        return self.store.one("SELECT COUNT(*) n FROM devices o JOIN devices d ON d.mac=? WHERE o.mac<>d.mac AND o.vendor=d.vendor AND d.vendor<>'' AND NOT d.random_mac AND NOT o.random_mac AND o.first_seen<?", (mac, before or time.time()))["n"]

    def alarms(self, q):
        def more(r):
            about = json.loads(r["about"] or "null")
            ok = self.rep and about and r["kind"] != "site"  # i siti visitati in casa non escono
            before = json.loads(r["hints"] or "[]") + [{"ts": x["ts"], "text": x["message"], **({"site": True} if x["kind"] == "site" else {})} for x in (self.store.rows("SELECT ts, message, kind FROM alarms WHERE parent=?", (r["id"],)) if r["kind"] == "threat" else [])]
            return {"before": sorted(before, key=lambda x: x["ts"]), "same": self.kin(r["mac"], r["ts"]) if r["kind"] == "new_device" else 0, "about": about, "checked": self.rep.known(about) if ok else [], "targets": len(reputation.targets(about)) if ok else 0}
        return [{**r, **more(r)} for r in self.store.rows("SELECT a.*, d.guess, d.ip, d.name, d.custom_name, d.vendor, d.random_mac, d.quarantine, d.safe, h.mode hold, i.state inquiry FROM alarms a"
                               " LEFT JOIN devices d USING(mac) LEFT JOIN holds h USING(mac) LEFT JOIN inquiries i ON i.alarm=a.id WHERE a.parent=0 ORDER BY a.handled, a.id DESC LIMIT 100")]

    def verify(self, b):
        if not self.rep: raise rules.RuleError("VirusTotal non è collegato. Nel container esegui: ezyopn --enable-virustotal")
        return self.rep.check(b)

    def mute(self, b):
        """«Ignora sempre»: vale per quel tipo di avviso e quel dispositivo."""
        a = self.store.one("SELECT * FROM alarms WHERE id=?", (int(b["id"]),))
        if not a or not a["mute"]: return None
        self.house.change(mute=sorted({*self.house.settings()["mute"], a["mute"]}))
        self.store.write("UPDATE alarms SET handled=1 WHERE mute=?", (a["mute"],))
        return {"ok": True}

    def handle_alarm(self, b):
        return {"ok": True} if self.store.write("UPDATE alarms SET handled=1 WHERE id=?", (int(b["id"]),)) else None

    def wake(self, b):
        w, mac = self.world(), str(b["mac"])
        d = w.devices.get(mac)
        if not d: raise rules.RuleError("Dispositivo non conosciuto.")
        if w.my_net and d["interface"] != w.my_net: raise rules.RuleError(f"È nella rete {d['interface']}: da qui posso accendere solo i dispositivi della rete {w.my_net}.")
        clock.wake(mac)
        self.audit(f"Accensione da remoto: {w.name(mac)}", "app")
        return {"ok": True}

    def logs_view(self, q):
        """Il registro degli eventi, nel plugin. Con «info» dice solo com'e' messo."""
        if not self.logs: return None
        if q.get("info"): return self.logs.read(self.logs.status)
        num = lambda k, d: int(q[k]) if str(q.get(k, "")).isdigit() else d
        hours, end = num("hours", 24), num("end", int(time.time()) + 1)
        d = self.logs.read(self.logs.search, q.get("text"), q.get("kind") or None, q.get("mac") or None, hours, num("skip", 0), end=end, count=not num("skip", 0))
        w = self.world()
        out = {"rows": logs.rows(d["rows"], {m: w.name(m) for m in w.devices}), "end": end}
        T = self.traffic
        ask = lambda ips: (T.resolve(sorted(ips)), any(i in T.pending for i in ips)) if T else ({}, False)
        out["waiting"] = logs.label(out["rows"], {m: w.name(m) for m in w.devices}, {w.firewall_ip: "OPNsense"}, set(self.wan), self.known.find, ask, traffic.outside)
        return {**out, "more": len(out["rows"]) == logs.PAGE, "chart": logs.chart(d["hits"], hours, end, self.tz) if "hits" in d else None, "error": self.sender and self.sender.error, "queued": self.store.queued()}

    def logs_save(self, b):
        if not self.logs: return None
        if b.get("wipe") is True:
            self.logs.read(self.logs.wipe)
            self.audit("Registro degli eventi cancellato", "app")
        else:
            self.logs.read(self.logs.keep, b["days"])
            self.audit(f"Registro degli eventi: conservato {int(b['days'])} giorni", "app")
        return {"ok": True}

    def trait(self, b):
        """«Intoccabile» e «Bittorrent OK», nella pagina del dispositivo."""
        mac, on = str(b["mac"]), b["on"] is True
        if b["key"] == "safe":
            if on and self.omada and self.omada.banned(mac): raise rules.RuleError("È escluso dal Wi-Fi: prima riammettilo.")
            return self.need().shield(mac, on)
        if b["key"] != "p2p" or not self.store.write("UPDATE devices SET p2p=? WHERE mac=?", (int(on), mac)): return None
        if on: self.store.write("UPDATE alarms SET handled=1 WHERE mac=? AND message='Sta usando BitTorrent'", (mac,))
        self.audit(f"Bittorrent OK {'acceso' if on else 'spento'} per {self.world().name(mac)}", "app")
        return {"ok": True}

    def note(self, b):
        """Un appunto sul dispositivo. Resta qui: non va a Ettore, a Claude o al SIEM."""
        text = "\n".join(inventory.clean(x, 300) for x in str(b["note"]).splitlines())[:1000].strip()
        return {"ok": True} if self.store.write("UPDATE devices SET note=? WHERE mac=?", (text, str(b["mac"]))) else None

    def name_all(self, names, who):
        """Piu' nomi insieme. Nel registro restano quelli di prima, per poterli rimettere."""
        w = self.world()
        for mac, n in names.items():
            if mac not in w.devices: continue
            old = w.name(mac)
            self.rename({"mac": mac, "name": n})
            self.audit(f"Nome cambiato: {old} → {n or 'automatico'}", who)

    def rename(self, b):
        if "note" in b: return self.note(b)
        name = inventory.clean(b["name"], 40)
        if not self.store.write("UPDATE devices SET custom_name=? WHERE mac=?", (name, str(b["mac"]))): return None
        for d in list(self.by_ip.values()):
            if name and d["mac"] == b["mac"]: d["name"] = name
        return {"ok": True, "name": name}

    def sync(self):
        leases = self.fw.leases()
        arp = self.fw.arp()
        found, by_ip = inventory.merge(leases, arp, self.skip)
        self.impostors.table(arp)
        self.names.apply(found, leases)
        for d in found:
            if self.trap and d["mac"] == self.trap.mac: d["name"], d["name_from"], d["called"] = "Trappola", "", ""
        if (me := by_ip.get(self.my_ip())) and me["name"].lower() in ("", "ezyopn"): me["name"] = "EzyOpn"  # il nostro container, se non ha un altro nome
        new = self.store.sync(found, bool(self.control) and self.house.quarantine())
        custom = {r["mac"]: r["custom_name"] for r in self.store.rows("SELECT mac, custom_name FROM devices WHERE custom_name<>''")}
        for d in found: d["name"] = custom.get(d["mac"], d["name"])
        try:
            v6 = {}
            for mac, ip, _ in self.fw.neighbours():
                if any(d["mac"] == mac for d in found):
                    v6.setdefault(mac, []).append(ip)
                    if not ip.startswith("fe80"): by_ip[ip] = next(d for d in found if d["mac"] == mac)
            self.v6 = v6
        except OpnError as e: log.debug("vicini IPv6: %s", e)  # permesso facoltativo
        self.by_ip = by_ip
        if new and self.siem_on:
            self.store.push([events.new_device(d, self.name) for d in new])
        allow = self.house.mode()[0] and self.house.settings()["modes"][self.house.mode()[0]]["newcomers"] == "allow"
        for d in new:
            q = self.store.one("SELECT quarantine q FROM devices WHERE mac=?", (d["mac"],))["q"]
            self.alarm("new_device", d["mac"], f"Nuovo dispositivo: {d['name'] or d['vendor'] or d['ip']}" + (", in quarantena" if q else "") + (f". Ne hai già {n} della stessa marca" if (n := self.kin(d["mac"])) else ""))
            if allow: self.store.write("UPDATE alarms SET handled=1 WHERE mac=? AND kind='new_device'", (d["mac"],))  # ospiti attesi
        if new and self.control and self.control.ready:
            with self.control.lock: self.control.push()
        self.last_sync = time.time()
        try: self.system = self.fw.status()
        except OpnError as e: log.debug("stato: %s", e)
        return found, new

    def poll(self):
        every = max(15, int(self.cfg["opnsense"].get("interval", 60)))
        down = False
        while not self.stop.is_set():
            try:
                found, new = self.sync()
                self.speak()
                if down: self.alarm("firewall", None, "OPNsense risponde di nuovo")
                down, self.fw_fails = False, 0
                if self.fw_error or new: log.info("%d dispositivi, %d nuovi", len(found), len(new))
                self.fw_error = None
            except Exception as e:
                if str(e) != self.fw_error: log.warning("OPNsense: %s", e)
                self.fw_error = str(e)
                self.fw_fails += 1
                if self.fw_fails >= 5 and not down and self.last_sync and not self.upgrade.busy():  # mentre si aggiorna e' normale
                    down = True
                    self.alarm("firewall", None, "OPNsense non risponde da alcuni minuti")
            self.stop.wait(min(every, 20) if self.control and self.house.quarantine() else every)  # con la quarantena serve accorgersene presto

    def receive(self):
        while not self.stop.is_set():
            try: data, src = self.udp.recvfrom(65535)
            except TimeoutError: continue
            except OSError: return
            if src[0] in self.allowed:
                if b"filterlog" in data: self.heard = time.time()
                try: self.inbox.put_nowait(data)
                except queue.Full: self.lost += 1

    def process(self):
        while not self.stop.is_set() or not self.inbox.empty():
            try: batch = [self.inbox.get(timeout=0.5)]
            except queue.Empty: continue
            while len(batch) < 500:
                try: batch.append(self.inbox.get_nowait())
                except queue.Empty: break
            out, hits, geo, bad, why, calls = [], [], [], [], {}, []
            feeds = self.control.feed_codes(protect.NAMES) if self.control else {}
            codes = self.control.geo_codes() if self.control else {}
            causes = self.control.reason_codes() if self.control else {}
            for raw in batch:
                e = filterlog.parse(line := raw.decode("utf-8", "replace"))
                if not e:
                    try: x = self.guard.hear(line)
                    except Exception: x = log.exception("accessi a OPNsense")
                    if x and self.siem_on and (not self.logs or self.feed.level >= 3): out.append(x)
                    continue
                denied = e["action"] in ("block", "reject")
                if e["direction"] == "in" and e["dst"] not in self.wan and traffic.outside(e["src"]) and traffic.outside(e["dst"]): self.wan = [*self.wan[-9:], e["dst"]]  # arriva da Internet verso Internet: la destinazione siamo noi
                late = denied and e["tracker"] not in causes and filterlog.leftover(e)  # scartato da OPNsense, non fermato da una regola
                self.blocked += denied and not late
                if denied and not late:
                    dev = self.by_ip.get(e["src"]) or self.by_ip.get(e["dst"]) or {"mac": ""}
                    hits.append((dev["mac"], e["dst"], e.get("dport", 0)))
                    s = self.by_ip.get(e["src"])
                    far = e["dst"] if s else e["src"]
                    if traffic.outside(far): self.globe.stopped((s or self.by_ip.get(e["dst"]) or {"mac": ""})["mac"], far, e.get("dport", 0), not s)
                    if not s and knocks.counts(e): calls.append((e["src"], e["dport"]))
                    if s: self.protect.guard.see(s["mac"], e["dst"], e.get("dport", 0))
                    k = causes.get(e["tracker"], "other")
                    why[k] = why.get(k, 0) + 1
                    if e["tracker"] in feeds: bad.append((dev["mac"], e["dst"], feeds[e["tracker"]], e.get("dport", 0)))
                    if e["tracker"] in codes: geo.append((dev["mac"], e["dst"], codes[e["tracker"]]))
                if self.siem_on and (denied or self.passes): out.append(events.firewall(e, self.by_ip, self.name))
            if out or hits:
                try:
                    self.store.push(out)
                    self.store.count_blocks(hits)
                    if calls: self.knocks.add(calls)
                    if why: self.stats.count_reasons(why)
                    if geo: self.store.count_geo(geo)
                    self.protect.blocked(bad)
                except Exception: self.lost += len(out); log.exception("coda non scrivibile")

    def run(self):
        self.speak()
        work = [threading.Thread(target=t, daemon=True) for t in (self.poll, self.receive, self.process)]
        for t in work: t.start()
        if self.sender: self.sender.start()
        if self.control: threading.Thread(target=self.control.loop, args=(self.stop,), daemon=True).start()
        for t in (self.traffic, self.line, self.phone, self.omada, self.watch, self.filters, self.notify, self.protect, self.sites if self.control else None, self.lookout if self.control else None, self.tail if self.control else None, self.names, self.globe, self.known, self.trap, self.finger, self.apps, self.tunnel, self.backup, self.health, self.pulse, self.address, self.rep, self.census, self.cipher if self.control else None, self.upgrade if self.control else None, self.doors if self.control else None, self.shield if self.control else None, self.mirror, self.life, self.impostors, self.feed, self.share, self.misp, self.faces if self.trap else None, self.sentry):
            if t:
                t.start()
                if isinstance(t, threading.Thread): self.parts[t.name] = t
        for w in self.web: threading.Thread(target=w.serve_forever, daemon=True).start()
        if not self.login.ready(): log.warning("password dell'app non impostata: usa --set-password")
        log.info("EzyOpn attivo, modifiche %s, Ettore %s", "attive" if self.control else "spente", "attivo" if self.ettore else "spento")
        self.stop.wait()
        for w in self.web: w.shutdown(); w.server_close()
        for t in work[1:]: t.join(5)
        if self.sender: self.sender.join(12)
        self.udp.close()


def main():
    try: run_cli()
    except SystemExit as e: raise SystemExit(lang.tr(e.code)) from None


def run_cli():
    ap = argparse.ArgumentParser(prog="ezyopn")
    ap.add_argument("--config", default="/etc/ezyopn/ezyopn.toml")
    ap.add_argument("--check", action="store_true", help=lang.tr("prova la lettura da OPNsense e termina"))
    ap.add_argument("--test", action="store_true", help=lang.tr("prova in sola lettura tutte le funzioni con OPNsense e termina"))
    ap.add_argument("--set-password", action="store_true", help=lang.tr("imposta la password dell'app e termina"))
    ap.add_argument("--setup", action="store_true", help=lang.tr("configurazione guidata"))
    extra = {"enable_control": "attiva pausa, blocco e regole", "disable_control": "toglie da OPNsense cio' che EzyOpn ha creato e disattiva le modifiche",
             "enable_ai": "collega Ettore a Ollama", "enable_claude": "collega Claude, per le indagini sugli avvisi", "disable_claude": "scollega Claude e toglie la sua chiave", "enable_virustotal": "verifica indirizzi e siti sospetti su VirusTotal", "disable_virustotal": "scollega VirusTotal e toglie la sua chiave", "enable_share": "pubblica la lista nera della trappola per Red Pill", "disable_share": "smette di pubblicarla e toglie la sua chiave", "enable_misp": "manda a MISP chi attacca la trappola, e a Splunk gli indirizzi segnalati da MISP", "disable_misp": "scollega MISP e toglie la sua chiave", "enable_cloudflare": "accesso da fuori casa con Cloudflare",
             "enable_notify": "notifiche sul telefono", "enable_ha": "interruttori per Home Assistant e Alexa", "enable_mcp": "gestione da Claude, con la tua approvazione",
             "enable_fingerbank": "riconosce il tipo dei dispositivi con Fingerbank", "disable_fingerbank": "spegne il riconoscimento e cancella i risultati",
             "enable_phone": "stato della linea telefonica, da un FRITZ!Box", "disable_phone": "scollega il FRITZ!Box e toglie la sua password",
             "enable_omada": "posizione dei dispositivi e stato di access point e switch, da un controller Omada", "disable_omada": "scollega Omada e toglie la sua chiave",
             "enable_nuclei": "controllo dei dispositivi con Nuclei", "disable_nuclei": "toglie Nuclei",
             "enable_gluetun": "collega il plugin della VPN (lo fa il suo script di installazione)", "disable_gluetun": "scollega il plugin della VPN e libera la sua scheda in OPNsense",
             "disable_2fa": "toglie la verifica in due passaggi, se hai perso il telefono e i codici di riserva",
             "enable_console": "console SSH di OPNsense nell'app, solo dalla rete di casa", "disable_console": "toglie la console",
             "enable_logs": "collega il plugin del registro degli eventi (lo fa il suo script di installazione)", "disable_logs": "scollega il registro degli eventi",
             "enable_trap": "collega la trappola (lo fa il suo script di installazione)", "disable_trap": "scollega la trappola e chiude le sue porte",
             "enable_ntopng": "collega il plugin delle app usate (lo fa il suo script di installazione)", "disable_ntopng": "scollega il plugin delle app usate"}
    for k, v in extra.items(): ap.add_argument("--" + k.replace("_", "-"), action="store_true", help=lang.tr(v))
    ap.add_argument("--omada-facts", action="store_true", help=lang.tr("riceve da plugins.sh i dati del container del controller Omada"))
    ap.add_argument("--misp-facts", action="store_true", help=lang.tr("riceve da plugins.sh i dati del container di MISP"))
    ap.add_argument("--restore", metavar="FILE", help=lang.tr("rimette una copia di sicurezza"))
    ap.add_argument("--lang", nargs="?", const="?", choices=("?", *lang.LANGS), help="language: en or it")
    a = ap.parse_args()
    lang.cli(a.config, a.lang)
    if a.lang: return print(lang.current)
    for k in ("omada", "misp"):
        if getattr(a, k + "_facts"):
            from . import upkeep
            return upkeep.take(a.config, k)
    if a.restore:
        from . import setup
        try: return setup.restore(a.config, a.restore)
        except (KeyboardInterrupt, EOFError): sys.exit("\nInterrotto, nessuna modifica.")
    for k in extra:
        if getattr(a, k):
            from . import setup
            try: return getattr(setup, k)(a.config)
            except (KeyboardInterrupt, EOFError): sys.exit("\nInterrotto, nessuna modifica.")
    if a.setup:
        from . import setup
        try: return setup.run(a.config)
        except (KeyboardInterrupt, EOFError): sys.exit("\nInterrotto, nessuna modifica.")
    h = logging.StreamHandler()
    h.setFormatter(lang.Logs("%(levelname)s %(name)s: %(message)s"))
    logging.basicConfig(level=logging.INFO, handlers=[h])
    with open(a.config, "rb") as f: cfg = tomllib.load(f)
    cfg["config_path"] = a.config
    if a.set_password:
        pw = getpass.getpass(f"Nuova password (almeno {auth.MIN_PASSWORD} caratteri): ")
        if len(pw) < auth.MIN_PASSWORD: sys.exit("Troppo corta.")
        if pw != getpass.getpass("Ripeti: "): sys.exit("Le due password sono diverse.")
        if leaks.count(pw): sys.exit("Questa password compare tra quelle già rubate ad altri siti: scegline un'altra. Nessuna modifica.")
        auth.reset(cfg.get("password_file", PASSWORD), cfg.get("database", "/var/lib/ezyopn/ezyopn.db"), pw)
        return print("Password impostata. Chi era collegato deve rientrare.")
    key, key_secret = secret("EZYOPN_API_KEY"), secret("EZYOPN_API_SECRET")
    if a.test:
        from . import doctor
        p = cfg["opnsense"]
        print("\nProva di OPNsense, in sola lettura:\n")
        n = doctor.run(client(p, key, key_secret), cfg.get("control", {}).get("wan", "wan"), p.get("skip_interfaces", ["WAN"]))
        print("\n" + (f"{n} problem{'a' if n == 1 else 'i'}." if n else "Tutto a posto."))
        sys.exit(bool(n))
    if a.check:
        p = cfg["opnsense"]
        fw = client(p, key, key_secret)
        try: found, _ = inventory.merge(fw.leases(), fw.arp(), p.get("skip_interfaces", ["WAN"]))
        except OpnError as e: sys.exit(f"Errore: {e}")
        for d in sorted(found, key=lambda d: -d["online"]):
            print(f"{'online ' if d['online'] else 'offline'} {d['ip']:<16} {d['mac']} {d['interface']:<10} {d['name'] or d['vendor']}")
        return print(f"{len(found)} dispositivi. Lettura riuscita.")
    s = Service(cfg, key, key_secret, secret("EZYOPN_APP_TOKEN"))
    for sig in (signal.SIGTERM, signal.SIGINT): signal.signal(sig, lambda *_: s.stop.set())
    s.run()


if __name__ == "__main__":
    main()
