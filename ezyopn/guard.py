"""Chi entra in OPNsense e cosa cambia, quando non e' EzyOpn a farlo. Spento finche' la persona non lo accende.

OPNsense lo scrive gia' nel suo registro degli accessi: EzyOpn si fa mandare solo quello, con una destinazione sua. Il nome digitato da chi sbaglia non si conserva,
se non e' di un utente vero: spesso e' una password scritta nella casella sbagliata, e puo' contenere qualsiasi cosa.
"""
import collections, logging, re, time
from . import events
from .inventory import clean
from .opnsense import OpnError
from .rules import RuleError
from .traffic import outside

log = logging.getLogger("accessi")
HEAD = re.compile(r"<(\d{1,3})>(?:(?:[A-Z][a-z]{2} +\d+ [\d:]{8}|\d{4}-\S+) \S+ |1 \S+ \S+ )(audit|sshd(?:-session|-auth)?)(?:\[\d+\]:|:| \S+ \S+ (?:-|\[.*?\])) ?(.*)")
IP = r"([0-9a-fA-F.:]{3,45})"
IN = re.compile(rf"/\S+: Successful login for user '([^']{{1,64}})' from: {IP}")
OUT = re.compile(rf"/\S+: User logged out for user '([^']{{1,64}})' from: {IP}")
NO = re.compile(rf"/\S+: Web GUI authentication error for '(.*)' from {IP}", re.S)
CHANGE = re.compile(r"user (\S{1,64}?)(?:@([0-9a-fA-F.:]{3,45}))?(?: \([^()]{1,64}\))? changed configuration to \S+ in (\S+).*", re.S)
SSH_IN = re.compile(rf"Accepted \S+ for (\S{{1,64}}) from {IP} port \d+.*")
SSH_NO = re.compile(rf"(Failed \S+ for|Connection closed by (?:authenticating|invalid) user) (?:invalid user )?(.*?)(?: from)? {IP} port (\d+).*", re.S)
FEW, SPAN, HOUR, MOST, KEEP = 5, 600, 3600, 50, 60


def parse(raw):
    """{what, user, ip, path, via, port} oppure None. Le righe di chi e' entrato davvero hanno la gravita' «notice»: chi sbaglia non puo' imitarle con il nome che digita."""
    m = HEAD.fullmatch(raw.strip("\r\n\x00 "))
    if not m: return None
    level, text = int(m[1]) & 7, m[3]
    x = lambda what, user, ip, via="web", path="", port="": {"what": what, "user": clean(user, 64), "ip": ip, "via": via, "path": path, "port": port}
    if m[2] == "audit":
        if level == 5:
            for what, rx in (("login", IN), ("logout", OUT)):
                if r := rx.fullmatch(text): return x(what, r[1], r[2])
            if r := CHANGE.fullmatch(text): return x("config_change", r[1].strip("()"), r[2] or "", path=re.sub(r"[^\w./-]", "", r[3].partition("?")[0])[:120])
        elif level < 5 and (r := NO.fullmatch(text)): return x("login_failed", r[1], r[2])
        return None
    if r := SSH_IN.fullmatch(text): return x("login", r[1], r[2], "ssh")
    if r := SSH_NO.fullmatch(text): return x("login_failed", r[2], r[3], "ssh", port=r[4] if r[1][0] == "C" else "+" + r[4])
    return None


def turn_off(fw, store, _id):
    if not store.meta("guard_on"): return
    fw.save(f"/api/syslog/settings/del_destination/{_id('syslog:guard')}", {}, ok=("deleted", "not found"))
    fw.save("/api/syslog/service/reconfigure", {}, ok=("ok",), timeout=60)
    store.set_meta("guard_on", False)


class Guard:
    def __init__(self, svc):
        self.svc, self.store, self.error, self.again = svc, svc.store, None, 0
        self.last, self.wrong, self.ports = collections.deque(maxlen=20), {}, collections.deque(maxlen=200)

    def on(self): return bool(self.store.meta("guard_on"))
    def uuid(self): return self.svc.control._id("syslog:guard")

    def view(self):
        w = self.svc.world() if self.on() else None
        name = lambda r: "EzyOpn" if r["mine"] else w.name(r["mac"]) if r["mac"] in w.devices else ""
        return {"on": self.on(), "error": self.error, "rows": [{**r, "name": name(r)} for r in self.store.meta("guard_rows") or []] if w else []}

    def save(self, b):
        c = self.svc.need()
        if type(b.get("on")) is not bool: raise RuleError("Richiesta non valida.")
        try:
            if b["on"]: self._point(self.svc.my_ip())
            else: turn_off(self.svc.fw, self.store, c._id)
        except OpnError as e: raise RuleError("In OPNsense aggiungi all'utente ezyopn il permesso «System: Settings: Logging»" if "403" in str(e) else str(e)) from None
        self.error = None
        self.svc.audit("Controllo degli accessi a OPNsense: " + ("acceso" if b["on"] else "spento"), "app")
        return self.view()

    def _point(self, ip):
        self.svc.fw.save(f"/api/syslog/settings/set_destination/{self.uuid()}", {"destination": {"enabled": "1", "transport": "udp4", "program": "", "level": "", "facility": "auth", "hostname": ip, "port": str(self.svc.remote.port()), "rfc5424": "0", "description": "EzyOpn: accessi a OPNsense"}})
        self.svc.fw.save("/api/syslog/service/reconfigure", {}, ok=("ok",), timeout=60)
        self.store.set_meta("guard_on", True)
        self.store.set_meta("guard_ip", ip)

    def follow(self, ip):
        """Chiamata spesso: se EzyOpn ha cambiato indirizzo, sposta la destinazione."""
        if not self.on() or self.store.meta("guard_ip") == ip or time.time() < self.again: return
        try:
            if not any(r["uuid"] == self.uuid() for r in self.svc.remote.rows()): return self.store.set_meta("guard_on", False)  # tolta a mano: non si ricrea di nascosto
            self._point(ip)
            self.error = None
        except OpnError as e: self.error, self.again = str(e), time.time() + 300

    def hear(self, raw):
        """Una riga del registro di OPNsense. Rende l'evento per Splunk o per il SIEM, se c'e' qualcosa da dire."""
        if not self.on() or not (x := parse(raw)): return None
        now = time.time()
        if any(r == raw and now - t < 5 for t, r in self.last): return None  # la stessa riga da due destinazioni
        self.last.append((now, raw))
        ip, what, mine = x["ip"], x["what"], x["ip"] == self.svc.my_ip()
        if what == "config_change" and mine and x["path"].startswith("/api/"): return None  # e' EzyOpn che lavora: sta gia' nelle sue modifiche
        known = self.store.meta("guard_users") or ["root"]
        if what == "login_failed":
            port, twice = x["port"].lstrip("+"), x["port"][:1] not in ("", "+")
            if twice and (ip, port) in self.ports: return None  # la fine di un tentativo gia' contato
            if port: self.ports.append((ip, port))
            if x["user"] not in known: x["user"] = ""
        elif x["user"] and x["user"] not in known: self.store.set_meta("guard_users", (known + [x["user"]])[-50:])
        d = self.svc.by_ip.get(ip)
        many = self.judge(x, ip, d, mine, now)
        if many: return None
        row = {"ts": now, "what": what, "user": x["user"], "ip": ip, "mac": d["mac"] if d else "", "mine": mine, "via": x["via"], "path": x["path"]}
        self.store.set_meta("guard_rows", [row, *(self.store.meta("guard_rows") or [])][:KEEP])
        return events.console(what, x["user"], ip, d, "EzyOpn" if mine else "", x["via"], x["path"], self.svc.name)

    def judge(self, x, ip, d, mine, now):
        """Avvisa per chi entra da un posto nuovo o da Internet, e per chi sbaglia molte volte. Vero se questo indirizzo ne ha gia' scritte troppe."""
        mac, there = d and d["mac"], "" if d else f", da {ip}"
        if x["what"] == "login" and not mine:
            seen, key = self.store.meta("guard_seen") or {}, f"{x['user']} {mac or ip}"
            if outside(ip): self.svc.alarm("firewall", None, f"{x['user']} è entrato in OPNsense da Internet, {ip}. Se non sei stato tu, cambia subito la password", "guard")
            elif key not in seen: self.svc.alarm("firewall", mac, f"{x['user']} è entrato in OPNsense, per la prima volta da qui{there}", "guard")
            self.store.set_meta("guard_seen", dict(sorted({**seen, key: now}.items(), key=lambda i: i[1])[-200:]))
        if x["what"] != "login_failed": return False
        times = self.wrong[ip] = [t for t in self.wrong.get(ip, []) if now - t < HOUR] + [now]
        if len(self.wrong) > 500: self.wrong = {k: v for k, v in self.wrong.items() if now - v[-1] < HOUR}
        near = [t for t in times if now - t < SPAN]
        told = self.store.meta("guard_told") or {}
        if len(near) >= FEW and now - told.get(ip, 0) > HOUR:
            self.store.set_meta("guard_told", {**{k: t for k, t in told.items() if now - t < HOUR}, ip: now})
            self.svc.alarm("firewall", mac, f"Tenta di entrare in OPNsense: {len(near)} accessi rifiutati in dieci minuti{there}", "guard")
        return len(times) > MOST
