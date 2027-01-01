"""Difese da rivedere: i blocchi che EzyOpn o Claude suggeriscono, con il motivo, e quelli vecchi da confermare. Decide sempre la persona."""
import ipaddress, json, time
from .protect import area, outside
from .rules import RuleError
from .shield import why
from .watch import cleanup

DAY, EVERY = 86400, 3600
SPAN, MANY, REST, WAIT, OLD = 7, 3, 30, 7, 90  # giorni guardati; attaccanti diversi; riposo dopo una decisione; attesa di una proposta; quando un blocco va riconfermato
OPEN = 3  # proposte di EzyOpn in attesa, al massimo


def near(ip):
    """La rete vicina a un indirizzo: la piu' piccola che di solito ha un solo proprietario."""
    a = ipaddress.ip_address(ip)
    return str(ipaddress.ip_network(f"{ip}/{24 if a.version == 4 else 48}", False))


class Advisor:
    def __init__(self, svc): self.svc, self.store, self.after = svc, svc.store, time.time() + 300

    def covered(self, ip, blocked):
        n = ipaddress.ip_network(ip)
        return any(x.version == n.version and n.subnet_of(x) for x in map(ipaddress.ip_network, blocked))

    def asked(self, ip, t):
        """Gia' in attesa, o decisa da poco: non si insiste."""
        return any(json.loads(p["body"])["ip"] == ip and (p["state"] == "in attesa" or t - p["ts"] < (WAIT + 7 if p["state"] == "scaduta" else REST) * DAY) for p in self.store.rows("SELECT ts, body, state FROM proposals WHERE kind='ban'"))

    def used(self, net, t):
        """Vero se un dispositivo di casa, trappola esclusa, ha scambiato dati con questa rete."""
        n, bait = ipaddress.ip_network(net), self.svc.protect.bait()
        for r in self.store.rows("SELECT DISTINCT dst FROM usage WHERE hour>=? AND mac<>? AND dst<>''", (int(t // 3600) - SPAN * 24, bait)):
            try:
                if ipaddress.ip_address(r["dst"]) in n: return True
            except ValueError: pass
        return False

    def look(self, t):
        """Reti da cui arrivano piu' attaccanti diversi: [(rete, motivo)], dalla peggiore."""
        by, out = {}, []
        for r in self.store.rows("SELECT ip, verdict, data FROM trap WHERE inside=0 AND last>?", (t - SPAN * DAY,)):
            x = json.loads(r["data"])
            if outside(r["ip"]) != r["ip"] or not why(r["verdict"], x) or self.svc.known.find(r["ip"]): continue
            g = by.setdefault(near(r["ip"]), {"ips": set(), "logins": 0, "flaws": set()})
            g["ips"].add(r["ip"]); g["logins"] += x.get("logins", 0); g["flaws"] |= {f["name"] for f in x.get("flaws") or []}
        blocked = [x["ip"] for x in self.svc.protect.settings()["blocked"]]
        knocks = None
        for net, g in sorted(by.items(), key=lambda x: (-len(x[1]["ips"]), -x[1]["logins"])):
            if len(g["ips"]) < MANY: break
            if area(net) != net or self.covered(net, blocked) or self.asked(net, t) or self.svc.known.within(net) or self.svc.protect.home(net) or self.used(net, t): continue
            if knocks is None: knocks = {r["ip"] for r in self.store.rows("SELECT DISTINCT ip FROM knocks WHERE hour>=? AND ip<>''", (int(t // 3600) - SPAN * 24,))}
            more = sum(ipaddress.ip_address(ip) in ipaddress.ip_network(net) for ip in knocks - g["ips"])
            said = [f"In 7 giorni {len(g['ips'])} indirizzi di questa rete hanno attaccato la trappola."]
            if g["logins"]: said.append(f"Password provate: {g['logins']}.")
            if g["flaws"]: said.append(f"Falle provate: {len(g['flaws'])}.")
            if more: said.append(f"Altri indirizzi della rete fermati dal firewall: {more}.")
            said.append("Nessun dispositivo di casa risulta averla usata.")
            out.append((net, "\n".join(said)))
        return out

    def tick(self, t=None):
        t = t or time.time()
        if t < self.after: return
        self.after = t + EVERY
        self.expire(t)
        free = OPEN - sum(json.loads(p["body"])["by"] == "ezyopn" for p in self.store.rows("SELECT body FROM proposals WHERE kind='ban' AND state='in attesa'"))
        for net, reason in self.look(t)[:max(0, free)]: self.add(net, reason, "ezyopn", t)

    def expire(self, t):
        self.store.write("UPDATE proposals SET state='scaduta' WHERE kind='ban' AND state='in attesa' AND ts<?", (t - WAIT * DAY,))
        for p in self.store.rows("SELECT id, body FROM proposals WHERE kind='ban' AND state='in attesa'"):  # bloccata nel frattempo a mano
            if self.covered(json.loads(p["body"])["ip"], [x["ip"] for x in self.svc.protect.settings()["blocked"]]): self.store.write("UPDATE proposals SET state='approvata' WHERE id=?", (p["id"],))

    def add(self, ip, reason, by, t=None):
        said = ("Blocca la rete " if "/" in ip else "Blocca l'indirizzo ") + ip
        self.store.write("INSERT INTO proposals(ts,kind,body,sentence,reason,state) VALUES(?,'ban',?,?,?,'in attesa')", (t or time.time(), json.dumps({"ip": ip, "by": by}), said, reason))
        self.svc.notify.push("proposal", "Una difesa da rivedere", said, "review")
        return said

    def propose(self, raw, reason):
        """Da Claude. Gli stessi controlli del blocco a mano, e niente servizi usati da tutti."""
        t, raw = time.time(), str(raw).strip()
        ip = area(raw) if "/" in raw else outside(raw)
        if not ip: raise RuleError("Si possono proporre solo indirizzi di Internet, o reti da /20 in giù (/32 per IPv6), esclusi i DNS pubblici più usati.")
        if "/" in ip and self.svc.protect.home(ip): raise RuleError("Questa rete contiene indirizzi di casa tua: non si può bloccare.")
        if name := self.svc.known.within(ip) if "/" in ip else self.svc.known.service(ip): raise RuleError(f"Lì ci sono indirizzi di {name}, un servizio usato da moltissimi: può bloccarli solo la persona, a mano.")
        if self.covered(ip, [x["ip"] for x in self.svc.protect.settings()["blocked"]]): raise RuleError("È già bloccato.")
        self.expire(t)
        if any(json.loads(p["body"])["ip"] == ip for p in self.store.rows("SELECT body FROM proposals WHERE kind='ban' AND state='in attesa'")): raise RuleError("Questa proposta è già in attesa.")
        if self.pending() >= 20: raise RuleError("Ci sono già troppe proposte in attesa: la persona deve prima decidere.")
        used = "/" in ip and self.used(ip, t)
        return self.add(ip, reason + ("\nAttenzione: un dispositivo di casa ha usato questa rete negli ultimi 7 giorni." if used else ""), "claude")

    def pending(self): return self.store.one("SELECT COUNT(*) n FROM proposals WHERE kind='ban' AND state='in attesa' AND ts>?", (time.time() - WAIT * DAY,))["n"]
    def old(self): return [x for x in self.svc.protect.settings()["blocked"] if time.time() - x["ts"] > OLD * DAY]
    def count(self): return self.pending() + len(self.old())

    def view(self):
        self.svc.proposals(None)
        rows = [{**{k: p[k] for k in ("id", "ts", "sentence", "reason", "state")}, "by": json.loads(p["body"])["by"]} for p in self.store.rows("SELECT * FROM proposals WHERE kind='ban' ORDER BY id DESC LIMIT 50")]
        return {"open": [p for p in rows if p["state"] == "in attesa"], "done": [p for p in rows if p["state"] != "in attesa"][:20], "old": self.old(), "rules": cleanup(self.store, self.svc.world()), "trap": bool(self.svc.trap)}

    def keep(self, b):
        """Un blocco vecchio confermato: se ne riparla fra tre mesi."""
        s, ip = self.svc.protect.settings(), str(b["keep"])
        if not any(x["ip"] == ip for x in s["blocked"]): raise KeyError("keep")
        self.svc.house.change(protect={**s, "blocked": [{**x, "ts": time.time()} if x["ip"] == ip else x for x in s["blocked"]]})
        self.svc.audit("Blocco confermato: " + ip, "app")
        return self.view()
