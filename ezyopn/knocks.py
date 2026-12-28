"""Chi bussa da Internet e trova chiuso: i tentativi fermati dal firewall, catalogati per quello che cercavano. Non serve il plugin della trappola."""
import time
from .traffic import outside

KEEP, HOURS, ROWS = 7 * 24, {"day": 24, "week": 168}, 6000  # righe al massimo per ogni ora
WIDE, STUBBORN, REPEAT = 5, 100, 6
LEVELS = {"watch": "Da guardare", "high": "Interessante", "maybe": "Possibile", "noise": "Rumore", "calm": "Forse innocuo"}
# chiave: (livello, nome, cosa cercano, porte)
WANTED = {
    "ai": ("high", "Servizi AI", "Cercano modelli AI e server MCP lasciati aperti, da usare a spese di altri", (11434, 4000, 1234, 7860, 8188, 6274, 6277, 18789)),
    "windows": ("high", "Gestione di Windows", "Cercano server Windows da comandare a distanza: aggiornamenti WSUS e WinRM", (8530, 8531, 5985, 5986)),
    "infra": ("high", "Macchine virtuali e container", "Cercano pannelli di Proxmox, Docker e Kubernetes: chi entra comanda tutto", (8006, 2375, 2376, 6443, 10250)),
    "remote": ("maybe", "Desktop e accesso remoto", "Provano a entrare con password rubate o deboli", (22, 2222, 3389, 5900, 5901, 5938)),
    "files": ("maybe", "Condivisione di file", "Cercano cartelle condivise e FTP, la strada di molti ransomware", (21, 135, 139, 445, 873, 2049)),
    "data": ("maybe", "Database", "Cercano archivi lasciati aperti", (1433, 1521, 3306, 5432, 6379, 9200, 11211, 27017)),
    "things": ("maybe", "Telecamere, router e oggetti smart", "Cercano apparecchi da arruolare in una botnet", (23, 2323, 554, 5555, 7547, 8291, 8554, 1883, 34567, 37215, 37777, 52869)),
    "voice": ("maybe", "Centralini telefonici", "Cercano centralini con cui telefonare a spese di altri", (5060, 5061)),
    "web": ("maybe", "Siti e pannelli web", "Cercano pagine di accesso e siti con falle note", (80, 443, 81, 3000, 5000, 5001, 8000, 8080, 8081, 8088, 8443, 8888, 9000, 9090, 9443, 10000)),
}
OTHER = {
    "trap": ("watch", "Già visti nella trappola", "Lo stesso indirizzo ha provato qualcosa anche nella trappola"),
    "listed": ("watch", "Segnalati per attacchi con AI", "Il loro indirizzo è nell'elenco pubblico degli attacchi guidati da AI"),
    "sweep": ("noise", "Scansioni a tappeto", "Provano molte porte a caso su tutta Internet. Non cercano te"),
    "odd": ("noise", "Porte qualsiasi", "Pochi colpi su porte che nessun servizio comune usa"),
    "share": ("calm", "Insistono su una porta insolita", "Ripetono sempre la stessa porta, che nessun servizio comune usa. Di solito è scambio di file, come BitTorrent, usato in casa o da chi aveva prima il tuo indirizzo"),
}
WHERE = {p: k for k, (*_, ports) in WANTED.items() for p in ports}
ORDER = list(LEVELS)


def counts(e):
    """Vero se e' qualcuno che bussa, e non la coda di un collegamento aperto da casa."""
    return outside(e["src"]) and "dport" in e and not (e["proto"] == "udp" and e.get("sport") in (53, 123, 443, 853))


def sort_one(ports, seen, listed):
    """ports: {porta: volte} di un solo indirizzo. Decide una categoria sola: la piu' importante che i numeri sostengono."""
    if seen: return "trap"
    if listed: return "listed"
    known = {p: n for p, n in ports.items() if p in WHERE}
    if len(ports) >= WIDE and len(known) * 2 < len(ports): return "sweep"  # chi prova tutto trova anche le porte famose
    if known: return min((WHERE[p] for p in known), key=lambda k: (ORDER.index(WANTED[k][0]), -sum(n for p, n in known.items() if WHERE[p] == k)))
    return "share" if min(ports) >= 1024 and len(ports) <= 2 and max(ports.values()) >= REPEAT else "odd"


class Knocks:
    def __init__(self, svc): self.svc, self.store, self.hour, self.seen = svc, svc.store, 0, set()

    def add(self, items):
        """items: [(indirizzo, porta)]"""
        hour, by = int(time.time() // 3600), {}
        with self.store.lock, self.store.db:
            if hour != self.hour:
                self.hour = hour
                self.seen = {(r[0], r[1]) for r in self.store.db.execute("SELECT ip, port FROM knocks WHERE hour=?", (hour,))}
                self.store.db.execute("DELETE FROM knocks WHERE hour<?", (hour - KEEP,))
            for k in items:
                if k not in self.seen and len(self.seen) >= ROWS: k = ("", 0)  # sotto un attacco si continua a contare, senza riempire il disco
                self.seen.add(k); by[k] = by.get(k, 0) + 1
            self.store.db.executemany("INSERT INTO knocks VALUES(?,?,?,?) ON CONFLICT DO UPDATE SET n=n+excluded.n", [(hour, ip, port, n) for (ip, port), n in by.items()])

    def view(self, q=None):
        span = "week" if (q or {}).get("range") == "week" else "day"
        first, by, last, rest = int(time.time() // 3600) - HOURS[span] + 1, {}, {}, 0
        for r in self.store.rows("SELECT ip, port, SUM(n) n, MAX(hour) h FROM knocks WHERE hour>=? GROUP BY ip, port", (first,)):
            if not r["ip"]: rest += r["n"]; continue
            by.setdefault(r["ip"], {})[r["port"]] = r["n"]
            last[r["ip"]] = max(last.get(r["ip"], 0), r["h"])
        inside = {r["ip"]: r["id"] for r in self.store.rows("SELECT ip, id FROM trap WHERE inside=0 AND verdict<>'touch' AND last>? ORDER BY last", (first * 3600,))}
        names = (self.store.meta("trap_signs") or {}).get("ips") or {}
        groups = {}
        for ip, ports in by.items(): groups.setdefault(sort_one(ports, ip in inside, ip in names), []).append(ip)
        trap = self.svc.trap
        shown = {d["port"] for d in trap.view()["open"]} if trap else set()
        out = []
        for k, ips in groups.items():
            level, name, about = (WANTED.get(k) or OTHER[k])[:3]
            ports = {}
            for ip in ips:
                for p, n in by[ip].items(): ports[p] = ports.get(p, 0) + n
            top = sorted(ips, key=lambda ip: -sum(by[ip].values()))[:8]
            n = sum(ports.values())
            out.append({"key": k, "level": level, "word": LEVELS[level], "name": name, "about": about, "n": n, "ips": len(ips),
                        "ports": sorted((p for p in ports if k not in WANTED or WHERE.get(p) == k), key=lambda p: -ports[p])[:6], "wide": len(ports),
                        "stubborn": sum(sum(by[ip].values()) >= STUBBORN for ip in ips) if k in WANTED else 0,
                        "can": sorted(p for p in ports if WHERE.get(p) == k and p in self.offer() and p not in shown) if trap else [],
                        "top": [{"ip": ip, "cc": self.svc.globe.find(ip), "n": sum(by[ip].values()), "ports": sorted(by[ip], key=lambda p: -by[ip][p])[:5], "wide": len(by[ip]), "last": last[ip] * 3600, "visit": inside.get(ip), "sign": names.get(ip, "")} for ip in top]})
        out.sort(key=lambda g: (ORDER.index(g["level"]), -g["ips"]))
        return {"range": span, "n": sum(g["n"] for g in out) + rest, "ips": len(by), "rest": rest, "groups": out}

    @staticmethod
    def offer():
        from .trap import OFFER
        return OFFER
