"""Filtri DNS per categoria, con gli elenchi di Unbound in OPNsense. Tocca solo quelli creati da EzyOpn."""
import json, logging, re, threading, time
from . import ready
from .opnsense import OpnError
from .rules import RuleError
from .sites import domain

log = logging.getLogger("dns")
GAMES = ["roblox.com", "rbxcdn.com", "epicgames.com", "fortnite.com", "unrealengine.com", "minecraft.net", "mojang.com", "minecraftservices.com", "steampowered.com", "steamcontent.com",
         "steamcommunity.com", "supercell.com", "brawlstars.com", "clashofclans.com", "clashroyaleapp.com", "riotgames.com", "leagueoflegends.com", "playvalorant.com", "ea.com", "origin.com",
         "ubisoft.com", "ubi.com", "battle.net", "blizzard.com", "playstation.com", "playstation.net", "xboxlive.com", "nintendo.net", "nintendo.com", "rockstargames.com", "gog.com", "miniclip.com"]
VIDEO = ["youtube.com", "youtu.be", "youtube-nocookie.com", "googlevideo.com", "ytimg.com", "youtubei.googleapis.com", "netflix.com", "nflxvideo.net", "nflximg.net", "primevideo.com", "aiv-cdn.net",
         "disneyplus.com", "disney-plus.net", "dssott.com", "bamgrid.com", "twitch.tv", "ttvnw.net", "raiplay.it", "nowtv.it", "dazn.com"]
# chiave: (nome, spiegazione, elenchi di OPNsense, domini nostri)
CATEGORIES = {
    "ads": ("Pubblicità", "Annunci e tracciamento", ["oisd0"], []),
    "threats": ("Siti pericolosi", "Truffe, phishing e malware", ["hgz009", "hgz013"], []),
    "social": ("Social", "Instagram, TikTok, Facebook e simili", ["hgz022"], []),
    "games": ("Giochi", "I servizi più diffusi, elenco di EzyOpn", [], GAMES),
    "video": ("Video", "YouTube, Netflix e altri, elenco di EzyOpn", [], VIDEO),
    "adult": ("Adulti", "Siti per adulti", ["oisd2"], []),
    "gambling": ("Scommesse", "Gioco d'azzardo", ["hgz021"], []),
    "piracy": ("Pirateria", "Streaming, download e torrent illegali", ["hgz018"], []),
    "new": ("Siti appena nati", "Registrati negli ultimi sette giorni e dal nome casuale, tipici dei malware. Sono 600.000: bloccarli occupa memoria in OPNsense", [], []),
    "relay": ("Private Relay di Apple", "Nasconde i siti visitati con Safari. I filtri non lo vedono", [], ["mask.icloud.com", "mask-h2.icloud.com", "mask-api.icloud.com"]),
    "tor": ("Rete Tor", "Indirizzi della rete anonima, fermati dal firewall", [], []),
    "bypass": ("Aggiramento", "DNS cifrati, VPN e proxy usati per evitare i filtri", ["hgz014"], []),
}

WEB = {"new": "https://raw.githubusercontent.com/hagezi/nrd/main/domains/dga7.txt"}  # pronti, ma non tra quelli di OPNsense


def categories(lists):
    """Le categorie pronte e gli elenchi aggiunti da te: nome, spiegazione, elenchi di OPNsense, domini, indirizzo."""
    return {**{k: (*v, WEB.get(k)) for k, v in CATEGORIES.items()}, **{x["id"]: (x["name"], ready.about(x["id"]) or "Elenco tuo", [], x.get("domains") or [], x.get("url")) for x in lists}}


class Filters(threading.Thread):
    """Lavora per conto suo: scaricare gli elenchi puo' richiedere minuti, e pausa e blocco non devono aspettare."""
    def __init__(self, fw, store, home, control, audit, stop):
        super().__init__(daemon=True, name="dns")
        self.fw, self.store, self.home, self.control, self.audit, self.stop = fw, store, home, control, audit, stop
        self.wake, self.busy, self.error, self.lock = threading.Event(), False, None, threading.Lock()
        self.whole = lambda k: []  # i siti di un elenco corto, da dare per nome

    def wanted(self):
        """Un elenco per la casa e uno per ogni gruppo, con gli indirizzi attuali dei suoi dispositivi."""
        s, out = self.home.settings(), {}
        C = categories(s["lists"])
        f, d = {"all": [], **s["filters"]}, s["domains"]
        free = ",".join(rf"(.*\.)?{re.escape(x)}$" for x in d["allow"])  # OPNsense confronta dall'inizio del nome
        ip = {d["mac"]: d["ip"] for d in self.store.rows("SELECT mac, ip FROM devices")}
        groups = {str(g["id"]): g for g in self.home.groups()}
        only = {k for k, m in self.store.meta("lists", {}).items() if m.get("ip") and not m.get("n")}  # solo indirizzi: li ferma il firewall
        def put(scope, cats, mine, nets, about):
            x = {"type": ",".join(x for c in cats for x in C[c][2]), "lists": ",".join(C[c][4] for c in cats if C[c][4] and c not in only and c not in ready.WHOLE and "%" not in C[c][4]), "wildcards": ",".join(dict.fromkeys([x for c in cats for x in C[c][3] + (self.whole(c) if c in ready.WHOLE else [])] + mine))}
            if any(x.values()): out[scope] = {"enabled": "1", **x, "allowlists": free, "source_nets": ",".join(nets), "description": "EzyOpn: " + about}
        for scope, cats in f.items():
            cats = [c for c in C if c in cats]
            mine = d["block"] if scope == "all" else []
            if not (cats or mine) or (scope != "all" and scope not in groups): continue
            nets = [] if scope == "all" else sorted({ip[m] for m in groups[scope]["macs"] if ip.get(m) and ":" not in ip[m]})
            if scope != "all" and not nets: continue  # vuoto vorrebbe dire "tutti"
            put(scope, cats, mine, nets, "tutta la casa" if scope == "all" else groups[scope]["name"])
        # le regole su un elenco: accese e spente dagli orari, valgono solo per chi e' stato scelto
        for r in self.store.rows("SELECT id, spec FROM rules WHERE applied=1"):
            x = json.loads(r["spec"])
            if x["what"]["type"] != "list" or x["what"]["list"] not in C: continue
            who = x["who"]
            if who["type"] == "devices": macs = who["macs"]
            else: macs = [d["mac"] for d in self.store.rows("SELECT mac FROM devices WHERE interface=?", (self.control.nets().get(who["net"], ""),))]
            nets = sorted({ip[m] for m in macs if ip.get(m) and ":" not in ip[m]})
            if nets: put(f"r{r['id']}", [x["what"]["list"]], [], nets, f"regola {r['id']}")
        return out

    def _id(self, scope): return self.control._id("dns:" + scope)

    def apply(self, want=None):
        with self.lock:
            want, made = self.wanted() if want is None else want, self.store.meta("dns_made", {})
            if want == made: return False
            self.busy = True
            try:
                for s in want.keys() | made.keys():
                    if want.get(s) == made.get(s): continue
                    self.store.set_meta("dns_made", {**self.store.meta("dns_made", {}), s: "?"})  # se si interrompe, si riprende da qui
                    if s in want: self.fw.save(f"/api/unbound/settings/set_dnsbl/{self._id(s)}", {"blocklist": want[s]})
                    else: self.fw.save(f"/api/unbound/settings/del_dnsbl/{self._id(s)}", {}, ok=("deleted", "not found"))
                got = str(self.fw.save("/api/unbound/service/dnsbl", {}, ok=None, timeout=300).get("status", "")).strip()
                if got != "OK": raise OpnError(f"Unbound non ha caricato i filtri ({got[:100] or 'nessuna risposta'})")
                self.store.set_meta("dns_made", want)
                return True
            finally: self.busy = False

    def save(self, b):
        C = categories(self.home.settings()["lists"])
        scope, cats = str(b["scope"]), [c for c in C if c in b["on"]]
        if scope != "all": self.home.group(int(scope))
        self.home.change(filters={**self.home.settings()["filters"], scope: cats})
        g = "tutta la casa" if scope == "all" else self.home.group(int(scope))["name"]
        self.audit(f"Filtri per {g}: " + (", ".join(C[c][0] for c in cats) or "nessuno"), "app")
        self.busy = True
        self.wake.set()
        return self.view()

    def chosen(self): return self.home.settings()["domains"]

    def choose(self, b):
        """Un sito scelto a mano: sempre bloccato, sempre consentito, o come decidono i filtri."""
        what, d = b.get("what"), self.chosen()
        if what not in ("block", "allow", None): raise RuleError("Scelta non valida.")
        x = domain(b["domain"]) if what else str(b["domain"])
        d = {k: [y for y in v if y != x] + ([x] if k == what else []) for k, v in d.items()}
        if max(map(len, d.values())) > 300: raise RuleError("Al massimo 300 siti per elenco.")
        self.home.change(domains=d)
        self.audit({"block": "Sito bloccato: ", "allow": "Sito consentito: ", None: "Sito non più scelto a mano: "}[what] + x, "app")
        self.busy = True
        self.wake.set()
        return {"ok": True}

    def view(self):
        s = self.home.settings()
        f = s["filters"]
        return {"categories": [{"key": k, "name": v[0], "about": v[1]} for k, v in categories(s["lists"]).items()], "busy": self.busy, "error": self.error, "chosen": self.chosen(),
                "scopes": [{"scope": "all", "name": "Tutta la casa", "on": f.get("all", [])}] + [{"scope": str(g["id"]), "name": g["name"], "on": f.get(str(g["id"]), [])} for g in self.home.groups()]}

    def run(self):
        wait = 30
        while not self.stop.is_set():
            if self.control.ready:
                try:
                    if self.apply(): log.info("filtri DNS aggiornati")
                    self.error, wait = None, 30
                except Exception as e:
                    if str(e) != self.error: log.warning("filtri DNS: %s", e)
                    self.error, wait = str(e), 60
                self.busy = False
            self.wake.wait(wait)
            self.wake.clear()
