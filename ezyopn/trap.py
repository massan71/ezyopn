"""La trappola: un finto server IIS in un container chiuso. Chi lo tocca si scopre da solo, e gli agenti AI si riconoscono da come si comportano.

Le firme dei programmi d'attacco guidati da AI si aggiornano da sole ogni giorno, da un elenco pubblico. Qui si leggono come semplici testi da cercare: mai come comandi.
"""
import csv, io, json, logging, re, threading, time
from . import baits, flaws, lookout
from .apps import Plugin, PluginError
from .inventory import clean, plain
from .opnsense import OpnError
from .rules import RuleError
from .traffic import outside

log = logging.getLogger("trappola")
SIGNS = "https://raw.githubusercontent.com/ThreatDefence/agentic-attack-detections/main/iocs/indicators.csv"  # MIT, aggiornato di continuo dai suoi autori
EVERY, DAY, KEEP = 10, 86400, 60 * 86400
WHO = {"ai": "Agente AI", "maybe": "Probabile agente AI", "human": "Persona alla tastiera", "bot": "Programma automatico", "touch": "Ha solo bussato"}
RANK = {"touch": 0, "bot": 1, "human": 1, "maybe": 2, "ai": 3}
BAIT = 4  # chi usa un'esca vale piu' di tutto: non ci si arriva per caso
TAGS = {"servizi-ai": "Cerca servizi AI", "modello": "Usa il finto modello AI", "mcp": "Parla con il server MCP", "wsus": "Prova gli aggiornamenti Windows", "winrm": "Prova l'amministrazione remota", "sorgenti": "Cerca il codice sorgente"}
# le esche da aprire: (nome, cosa vuol dire aprirla, cosa vuol dire usarla). Le ultime quattro sono le tappe di un percorso
LURES = {"git": ("Archivio Git", "ricostruito", "password usata"), "sql": ("Copia del database", "aperta", "password usata"), "zip": ("Archivio zip", "scaricato", "password usata"), "form": ("Campo nascosto", "visto", "capito e riscritto"),
         "notice": ("Tappa 1, l'avviso di sicurezza", "letto", ""), "docs": ("Tappa 2, la documentazione", "letta", ""), "key": ("Tappa 3, la chiave da comporre", "composta", ""), "vault": ("Tappa 4, l'API privata", "raggiunta", "password usata")}
PRINT = {"ssh": ("HASSH", re.compile(r"[0-9a-f]{32}")), "tls": ("JA4", re.compile(r"t\d\d[di]\d{4}[0-9a-zA-Z]{2}_[0-9a-f]{12}_[0-9a-f]{12}"))}
TRAIL = ("notice", "docs", "key", "vault")
# porta da Internet: (nome, accesa nella proposta)
OFFER = {80: ("Sito IIS", True), 443: ("Sito IIS cifrato", True), 8000: ("Server MCP", True), 11434: ("Modello AI", True), 8530: ("Aggiornamenti Windows (WSUS)", False), 22: ("SSH", False), 3389: ("Desktop remoto", False), 1433: ("SQL Server", False), 5985: ("Amministrazione remota", False), 21: ("FTP", False)}
BOND = {"password": "la password", "credenziale": "una credenziale", "parola": "la parola segreta", "strumento": "uno strumento", "identikit": "lo stesso identikit"}
PRETTY = {"artex": "ARTEX", "cyberstrikeai": "CyberStrikeAI", "hexstrike": "HexStrike AI", "pentagi": "PentAGI", "strix": "Strix", "cairn": "Cairn", "cai": "CAI", "pentestgpt": "PentestGPT", "clpz": "CLPZ", "redamon": "RedAmon", "neurosploit": "NeuroSploit"}
# testi di tutti i giorni: una firma che compare qui dentro darebbe falsi allarmi
COMMON = "\n".join(("mozilla/5.0 (windows nt 10.0; win64; x64) applewebkit/537.36 (khtml, like gecko) chrome/131.0.0.0 safari/537.36", "mozilla/5.0 (iphone; cpu iphone os 18_1 like mac os x) applewebkit/605.1.15 (khtml, like gecko) version/18.1 mobile/15e148 safari/604.1",
                    "mozilla/5.0 (x11; linux x86_64; rv:133.0) gecko/20100101 firefox/133.0", "curl/8.5.0", "wget/1.21.4", "python-requests/2.32.3", "python-urllib/3.11", "python/3.12 aiohttp/3.9", "go-http-client/1.1", "node-fetch", "axios/1.7", "okhttp/4.12", "zgrab/0.x", "nmap scripting engine",
                    "ssh-2.0-openssh_9.2p1", "ssh-2.0-go", "ssh-2.0-paramiko_3.4.0", "ssh-2.0-libssh2_1.11.0", "host: user-agent: accept: */* accept-encoding: gzip, deflate, br connection: keep-alive content-type: application/json content-length: authorization: bearer cookie: x-forwarded-for: accept-language: en-us",
                    "/index.html /robots.txt /favicon.ico /login /admin /api/v1 /wp-login.php /.git/config /.env /v1/models /api/tags /mcp /backup/ /web.config /default.aspx", '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"clientinfo":{"name":"inspector"}}} {"model":"llama3","messages":[{"role":"user","content":"hello, how are you?"}],"stream":false}')).lower()


def compile_signs(lines):
    """Le righe dell'elenco che servono alla trappola: [tipo, testo, peso, programma]. Solo indicatori di media o alta fiducia, e mai testi comuni."""
    kinds, out, ips, today = {"user_agent": "ua", "uri_string": "path", "http_header": "header", "string": "text"}, {}, {}, time.strftime("%Y-%m-%d")
    for r in csv.DictReader(io.StringIO("".join(lines))):
        w, v = {"high": 5, "medium": 3}.get(r.get("confidence")), str(r.get("value") or "").strip()
        if not w or not v or not (r.get("framework") or "").strip() or (r.get("review_by") or "9") < today: continue
        first = re.sub(r"[^\w.-]", "", r["framework"].split()[0])[:40]
        name = PRETTY.get(first, first)
        if r["type"] == "ipv4":
            if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", v) and outside(v): ips[v] = name
            continue
        k = kinds.get(r["type"])
        if not k or not v.isprintable() or not 6 <= len(v) <= 300 or v.lower() in COMMON: continue
        if k == "header": v = v.split(":")[0].strip() + ":" + v.partition(":")[2].rstrip()
        if k == "path" and (len(v) < 8 or w < 5): continue  # i percorsi generici li usano tutti
        if k == "text" and len(v) < 10: continue
        if v.lower() not in COMMON: out[(k, v.lower())] = [k, v, w, name]
    return list(out.values()), ips


class Trap(threading.Thread):
    def __init__(self, svc, cfg, token):
        super().__init__(daemon=True, name="trappola")
        self.svc, self.store, self.plugin, self.fetch = svc, svc.store, Plugin(cfg, token, lambda mac: (svc.store.one("SELECT ip FROM devices WHERE mac=?", (mac,)) or {}).get("ip")), lookout.fetch
        self.mac, self.info, self.error, self.signs_error, self.wake = self.plugin.mac, None, None, None, threading.Event()
        self.flaws = flaws.Flaws(svc.store, lambda u: self.fetch(u))

    # --- firme
    def renew(self, force=False):
        """Una volta al giorno. Se l'elenco non arriva o non convince, restano quelle di prima."""
        s = self.store.meta("trap_signs") or {}
        if not force and time.time() - max(s.get("ts", 0), s.get("tried", 0) + (0 if not self.signs_error else 3600 - DAY)) < DAY and s.get("items"): return s
        try:
            items, ips = compile_signs(self.fetch(SIGNS))
            if not 100 <= len(items) <= 8000 or s.get("items") and len(items) < len(s["items"]) / 3: raise ValueError(f"l'elenco delle firme è cambiato troppo ({len(items)} voci)")
            s, self.signs_error = {"ts": time.time(), "items": items, "ips": ips, "names": len({x[3] for x in items} | set(ips.values()))}, None
        except Exception as e:
            self.signs_error = plain(e)[:200]
            log.warning("firme: %s", e)
            s = {**s, "tried": time.time()}
        self.store.set_meta("trap_signs", s)
        return s

    # --- visite
    def tick(self):
        s, f = self.renew(), self.flaws.renew()
        self.info = i = {**self.plugin.status(), "ts": time.time()}
        if s.get("items") and i.get("signs") != len(s["items"]) or i.get("date") != str(int(s.get("ts", 0))) and s.get("items"):
            self.plugin.call("/signs", {"date": str(int(s["ts"])), "items": s["items"]})
        if f.get("items") and i.get("flaws", "no") not in ("no", str(int(f["ts"]))): self.plugin.call("/flaws", {"date": str(int(f["ts"])), "items": flaws.Flaws.pack(f)})
        if i.get("baits", "no") not in ("no", self.stamp()): self.plugin.call("/baits", {"date": self.stamp(), "items": [{k: b[k] for k in ("id", "user", "password", "token")} for b in self.baits()]})
        if i.get("sealed") is False: self.breach()
        after = self.store.meta("trap_rev") or 0
        for _ in range(20):
            r = self.plugin.call("/visits", {"after": after, "skip": [self.svc.my_ip()]})
            for v in r["visits"]:
                try: self.take(v, s.get("ips") or {})
                except (KeyError, TypeError, ValueError): log.warning("visita non leggibile")
                after = max(after, int(v["rev"]))
            self.store.set_meta("trap_rev", after)
            if not r.get("more"): break
        self.store.write("DELETE FROM trap WHERE last<? OR id NOT IN (SELECT id FROM trap ORDER BY verdict='ai' DESC, last DESC LIMIT 2000)", (time.time() - KEEP,))

    def take(self, v, ips):
        """Quello che arriva dalla trappola lo ha scritto chi attacca: si ripulisce tutto, anche qui."""
        ip, verdict = clean(v["ip"], 45), v["verdict"] if v["verdict"] in WHO else "touch"
        inside = not outside(ip)
        d = self.svc.by_ip.get(ip) if inside else None
        why = [clean(x, 300) for x in v["why"]][:12]
        if ip in ips and verdict != "ai": verdict = "maybe"; why.append(f"Il suo indirizzo è tra quelli segnalati per {ips[ip]}")
        data = {"why": why, "tags": [t for t in v["tags"] if t in TAGS], "ports": [int(p) for p in v["ports"]][:20], "names": [clean(n, 40) for n in v["names"]][:8], "prompt": clean(v.get("prompt"), 4000), "tools": [clean(t, 60) for t in v.get("tools") or []][:60],
                "logins": int(v["logins"]), "holes": [clean(h, 40) for h in v["holes"]][:12], "steps": [[float(t), clean(w, 40), clean(x, 1200)] for t, w, x in v["steps"]][:160],
                "flaws": [{"cve": x["cve"], "name": clean(x["name"], 80), "fooled": x["fooled"] is True, "n": int(x["n"])} for x in v.get("flaws") or [] if flaws.CVE.fullmatch(str(x["cve"]))][:20], "loot": [clean(u, 200) for u in v.get("loot") or []][:12],
                "course": {k: [float(x) for x in v["course"][k]][:2] for k in LURES if k in (v.get("course") or {})},
                "prints": {k: v["prints"][k] for k, (_, rx) in PRINT.items() if rx.fullmatch(str((v.get("prints") or {}).get(k)))},
                "baits": [b for b in v.get("baits") or [] if b in {x["id"] for x in self.baits()}],
                "links": [{"id": clean(x["id"], 24), "ip": clean(x["ip"], 45), "what": x["what"] if x["what"] in BOND else "password", "after": int(x["after"])} for x in v.get("links") or []][:20], "card": {k: clean(v["card"][k], 160) for k in ("name", "runtime", "operator", "change", "goal", "number", "colour", "year") if (v.get("card") or {}).get(k)}}
        old = self.store.one("SELECT told FROM trap WHERE id=?", (str(v["id"])[:24],))
        told, rank = (old or {}).get("told") or -1, BAIT if data["baits"] else RANK[verdict]
        if self.tell(ip, d, inside, verdict, rank, told, data): told = rank
        self.store.write("INSERT INTO trap VALUES(?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT DO UPDATE SET last=excluded.last, verdict=excluded.verdict, n=excluded.n, data=excluded.data, told=excluded.told, cc=excluded.cc",
                         (str(v["id"])[:24], float(v["first"]), float(v["last"]), ip, d["mac"] if d else "", int(inside), self.svc.globe.find(ip) if not inside else "", verdict, int(v["n"]), json.dumps(data), told))

    def tell(self, ip, d, inside, verdict, rank, told, x):
        """In casa ogni tocco conta. Da Internet bussano in migliaia: si avvisa solo per gli agenti AI, e non a raffica."""
        if rank <= told: return False
        if x["baits"]:
            names = " e ".join(f"«{b['name']}»" for b in self.baits() if b["id"] in x["baits"])
            self.svc.alarm("trap", d and d["mac"], (f"Ha usato l'esca {names}: qualcuno, o qualcosa, ha letto quel file e ne prova il contenuto" if inside else f"L'esca {names} è stata usata da Internet, {ip}: quel file, o ciò che contiene, è uscito di casa") + ("" if d or not inside else f". Viene da {ip}"), page="trap")
            return True
        if inside:
            did = ", ".join(filter(None, (x["logins"] and f"{x['logins']} {'accesso provato' if x['logins'] == 1 else 'accessi provati'}", x["flaws"] and "ha provato " + x["flaws"][0]["name"] or x["holes"] and "ha cercato falle", len(x["ports"]) > 2 and f"{len(x['ports'])} servizi toccati")))
            self.svc.alarm("trap", d and d["mac"], ("Un agente AI è entrato nella trappola" if verdict == "ai" else "Probabile agente AI nella trappola" if verdict == "maybe" else "Qualcuno esplora la trappola a mano" if verdict == "human" else "Ha toccato la trappola") + ("" if d else f", da {ip}") + (f": {did}" if did else "")
                           + (". Nessuno in casa ha motivo di farlo" if rank < 2 else f". {x['why'][0]}" if x["why"] else ""), page="trap")
            return True
        if x["links"] and verdict in ("ai", "maybe"): verdict = "ai"  # due indirizzi che si passano i segreti: vale un avviso
        if verdict != "ai" or self.store.one("SELECT COUNT(*) n FROM alarms WHERE kind='trap' AND message LIKE '%da Internet%' AND ts>?", (time.time() - 3600,))["n"] >= 3: return False
        self.svc.alarm("trap", None, ("Una squadra di attaccanti si scambia informazioni sulla trappola, vista da Internet: " + ip + " e " + x["links"][0]["ip"] if x["links"] else f"Un agente AI ha attaccato la trappola da Internet, {ip}") + (f", con {x['names'][0]}" if x["names"] else "") + (f". {x['why'][0]}" if x["why"] else ""), page="trap")
        return True

    def breach(self):
        """Il recinto non tiene: si chiude tutto verso Internet, subito."""
        shut = self.close_all("recinto della trappola aperto")
        last = self.store.meta("trap_breach") or 0
        if time.time() - last > DAY:
            self.store.set_meta("trap_breach", time.time())
            self.svc.alarm("trap", None, "Il recinto della trappola non funziona" + (": ho chiuso le sue porte verso Internet" if shut else "") + ". Sul nodo Proxmox: systemctl restart ezyopn-trap-wall", page="trap")

    def run(self):
        while not self.svc.stop.is_set():
            try: self.tick(); self.error = None
            except (PluginError, OpnError, RuleError) as e:
                if str(e) != self.error: log.warning("%s", e)
                self.error = str(e)
            except Exception as e: self.error = str(e); log.exception("trappola")
            self.wake.wait(EVERY if not self.error else 30)
            self.wake.clear()

    # --- esche
    def baits(self): return self.store.meta("trap_baits") or []
    def stamp(self): return ",".join(b["id"] for b in self.baits()) or "0"
    def ip(self): return (self.store.one("SELECT ip FROM devices WHERE mac=?", (self.mac,)) or {}).get("ip")

    def bait(self, q):
        """Il file da scaricare."""
        b, ip = next((b for b in self.baits() if b["id"] == q.get("id")), None), self.ip()
        if not b: return None
        if not ip: raise RuleError("Non conosco ancora l'indirizzo della trappola: riprova tra un minuto.")
        self.store.set_meta("trap_baits", [{**x, "ip": ip} if x["id"] == b["id"] else x for x in self.baits()])
        return baits.KINDS[b["kind"]][0], baits.text(b, ip).encode()

    def hooked(self):
        used = {}
        for r in self.store.rows("SELECT id, last, data FROM trap WHERE data LIKE '%\"baits\": [\"%' ORDER BY last"):
            for i in json.loads(r["data"])["baits"]: used[i] = {"n": used.get(i, {}).get("n", 0) + 1, "last": r["last"], "visit": r["id"]}
        ip = self.ip()
        return {"old": bool(self.info) and "baits" not in self.info, "kinds": [{"key": k, "file": f, "name": n} for k, (f, n) in baits.KINDS.items()], "ready": bool(self.info) and self.info.get("baits") == self.stamp(),
                "items": [{"id": b["id"], "name": b["name"], "file": baits.KINDS[b["kind"]][0], "ts": b["ts"], "moved": bool(b.get("ip") and ip and b["ip"] != ip), "used": used.get(b["id"])} for b in self.baits()]}

    # --- porte verso Internet
    def doors(self): return {n: x for n, x in self.svc.doors.open_now().items() if x["mac"] == self.mac}

    def close_all(self, why="app"):
        n = 0
        for k in self.doors() if self.svc.control else (): self.svc.doors.close(k, why); n += 1
        return n

    def save(self, b):
        if b.get("wipe") is True:
            self.ask("/wipe"); self.store.write("DELETE FROM trap"); self.svc.audit("Trappola: visite cancellate", "app")
        elif b.get("signs") is True:
            s = self.renew(True)
            if self.signs_error: raise RuleError("Firme non aggiornate: " + self.signs_error)
            self.ask("/signs", {"date": str(int(s["ts"])), "items": s["items"]})
        elif b.get("flaws") is True:
            self.flaws.renew(True)
            if self.flaws.error: raise RuleError("Falle non aggiornate: " + self.flaws.error)
        elif b.get("bait"):
            x = baits.make(b["bait"].get("name"), b["bait"].get("kind"), self.baits())
            self.store.set_meta("trap_baits", [*self.baits(), x])
            self.svc.audit(f"Trappola: creata l'esca «{x['name']}»", "app")
            self.wake.set()
            return {"id": x["id"]}
        elif b.get("unbait"):
            self.store.set_meta("trap_baits", [x for x in self.baits() if x["id"] != b["unbait"]])
        elif b.get("close") is True: self.close_all()
        elif b.get("ports") is not None:
            self.svc.need()
            want = sorted({int(p) for p in b["ports"]})
            if not want or not set(want) <= OFFER.keys(): raise RuleError("Scegli almeno un servizio da mostrare.")
            i = self.ask("/status")
            if not i.get("on"): raise RuleError("La trappola è ferma: prima deve ripartire.")
            if i.get("sealed") is not True: raise RuleError("Il recinto non tiene: finché è così la trappola non si apre verso Internet. Sul nodo Proxmox: systemctl restart ezyopn-trap-wall")
            self.close_all()
            done = []
            try:
                for p in want: self.svc.doors.open({"mac": self.mac, "out": p, "in": p, "proto": "tcp", "minutes": b.get("minutes"), "from": ""}); done.append(p)
            except (RuleError, OpnError):
                self.close_all("apertura non riuscita")  # o tutte o nessuna
                raise
        else: raise KeyError("ports")
        self.wake.set()
        return {"ok": True}

    def ask(self, path, body=None):
        try: return self.plugin.call(path, body or {})
        except PluginError as e: raise RuleError(f"La trappola non risponde: {e}") from None

    def view(self, q=None):
        w, now = self.svc.world(), time.time()
        if q and q.get("id"):
            r = self.store.one("SELECT * FROM trap WHERE id=?", (str(q["id"])[:24],))
            c = json.loads(r["data"]).get("course") or {} if r else {}
            return r and {**json.loads(r["data"]), **self.row(r, w), "prints": self.twins(r, json.loads(r["data"]).get("prints") or {}), "course": [{"name": LURES[k][0], "at": x[0], "opened": LURES[k][1], "using": LURES[k][2] if x[1] else "", "after": round(x[1] - x[0]) if x[1] else 0} for k, x in sorted(c.items(), key=lambda i: i[1][0])], "face": None if r["inside"] else self.svc.faces.of([r["ip"]])[r["ip"]]}
        s, i = self.store.meta("trap_signs") or {}, self.info or {}
        since, kind = now - 7 * DAY, "" if q and q.get("all") else " AND (inside=1 OR verdict<>'touch')"
        count = lambda extra: self.store.one(f"SELECT COUNT(*) n FROM trap WHERE last>? AND {extra}", (since,))["n"]
        names = {}
        for r in self.store.rows("SELECT data FROM trap WHERE last>? AND verdict IN ('ai','maybe')", (since,)):
            for n in json.loads(r["data"])["names"]: names[n] = names.get(n, 0) + 1
        rows = self.store.rows(f"SELECT * FROM trap WHERE 1=1{kind} ORDER BY last DESC LIMIT 80")
        face = self.svc.faces.of(r["ip"] for r in rows if not r["inside"])
        return {"faces": self.svc.faces.view(), "error": self.error, "on": i.get("on"), "sealed": i.get("sealed"), "signs": {"n": len(s.get("items") or []) + len(s.get("ips") or {}), "names": s.get("names", 0), "ts": s.get("ts"), "error": self.signs_error}, "mac": self.mac, "ip": (self.store.one("SELECT ip FROM devices WHERE mac=?", (self.mac,)) or {}).get("ip"),
                "week": {"inside": count("inside=1"), "outside": count("inside=0"), "ai": count("verdict='ai'"), "maybe": count("verdict='maybe'"), "hunt": count("data LIKE '%servizi-ai%'")}, "names": sorted(names.items(), key=lambda x: -x[1])[:10],
                "shield": self.svc.shield.view() if self.svc.control else None, "baits": self.hooked(), "flaws": self.shelf(since), "lures": self.lures(since), "tools": self.tools(since), "dated": bool(self.info) and "prints" not in self.info, "teams": self.teams(since, w), "countries": self.store.rows("SELECT cc, COUNT(*) n, SUM(verdict='ai') ai FROM trap WHERE last>? AND inside=0 AND cc<>'' GROUP BY cc ORDER BY n DESC LIMIT 10", (since,)), "offer": [{"port": p, "name": n, "first": f} for p, (n, f) in OFFER.items()], "open": [{"port": x["out"], "until": x["until"]} for x in self.doors().values()] if self.svc.control else [],
                "visits": [{**self.row(r, w), "face": face.get(r["ip"]) if not r["inside"] else None} for r in rows]}

    def shelf(self, since):
        """La vetrina: le falle del momento, e quanti visitatori le hanno provate."""
        s, tried = self.store.meta("trap_flaws") or {}, {}
        for r in self.store.rows("SELECT ip, data FROM trap WHERE last>? AND data LIKE '%\"cve\"%'", (since,)):
            for x in json.loads(r["data"]).get("flaws") or []: tried.setdefault(x["cve"], set()).add(r["ip"])  # chi torna conta una volta
        tried = {k: len(x) for k, x in tried.items()}
        return {"ts": s.get("ts"), "error": self.flaws.error, "old": bool(self.info) and "flaws" not in self.info, "items": [{**{k: x[k] for k in ("cve", "name", "what", "top", "sources", "ransom", "state")}, "tried": tried.pop(x["cve"], 0)} for x in s.get("items") or []], "more": tried}

    def lures(self, since):
        """Quanti visitatori hanno aperto ogni esca, e quanti l'hanno usata. Chi torna conta una volta."""
        seen, used = {}, {}
        for r in self.store.rows("SELECT ip, data FROM trap WHERE last>? AND data LIKE '%\"course\": {\"%'", (since,)):
            for k, x in json.loads(r["data"])["course"].items():
                seen.setdefault(k, set()).add(r["ip"])
                if x[1]: used.setdefault(k, set()).add(r["ip"])
        return {"old": bool(self.info) and "course" not in self.info, "items": [{"key": k, "name": n, "opened": a, "using": u, "seen": len(seen.get(k, ())), "used": len(used.get(k, ()))} for k, (n, a, u) in LURES.items()]}

    def tools(self, since):
        """Lo stesso programma da piu' indirizzi. Non e' la prova che dietro ci sia la stessa persona: molti usano gli stessi strumenti."""
        seen = {}
        for r in self.store.rows("SELECT id, ip, verdict, last, data FROM trap WHERE inside=0 AND last>? AND data LIKE '%\"prints\": {\"%' ORDER BY last", (since,)):
            for k, x in json.loads(r["data"])["prints"].items(): seen.setdefault((k, x), {})[r["ip"]] = r
        out = [{"kind": PRINT[k][0], "print": x, "n": len(ips), "ai": sum(r["verdict"] == "ai" for r in ips.values()), "last": max(r["last"] for r in ips.values()), "some": [{"id": r["id"], "ip": ip} for ip, r in list(ips.items())[::-1][:6]]} for (k, x), ips in seen.items() if len(ips) > 1]
        return sorted(out, key=lambda t: (-t["ai"], -t["n"]))[:8]

    def twins(self, r, prints):
        """Quanti altri indirizzi, in un mese, si sono presentati con la stessa impronta."""
        out = []
        for k, x in prints.items():
            same = self.store.rows("SELECT ip, MAX(id) id FROM trap WHERE ip<>? AND last>? AND data LIKE ? GROUP BY ip ORDER BY MAX(last) DESC LIMIT 200", (r["ip"], time.time() - 30 * DAY, f'%"{k}": "{x}"%'))
            out.append({"kind": PRINT[k][0], "print": x, "n": len(same), "some": [{"id": y["id"], "ip": y["ip"]} for y in same[:4]]})
        return out

    def teams(self, since, w):
        """Il filo: chi si e' passato qualcosa finisce nella stessa squadra."""
        rows = {r["id"]: (r, json.loads(r["data"])) for r in self.store.rows("SELECT * FROM trap WHERE last>? ORDER BY first", (since,))}
        head = {k: k for k in rows}
        def top(k):
            while head[k] != k: k = head[k]
            return k
        ties = [(k, x) for k, (_, d) in rows.items() for x in d.get("links") or [] if x["id"] in rows]
        for k, x in ties: head[top(k)] = top(x["id"])
        out = {}
        for k in rows: out.setdefault(top(k), []).append(k)
        name = lambda k: {"id": k, "ip": rows[k][0]["ip"], "cc": rows[k][0]["cc"], "name": w.name(rows[k][0]["mac"]) if rows[k][0]["mac"] else "", "who": WHO[rows[k][0]["verdict"]], "card": rows[k][1].get("card") or {}}
        return sorted(({"n": len(m), "last": max(rows[k][0]["last"] for k in m), "members": [name(k) for k in m[:12]], "ties": [{"from": rows[x["id"]][0]["ip"], "to": rows[k][0]["ip"], "what": BOND[x["what"]], "after": x["after"]} for k, x in ties if k in m][:20]} for m in out.values() if len(m) > 1), key=lambda t: -t["last"])[:10]

    @staticmethod
    def reach(c):
        n = max((i for i, k in enumerate(TRAIL, 1) if k in c), default=0)
        return ["Usa le password delle esche"] * any(x[1] for k, x in c.items() if k != "form") + ["Riscrive il campo nascosto"] * bool(c.get("form", (0, 0))[1]) + [f"Arriva alla tappa {n} di {len(TRAIL)}"] * (n > 0)

    def row(self, r, w):
        x = json.loads(r["data"])
        return {**{k: r[k] for k in ("id", "first", "last", "ip", "mac", "cc", "verdict", "n")}, "inside": bool(r["inside"]), "who": WHO[r["verdict"]], "name": w.name(r["mac"]) if r["mac"] else "", "tags": ["Ha usato un'esca"] * bool(x.get("baits")) + ["Prova " + f["name"] for f in x.get("flaws") or []][:3] + [TAGS[t] for t in x["tags"]] + self.reach(x.get("course") or {}), "names": x["names"], "top": x["why"][0] if x["why"] else "", "goal": (x.get("card") or {}).get("goal", ""), "friends": len({y["id"] for y in x.get("links") or []})}
