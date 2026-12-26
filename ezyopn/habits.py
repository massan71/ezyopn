"""Allarmi sulle abitudini: ogni dispositivo si confronta con se stesso. Prima impara, poi avvisa, e mai due volte al giorno per la stessa cosa."""
import collections, ipaddress, logging, statistics, threading, time
from datetime import datetime
from .opnsense import FORWARDS, INCOMING, OpnError
from .rules import RuleError
from .watch import size

log = logging.getLogger("habits")
LEARN = 7 * 86400
QUIET = 40  # chi parla con piu' reti di cosi' (computer, telefoni) cambia ogni giorno: le novita' non dicono nulla
MB = 1_000_000
LONG, LONGER = 4 * 3600, 12 * 3600  # collegamento molto lungo: per un apparecchio semplice, e per computer e telefoni
RESOLVERS = {"1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9", "149.112.112.112", "208.67.222.222", "208.67.220.220", "94.140.14.14", "94.140.15.15",
             "2606:4700:4700::1111", "2606:4700:4700::1001", "2001:4860:4860::8888", "2001:4860:4860::8844", "2620:fe::fe"}
DEFAULTS = {"place": False, "night": False, "beacon": False, "long": False, "dns": False, "port": False, "offline": [], "plan": 0}


def net(ip):
    a = ipaddress.ip_address(ip)
    return str(ipaddress.ip_network(f"{ip}/{16 if a.version == 4 else 32}", strict=False))


def regular(ts):
    """Secondi tra un contatto e l'altro, se sono abbastanza e quasi uguali."""
    ts = sorted(ts)
    gaps = [b - a for a, b in zip(ts, ts[1:])]
    if len(gaps) < 11: return None
    m = statistics.mean(gaps)
    return m if 20 <= m <= 3600 and statistics.pstdev(gaps) <= max(1.5, 0.08 * m) else None


class Habits:
    def __init__(self, svc):
        self.svc, self.store, self.lock = svc, svc.store, threading.Lock()
        self.nets, self.asked, self.beats, self.ids, self.longs = {}, set(), {}, {}, {}

    def settings(self): return {**DEFAULTS, **self.svc.house.settings()["habits"]}

    # --- osservazione: chiamata per ogni collegamento verso Internet, ogni mezzo minuto
    def see(self, mac, dst, port, sid="", age="", up=0, down=0, moved=False):
        now = time.time()
        with self.lock:
            self.nets[(mac, net(dst))] = dst
            if port in (53, 853) or (port == 443 and dst in RESOLVERS): self.asked.add((mac, dst))
            try: h, m, s = (int(x) for x in str(age).split(":"))
            except ValueError: h = m = s = 0
            secs = h * 3600 + m * 60 + s
            if sid and port not in (53, 123) and sid not in self.ids and len(self.beats) < 20_000:
                self.beats.setdefault((mac, dst, port), collections.deque(maxlen=60)).append(now - secs)
            if sid and secs >= LONG:  # il firewall tiene in elenco anche i collegamenti abbandonati: conta solo chi scambia ancora dati
                self.longs[sid] = (mac, dst, port, secs, up, down, now if moved else self.longs[sid][6] if sid in self.longs else 0)
            if sid: self.ids[sid] = now

    def flush(self, sums, now=None):
        """Dopo ogni lettura: salva cio' che si e' visto e giudica."""
        now = now or time.time()
        with self.lock:
            nets, self.nets, asked, self.asked = self.nets, {}, self.asked, set()
            self.ids = {k: t for k, t in self.ids.items() if t > now - 600}
            self.longs = {k: v for k, v in self.longs.items() if k in self.ids}
            self.beats = {k: d for k, d in self.beats.items() if d[-1] > now - 7200}
        since = self.store.meta("habits_since")
        if not since: self.store.set_meta("habits_since", since := now)
        day, new = datetime.fromtimestamp(now, self.svc.tz).strftime("%Y-%m-%d"), []
        with self.store.lock, self.store.db:
            for (mac, n), dst in nets.items():
                if not self.store.db.execute("UPDATE habits SET last=? WHERE mac=? AND net=?", (now, mac, n)).rowcount:
                    self.store.db.execute("INSERT INTO habits VALUES(?,?,?,?)", (mac, n, now, now))
                    new.append((mac, n, dst))
            tot = {}
            for (mac, _), (down, up) in sums.items():
                t = tot.setdefault(mac, [0, 0])
                t[0] += down
                t[1] += up
            for mac, (down, up) in tot.items():
                self.store.db.execute("INSERT INTO daily VALUES(?,?,?,?) ON CONFLICT DO UPDATE SET down=down+excluded.down, up=up+excluded.up", (day, mac, down, up))
        s = self.settings()
        if s["place"]: self._place(new, since, now)
        if s["dns"]:
            for mac, dst in asked: self.tell("dns", mac, f"Usa un DNS esterno ({dst}): può aggirare i filtri", days=30)

    def tell(self, sub, mac, text, days=1, kind="strange", about=None, quiet=False, was=()):
        """Un avviso per dispositivo e per tipo, con una pausa prima del successivo. Rispetta «Ignora sempre».
        quiet: finche' continua non si ripete; torna solo dopo «days» giorni di silenzio. was: i nomi che lo stesso avviso aveva prima."""
        if self.svc.carrier(mac): return False
        key = f"{sub}:{mac or ''}"
        last, now, keys = self.store.meta("told", {}), time.time(), {key, *(f"{x}:{mac or ''}" for x in was)}
        if keys & set(self.svc.house.settings()["mute"]): return False
        seen = max(last.get(k, 0) for k in keys)
        if seen > now - days * 86400:
            if quiet and seen < now - 3600: self.store.set_meta("told", {**last, key: now})
            return False
        self.store.set_meta("told", {**{k: t for k, t in last.items() if t > time.time() - 40 * 86400}, key: time.time()})
        self.svc.alarm(kind, mac, text, mute=key, about=about)
        return True

    def _known(self, mac, now):
        """Da quanto conosciamo il dispositivo, e con quante reti parla di solito."""
        r = self.store.one("SELECT COUNT(*) n, MIN(first) first FROM habits WHERE mac=? AND first<?", (mac, now - 3600))
        return r["n"], now - (r["first"] or now)

    def _name(self, ip):
        n = self.svc.traffic.resolve([ip]).get(ip) if self.svc.traffic else ""
        return f"{n} ({ip})" if n else ip

    def _place(self, new, since, now):
        if now - since < LEARN: return
        for mac, _, dst in new:
            n, age = self._known(mac, now)
            if age < LEARN or not 0 < n <= QUIET: continue
            x = self.svc.protect.redpill.about(dst)
            self.tell("place", mac, f"Parla con un posto mai visto: {self._name(dst)}. Di solito usa {n} ret{'e' if n == 1 else 'i'}" + (f". Red Pill: {x}" if x else ""), about={"ip": dst})

    # --- controlli periodici, dal thread di Watch
    def night(self, hour=None):
        """Attivo in un'ora in cui, nell'ultima settimana, non lo era mai."""
        if not self.settings()["night"]: return
        hour = hour or int(time.time() // 3600)
        for r in self.store.rows("SELECT mac, SUM(down+up) n FROM usage WHERE hour=? GROUP BY mac HAVING n>?", (hour, 10 * MB)):
            old = {x["hour"]: x["n"] for x in self.store.rows("SELECT hour, SUM(down+up) n FROM usage WHERE mac=? AND hour BETWEEN ? AND ? GROUP BY hour", (r["mac"], hour - 169, hour - 1))}
            if not old or min(old) > hour - 143: continue  # meno di sei giorni di dati
            near = [old.get(hour - 24 * d + k, 0) for d in range(1, 8) for k in (-1, 0, 1)]
            recent = max(old.get(hour - 1, 0), old.get(hour - 2, 0))
            if max(near) < MB / 2 and recent < 10 * MB:
                t = datetime.fromtimestamp(hour * 3600, self.svc.tz).strftime("%H:%M")
                self.tell("night", r["mac"], f"Attivo a un'ora insolita: {size(r['n'])} dopo le {t}, quando di solito non usa Internet")

    def beacon(self, now=None):
        """Contatti a intervalli regolari verso un posto nuovo per quel dispositivo: tipico di chi riceve ordini da fuori."""
        now = now or time.time()
        if not self.settings()["beacon"] or now - self.store.meta("habits_since", now) < LEARN: return
        with self.lock: beats = {k: list(d) for k, d in self.beats.items() if len(d) >= 12}
        for (mac, dst, port), ts in beats.items():
            if not (every := regular(ts)): continue
            h = self.store.one("SELECT first FROM habits WHERE mac=? AND net=?", (mac, net(dst)))
            if not h or h["first"] < now - LEARN or self._known(mac, now)[1] < LEARN: continue
            x = self.svc.protect.redpill.about(dst)
            self.tell("beacon", mac, f"Contatta {self._name(dst)} ogni {f'{every:.0f} secondi' if every < 120 else f'{every / 60:.0f} minuti'}, con regolarità sospetta" + (f". Red Pill: {x}" if x else ""))

    def long(self, now=None):
        """Un solo collegamento tenuto aperto per ore verso un posto nuovo: cosi' funziona chi comanda un apparecchio da fuori."""
        now = now or time.time()
        if not self.settings()["long"] or now - self.store.meta("habits_since", now) < LEARN: return
        with self.lock: longs = sorted(self.longs.values(), key=lambda v: -v[3])
        for mac, dst, port, secs, up, down, moved in longs:
            if moved < now - 1800: continue
            h, (n, age) = self.store.one("SELECT first FROM habits WHERE mac=? AND net=?", (mac, net(dst))), self._known(mac, now)
            if not h or h["first"] < now - LEARN or age < LEARN or secs < (LONG if n <= QUIET else LONGER): continue
            x = self.svc.protect.redpill.about(dst)
            self.tell("long", mac, f"Collegato da {secs // 3600} ore di fila a {self._name(dst)}, un posto nuovo" + (f", porta {port}" if port else "") + f". Ha inviato {size(up)} e ricevuto {size(down)}" + (f". Red Pill: {x}" if x else ""))

    def offline(self, now=None):
        now, was = now or time.time(), self.store.meta("away", {})
        want = self.settings()["offline"]
        if self.svc.fw_error or not self.svc.last_sync: return  # se OPNsense non risponde non sappiamo chi c'e'
        for d in self.store.rows("SELECT mac, online, last_seen FROM devices"):
            if d["mac"] not in want: was.pop(d["mac"], None)
            elif not d["online"] and d["last_seen"] < now - 600 and d["mac"] not in was:
                was[d["mac"]] = d["last_seen"]
                self.svc.alarm("offline", d["mac"], "Non è più collegato dalle " + datetime.fromtimestamp(d["last_seen"], self.svc.tz).strftime("%H:%M"))
            elif d["online"] and d["mac"] in was: self.svc.alarm("offline", d["mac"], f"È di nuovo collegato, dopo {max(1, (now - was.pop(d['mac'])) / 60):.0f} minuti")
        self.store.set_meta("away", was)

    def month(self, now=None):
        m = datetime.fromtimestamp(now or time.time(), self.svc.tz).strftime("%Y-%m")
        r = self.store.one("SELECT COALESCE(SUM(down),0) down, COALESCE(SUM(up),0) up, MIN(day) since FROM daily WHERE day LIKE ?", (m + "%",))
        return m, r["down"] + r["up"], r["since"]

    def plan(self):
        gb = self.settings()["plan"]
        if not gb: return
        m, used, _ = self.month()
        for p in (100, 80):
            if used >= gb * 1e9 * p / 100:
                if self.store.meta("plan_told") not in ([m, p], [m, 100]):
                    self.store.set_meta("plan_told", [m, p])
                    self.svc.alarm("plan", None, f"Questo mese la casa ha usato {size(used)}, " + ("oltre il" if p == 100 else f"l'{p}% del") + f" limite di {gb} GB")
                return

    def ports(self):
        """Una porta nuova aperta verso Internet, da chiunque sia stata aperta."""
        if not self.settings()["port"]: return
        now, fw, wan = {}, self.svc.fw, self.svc.cfg.get("control", {}).get("wan", "wan")
        ours = self.svc.control.own_nats() if self.svc.control else set()  # le porte aperte da qui le ha volute la persona
        for r in fw.table(INCOMING + wan):
            if r.get("uuid") not in ours and str(r.get("enabled", "1")) == "1" and r.get("action") == "pass" and str(r.get("direction", "in")) != "out" and r.get("interface") and str(r.get("interfacenot", "0")) != "1" and not r.get("is_automatic"):
                now["r" + str(r.get("uuid") or r.get("description"))] = f"una regola lascia entrare da Internet: «{str(r.get('description') or 'senza descrizione')[:80]}»"
        try:
            for r in fw.table(FORWARDS):
                if str(r.get("disabled", "0")) != "1" and str(r.get("nordr", "0")) != "1" and not r.get("is_automatic") and r.get("uuid") not in ours:
                    now["f" + str(r.get("uuid"))] = f"porta {r.get('destination.port') or 'qualsiasi'} aperta da Internet verso {r.get('target') or 'un dispositivo'}"
        except OpnError: pass  # permesso facoltativo
        old = self.store.meta("doors")
        for k in now.keys() - set(old if old is not None else now): self.svc.alarm("port", None, "Novità nel firewall: " + now[k])
        self.store.set_meta("doors", sorted(now))

    def clean(self):
        self.store.write("DELETE FROM habits WHERE last<?", (time.time() - 60 * 86400,))
        self.store.write("DELETE FROM daily WHERE day<?", (datetime.fromtimestamp(time.time() - 400 * 86400, self.svc.tz).strftime("%Y-%m-%d"),))

    # --- app
    def save(self, b):
        s = self.settings()
        for k in ("place", "night", "beacon", "long", "dns", "port"):
            if k in b: s[k] = b[k] is True
        if "plan" in b:
            s["plan"] = int(b["plan"] or 0)
            if not 0 <= s["plan"] <= 1_000_000: raise RuleError("Limite non valido.")
        if "offline" in b:
            s["offline"] = sorted({str(m).lower() for m in b["offline"]})
            if not set(s["offline"]) <= {r["mac"] for r in self.store.rows("SELECT mac FROM devices")}: raise RuleError("Uno dei dispositivi non è conosciuto.")
        if b.get("port") is True: self.store.set_meta("doors", None)  # si parte da com'e' adesso
        self.svc.house.change(habits=s, **({"mute": []} if b.get("unmute") else {}))
        self.svc.audit("Allarmi sulle abitudini cambiati", "app")
        return self.view()

    def view(self):
        since = self.store.meta("habits_since")
        m, used, start = self.month()
        return {**self.settings(), "learning": max(0, int(((since or time.time()) + LEARN - time.time()) / 86400 + 0.99)), "used": used, "since": start, "muted": len(self.svc.house.settings()["mute"])}
