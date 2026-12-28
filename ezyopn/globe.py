"""Mappa dal vivo: in che paese stanno gli indirizzi con cui parla la casa. L'elenco si scarica intero e si consulta qui: nessun indirizzo esce per essere cercato."""
import array, bisect, collections, hashlib, ipaddress, json, logging, os, threading, time
from . import lookout
from .inventory import plain

log = logging.getLogger("mappa")
URL = "https://github.com/sapics/ip-location-db/releases/download/%s/server-country-ipv%d-num.csv%s"  # dove stanno i server; libero, PDDL
WEEK, IDLE, RECENT = 7 * 86400, 14 * 86400, 900


class World(threading.Thread):
    def __init__(self, svc, folder):
        super().__init__(daemon=True, name="mappa")
        self.svc, self.store, self.path, self.fetch = svc, svc.store, os.path.join(folder, "paesi"), lookout.fetch
        self.wake, self.error, self.busy, self.at, self.data, self.watched, self.tried = threading.Event(), None, False, 0, {}, 0, 0
        self.ring, self.n = collections.deque(maxlen=1500), 0

    # --- elenco dei paesi
    def read(self, v, lines):
        """(inizi, fini, paese, codici): numeri in fila, pochi megabyte. Di un indirizzo IPv6 basta la prima meta'."""
        a, b, c, codes = array.array("IQ"[v == 6]), array.array("IQ"[v == 6]), array.array("H"), {}
        for line in lines:
            x = line.strip().split(",")
            if len(x) != 3 or len(x[2]) != 2 or not x[2].isalpha(): continue
            lo, hi = (int(x[0]), int(x[1])) if v == 4 else (int(x[0]) >> 64, int(x[1]) >> 64)
            if a and lo < a[-1]: raise ValueError("l'elenco dei paesi non è in ordine")
            k = codes.setdefault(x[2].upper(), len(codes))
            if a and c[-1] == k and lo <= b[-1] + 1: b[-1] = max(b[-1], hi)
            else: a.append(lo); b.append(hi); c.append(k)
        return a, b, c, list(codes)

    def download(self):
        out = {}
        for v, least in ((4, 50_000), (6, 10_000)):
            want, h = next(iter(self.fetch(URL % ("checksum", v, ".sha256")))).split()[0], hashlib.sha256()
            def lines():
                for x in self.fetch(URL % ("latest", v, "")):
                    h.update(x.encode())
                    yield x
            out[v] = self.read(v, lines())
            if h.hexdigest() != want: raise ValueError("l'elenco dei paesi non corrisponde alla sua impronta")
            if len(out[v][0]) < least: raise ValueError("l'elenco dei paesi è troppo corto")
        with open(self.path + ".nuovo", "wb") as f:
            f.write((json.dumps({v: [len(x[0]), x[3]] for v, x in out.items()}) + "\n").encode())
            for x in out.values():
                for part in x[:3]: part.tofile(f)
        os.replace(self.path + ".nuovo", self.path)
        self.data, self.at = out, time.time()

    def load(self):
        try:
            with open(self.path, "rb") as f:
                out = {}
                for v, (n, codes) in json.loads(f.readline()).items():
                    parts = [array.array(t) for t in (("I", "I", "H") if v == "4" else ("Q", "Q", "H"))]
                    for p in parts: p.fromfile(f, n)
                    out[int(v)] = (*parts, codes)
            self.data, self.at = out, os.path.getmtime(self.path)
        except FileNotFoundError: pass
        except (OSError, ValueError, EOFError): log.warning("elenco dei paesi illeggibile: lo riscarico")

    def find(self, ip):
        try: a = ipaddress.ip_address(ip)
        except ValueError: return ""
        d = self.data.get(a.version)
        if not d: return ""
        x = int(a) if a.version == 4 else int(a) >> 64
        i = bisect.bisect_right(d[0], x) - 1
        return d[3][d[2][i]] if i >= 0 and x <= d[1][i] else ""

    def run(self):
        self.load()
        while not self.svc.stop.is_set():
            # si scarica solo se qualcuno apre la mappa, e poi una volta alla settimana finche' la si usa
            if time.time() - (self.store.meta("world_seen") or 0) < IDLE and time.time() - self.at > WEEK:
                self.busy, self.tried = True, time.time()
                try: self.download(); self.error = None
                except Exception as e:
                    self.error = plain(e).rstrip(".")
                    log.warning("elenco dei paesi: %s", e)
                self.busy = False
            self.wake.wait(1800)
            self.wake.clear()

    # --- cosa succede adesso
    def live(self): return time.time() - self.watched < 20

    def stopped(self, mac, ip, port, inside):
        """Un collegamento fermato. inside: arrivava da Internet."""
        self.n += 1
        self.ring.append((self.n, time.time(), mac, ip, port, inside))

    def view(self, q):
        if q.get("country"): return self.country(str(q["country"])[:2].upper())
        now, w, T = time.time(), self.svc.world(), self.svc.traffic
        self.watched = now
        if now - (self.store.meta("world_seen") or 0) > 3600: self.store.set_meta("world_seen", now)
        if not self.data and not self.busy and now - self.tried > 120: self.wake.set()  # chi guarda la mappa non aspetta mezz'ora
        by, names, stop, lost = {}, {}, {}, 0
        def who(m):
            if m and m not in names: names[m] = w.name(m)
            return m
        for (mac, ip), (down, up) in list(T.open.items()) if T else ():
            if not (cc := self.find(ip)): lost += 1; continue
            c = by.setdefault(cc, {"n": 0, "down": 0, "up": 0, "who": {}})
            c["n"] += 1; c["down"] += down; c["up"] += up; c["who"][who(mac)] = c["who"].get(mac, 0) + down + up
        since, fresh = int(q.get("since") or 0), []
        for i, ts, mac, ip, port, inside in list(self.ring):
            if ts < now - RECENT or not (cc := self.find(ip)): continue
            stop.setdefault(cc, [0, 0])[inside] += 1
            if i > since: fresh.append({"id": i, "ts": ts, "cc": cc, "mac": who(mac), "ip": ip, "port": port, "in": inside})
        return {"ready": bool(self.data), "busy": self.busy, "error": self.error, "date": self.at, "home": self.svc.house_country(), "traffic": bool(T), "secs": T.secs if T else 0, "last": self.n, "lost": lost,
                "countries": [{"cc": k, **c, "who": sorted(c["who"], key=c["who"].get, reverse=True)[:6]} for k, c in sorted(by.items(), key=lambda x: (-x[1]["down"] - x[1]["up"], -x[1]["n"]))],
                "stopped": stop, "fresh": fresh[-80:], "names": names}

    def country(self, cc):
        w, T, out, bad = self.svc.world(), self.svc.traffic, [], {}
        for (mac, ip), (down, up) in list(T.open.items()) if T else ():
            if self.find(ip) == cc: out.append({"mac": mac, "ip": ip, "down": down, "up": up, "port": T.ports.get((mac, ip), (None,))[0]})
        for _, ts, mac, ip, port, inside in list(self.ring):
            if ts > time.time() - RECENT and self.find(ip) == cc:
                x = bad.setdefault((mac, ip, inside), {"mac": mac, "ip": ip, "in": inside, "n": 0, "ports": []})
                x["n"] += 1
                if port and port not in x["ports"] and len(x["ports"]) < 4: x["ports"].append(port)
        out.sort(key=lambda r: -r["down"] - r["up"])
        bad = sorted(bad.values(), key=lambda r: -r["n"])
        names = T.resolve([r["ip"] for r in out[:12]]) if T else {}
        return {"cc": cc, "n": len(out), "open": [{**r, "name": names.get(r["ip"], ""), "who": w.name(r["mac"])} for r in out[:12]], "stopped": [{**r, "who": w.name(r["mac"]) if r["mac"] else ""} for r in bad[:8]], "more": max(0, len(bad) - 8)}
