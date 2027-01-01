"""Traffico per dispositivo: ogni mezzo minuto legge i collegamenti di OPNsense e somma le differenze."""
import concurrent.futures, ipaddress, logging, socket, threading, time

log = logging.getLogger("traffic")
EVERY, BUSY = 30, 150_000  # un dispositivo "usa Internet" se in mezzo minuto scambia almeno 150 kB
ROOM = 200  # destinazioni all'ora per dispositivo: oltre queste, le piu' piccole si sommano insieme
SHARED = ipaddress.ip_network("100.64.0.0/10")


def outside(ip):
    """Vero per gli indirizzi di Internet."""
    try: a = ipaddress.ip_address(ip)
    except ValueError: return False
    return not (a.is_private or a.is_loopback or a.is_link_local or a.is_multicast or a.is_unspecified or a.is_reserved or (a.version == 4 and a in SHARED))


class Traffic(threading.Thread):
    def __init__(self, svc):
        super().__init__(daemon=True, name="traffic")
        self.svc, self.store, self.error, self.last = svc, svc.store, None, None
        self.open, self.secs = {}, EVERY  # collegamenti aperti all'ultima lettura, per la mappa
        self.tests, self.ports, self.names, self.pool, self.seen, self.hour = {}, {}, {}, concurrent.futures.ThreadPoolExecutor(12, "rdns"), {}, 0
        self.pending, self.asking = {}, threading.Lock()

    def measure(self, rows):
        """{(mac, destinazione): [scaricati, inviati]} dall'ultima lettura. In self.tests le nostre prove di velocita'."""
        peers, me, self.tests = set(self.svc.speed.peers), None, {}
        skip, by_ip, now, out = {s.lower() for s in self.svc.skip}, self.svc.by_ip, {}, {}
        for r in rows:
            b = r.get("bytes")
            if not isinstance(b, list) or len(b) != 2 or not r.get("id") or str(r.get("interface", "")).lower() in skip: continue
            here, there = ("src_addr", "dst_addr") if r.get("direction") == "in" else ("dst_addr", "src_addr")
            there, dev = str(r.get(there, "")), by_ip.get(str(r.get(here, "")).split("%")[0])
            if dev and r.get("direction") == "in": self.svc.protect.guard.see(dev["mac"], there, r.get("dst_port") if str(r.get("dst_port")).isdigit() else 0)
            if not dev or not outside(there): continue
            # il primo valore e' il verso di chi ha aperto il collegamento
            self.svc.protect.contact(dev["mac"], there)
            self.svc.lookout.touch(dev["mac"], there)
            if self.svc.misp and r.get("direction") == "in": self.svc.misp.touch(dev, there, r)
            up, down = (int(b[0]), int(b[1])) if r.get("direction") == "in" else (int(b[1]), int(b[0]))
            if str(r.get("dst_port")).isdigit() and len(self.ports) < 20_000: self.ports[(dev["mac"], there)] = (int(r["dst_port"]), r.get("direction") == "in")
            key = (r["id"], r.get("iface"))
            now[key] = (up, down)
            was = self.last.get(key, (0, 0)) if self.last is not None else (up, down)
            if up < was[0] or down < was[1]: was = (0, 0)  # identificativo riusato
            if r.get("direction") == "in": self.svc.habits.see(dev["mac"], there, int(r["dst_port"]) if str(r.get("dst_port")).isdigit() else 0, r["id"], r.get("age", ""), up, down, (up, down) != was)
            if there in peers and me is None: me = self.svc.world().my_mac
            d = (self.tests if there in peers and dev["mac"] == me else out).setdefault((dev["mac"], there), [0, 0])
            d[0] += down - was[1]
            d[1] += up - was[0]
        self.last, self.open = now, {k: tuple(v) for k, v in out.items()}
        return {k: v for k, v in out.items() if v[0] or v[1]}

    def save(self, sums):
        hour = int(time.time() // 3600)
        with self.store.lock, self.store.db:
            if hour != self.hour:
                self.hour, self.seen = hour, {}
                if len(self.ports) >= 20_000: self.ports = {}
                self.store.db.execute("DELETE FROM usage WHERE hour<?", (hour - 24 * 8,))
            for (mac, dst), (down, up) in sums.items():
                if mac not in self.seen:  # dopo un riavvio si riprende da cio' che c'e' gia'
                    self.seen[mac] = {r[0]: r[1] for r in self.store.db.execute("SELECT dst, down+up FROM usage WHERE hour=? AND mac=? AND dst<>''", (hour, mac))}
                s = self.seen[mac]
                if dst not in s and len(s) >= ROOM:
                    low = min(s, key=s.get)
                    if s[low] < down + up:  # il posto va a chi scambia di piu': il piu' piccolo finisce nel mucchio
                        old = self.store.db.execute("SELECT down, up FROM usage WHERE hour=? AND mac=? AND dst=?", (hour, mac, low)).fetchone()
                        self.store.db.execute("DELETE FROM usage WHERE hour=? AND mac=? AND dst=?", (hour, mac, low))
                        self._add(hour, mac, "", *(old or (0, 0)))
                        del s[low]
                    else: dst = ""
                if dst: s[dst] = s.get(dst, 0) + down + up
                self._add(hour, mac, dst, down, up)

    def _add(self, *row): self.store.db.execute("INSERT INTO usage VALUES(?,?,?,?,?) ON CONFLICT DO UPDATE SET down=down+excluded.down, up=up+excluded.up", row)

    def poll(self, secs=EVERY):
        first = self.last is None
        sums, total = self.measure(self.svc.fw.states()), {}
        self.save(sums)
        self.svc.habits.flush({**sums, **self.tests})  # il limite di dati conta tutto
        if any(v[0] or v[1] for v in self.tests.values()):
            hour, used = int(time.time() // 3600), self.store.meta("speed_used", {})
            used = {h: v for h, v in used.items() if int(h) > hour - 24}
            was = used.get(str(hour), [0, 0])
            self.store.set_meta("speed_used", {**used, str(hour): [was[k] + sum(v[k] for v in self.tests.values()) for k in (0, 1)]})
        if not first:  # bit al secondo di tutta la casa verso Internet
            self.store.write("INSERT OR REPLACE INTO rate VALUES(?,?,?)", (int(time.time()), *(int(sum(v[k] for v in sums.values()) * 8 / max(secs, 1)) for k in (0, 1))))
            self.store.write("DELETE FROM rate WHERE ts<?", (int(time.time()) - 25 * 3600,))
        for (mac, _), v in sums.items(): total[mac] = total.get(mac, 0) + sum(v)
        self.svc.house.count({m for m, n in total.items() if n >= BUSY * secs / EVERY}, int(secs))

    def run(self):
        last = time.monotonic()
        idle, step = 0, min(5, EVERY)
        while not self.svc.stop.wait(step):
            idle += step
            if idle < (min(10, EVERY) if self.svc.globe.live() else EVERY): continue  # con la mappa aperta legge più spesso
            idle = 0
            if not self.svc.by_ip: continue
            try:
                now = time.monotonic()
                self.secs = min(now - last, 2 * EVERY)
                self.poll(self.secs)
                last, self.error = now, None
            except Exception as e:
                if str(e) != self.error: log.warning("traffico: %s", e)
                self.error = str(e)
        self.pool.shutdown(wait=False, cancel_futures=True)

    # --- lettura
    def speed(self):
        """Banda usata: ultima ora punto per punto, ultime 24 ore in medie di dieci minuti."""
        now = int(time.time())
        rows = self.store.rows("SELECT ts, down, up FROM rate WHERE ts>? ORDER BY ts", (now - 86400,))
        slots = {}
        for r in rows: slots.setdefault(r["ts"] // 600, []).append(r)
        day = [{"ts": k * 600 + 300, **{x: sum(r[x] for r in v) // len(v) for x in ("down", "up")}} for k, v in sorted(slots.items())]
        fresh = rows and rows[-1]["ts"] > now - 120
        return {"hour": [r for r in rows if r["ts"] > now - 3600], "day": day, "now": rows[-1] if fresh else None, "peak": {x: max((r[x] for r in rows), default=0) for x in ("down", "up")}}

    def by_device(self, macs):
        """Traffico ora per ora dei dispositivi indicati; tutti gli altri insieme."""
        now, out, rest = int(time.time() // 3600), {m: [0] * 24 for m in macs}, [0] * 24
        for r in self.store.rows("SELECT hour, mac, SUM(down)+SUM(up) n FROM usage WHERE hour>? GROUP BY hour, mac", (now - 24,)):
            if 0 <= (i := r["hour"] - now + 23) < 24: out.get(r["mac"], rest)[i] += r["n"]
        return {"macs": out, "rest": rest}

    def _keep(self, ip, ask):
        try: self.names[ip] = ask(ip)
        finally: self.pending.pop(ip, None)

    def resolve(self, ips):
        """Nomi delle destinazioni, senza far aspettare: al massimo due secondi."""
        def ask(ip):
            try: return socket.gethostbyaddr(ip)[0][:120]
            except OSError: return ""
        if len(self.names) > 5000: self.names.clear()
        with self.asking:
            for ip in {ip for ip in ips if ip and ip not in self.names and ip not in self.pending}: self.pending[ip] = self.pool.submit(self._keep, ip, ask)
            todo = [self.pending[ip] for ip in set(ips) if ip in self.pending]
        concurrent.futures.wait(todo, timeout=2)  # chi arriva dopo resta per la prossima lettura
        return {ip: self.names.get(ip, "") for ip in ips}

    def where(self, mac, by="up", limit=40):
        """Le destinazioni di un dispositivo nelle ultime 24 ore, dalla piu' grande; poi quante restano fuori e il mucchio delle piccole."""
        rows = self.store.rows("SELECT dst, SUM(down) down, SUM(up) up FROM usage WHERE hour>? AND mac=? GROUP BY dst", (int(time.time() // 3600) - 24, mac))
        pile, rows = next((r for r in rows if not r["dst"]), None), sorted((r for r in rows if r["dst"]), key=lambda r: (-r["down" if by == "down" else "up"], r["dst"]))
        top, more = rows[:limit], rows[limit:]
        names, about = self.resolve([r["dst"] for r in top]), self.svc.protect.redpill.about
        def one(r):
            port, ours = self.ports.get((mac, r["dst"]), (None, True))
            return {**r, "name": names.get(r["dst"], ""), "port": port, "from_outside": not ours, "warn": about(r["dst"])}
        total = lambda x: {"n": len(x), "down": sum(r["down"] for r in x), "up": sum(r["up"] for r in x)}
        return {"rows": [one(r) for r in top], "more": total(more), "pile": {k: pile[k] for k in ("down", "up")} if pile else None, "down": sum(r["down"] for r in rows) + (pile or {}).get("down", 0), "up": sum(r["up"] for r in rows) + (pile or {}).get("up", 0), "error": self.error}

    def day(self, mac=None):
        now, w, a = int(time.time() // 3600), " AND mac=?" if mac else "", (mac,) if mac else ()
        by = {r["hour"]: r for r in self.store.rows(f"SELECT hour, SUM(down) down, SUM(up) up FROM usage WHERE hour>?{w} GROUP BY hour", (now - 24, *a))}
        hours = [{"t": h * 3600, "down": by.get(h, {}).get("down", 0), "up": by.get(h, {}).get("up", 0)} for h in range(now - 23, now + 1)]
        out = {"hours": hours, "down": sum(h["down"] for h in hours), "up": sum(h["up"] for h in hours), "error": self.error}
        if mac:
            top = self.store.rows("SELECT dst, SUM(down) down, SUM(up) up FROM usage WHERE hour>? AND mac=? GROUP BY dst ORDER BY SUM(down)+SUM(up) DESC LIMIT 8", (now - 24, mac))
            names = self.resolve([t["dst"] for t in top])
            out["top"] = [{**t, "name": names.get(t["dst"], "")} for t in top]
        else: out["top"] = self.store.rows("SELECT u.mac, d.name, d.custom_name, d.vendor, d.ip, SUM(u.down) down, SUM(u.up) up FROM usage u LEFT JOIN devices d USING(mac) WHERE hour>?"
                                           " GROUP BY u.mac ORDER BY SUM(u.down)+SUM(u.up) DESC LIMIT 20", (now - 24,))
        if not mac:
            used = [v for h, v in self.store.meta("speed_used", {}).items() if int(h) > now - 24]
            out |= {"tests": {"down": sum(v[0] for v in used), "up": sum(v[1] for v in used)}, "speed": self.speed(), "devices": self.by_device([t["mac"] for t in out["top"][:5]])}
        return out
