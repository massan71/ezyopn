"""Qualita' della linea: quanto ci mette un collegamento verso due indirizzi sempre accesi."""
import logging, socket, threading, time

log = logging.getLogger("line")
HOSTS = ["1.1.1.1", "8.8.8.8"]
SLOT = 300


def probe(host, port=443, timeout=3):
    t = time.perf_counter()
    try:
        with socket.create_connection((host, port), timeout=timeout): return (time.perf_counter() - t) * 1000
    except OSError: return None


class Line(threading.Thread):
    def __init__(self, cfg, store, stop, tell, probe=probe):
        super().__init__(daemon=True, name="line")
        self.hosts, self.store, self.stop, self.tell, self.probe = cfg.get("hosts") or HOSTS, store, stop, tell, probe
        self.bad = self.down = None
        if o := store.one("SELECT * FROM outages WHERE stop IS NULL ORDER BY id DESC"): self.down = o["id"]  # il servizio si era fermato durante un guasto

    def step(self, now=None):
        now = now or time.time()
        got = [self.probe(h) for h in self.hosts]
        good = [g for g in got if g is not None]
        self.store.write("INSERT INTO line VALUES(?,?,?,?,?) ON CONFLICT DO UPDATE SET tries=tries+excluded.tries, lost=lost+excluded.lost, ms=ms+excluded.ms, worst=max(worst,excluded.worst)",
                         (int(now // SLOT), len(got), len(got) - len(good), sum(good), max(good, default=0)))
        if good:
            if self.down:
                o = self.store.one("SELECT * FROM outages WHERE id=?", (self.down,))
                self.store.write("UPDATE outages SET stop=? WHERE id=?", (now, self.down))
                self.down = None
                self.tell(False, o["start"], now)
            self.bad = None
        else:
            self.bad = self.bad or (now, 0)
            self.bad = (self.bad[0], self.bad[1] + 1)
            if self.bad[1] >= 3 and not self.down:
                self.down = self.store.insert("INSERT INTO outages(start) VALUES(?)", (self.bad[0],))
                self.tell(True, self.bad[0], None)
        return bool(good)

    def run(self):
        self.store.write("DELETE FROM line WHERE slot<?", (int(time.time() // SLOT) - 288 * 30,))
        while not self.stop.is_set():
            try: ok = self.step()
            except Exception: ok = True; log.exception("misura della linea")
            self.stop.wait(30 if ok else 10)

    def view(self):
        now = int(time.time() // SLOT)
        rows = {r["slot"]: r for r in self.store.rows("SELECT * FROM line WHERE slot>?", (now - 288,))}
        hours = []
        for h in range(23, -1, -1):
            x = [rows[s] for s in range(now - h * 12 - 11, now - h * 12 + 1) if s in rows]
            tries, lost = sum(r["tries"] for r in x), sum(r["lost"] for r in x)
            hours.append({"t": (now - h * 12 - 11) * SLOT, "ms": round(sum(r["ms"] for r in x) / (tries - lost), 1) if tries > lost else None, "lost": lost, "tries": tries})
        tries, lost = sum(h["tries"] for h in hours), sum(h["lost"] for h in hours)
        ok = [r for r in rows.values() if r["tries"] > r["lost"]]
        return {"down": bool(self.down), "ms": round(sum(r["ms"] for r in ok) / sum(r["tries"] - r["lost"] for r in ok), 1) if ok else None, "worst": round(max((r["worst"] for r in ok), default=0), 1) or None,
                "loss": round(100 * lost / tries, 1) if tries else None, "hours": hours, "outages": self.store.rows("SELECT * FROM outages ORDER BY id DESC LIMIT 20")}
