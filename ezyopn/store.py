"""Stato su SQLite: dispositivi, allarmi e coda verso il SIEM."""
import json, sqlite3, threading, time

SCHEMA = """
CREATE TABLE IF NOT EXISTS devices(mac TEXT PRIMARY KEY, ip TEXT, name TEXT, vendor TEXT, interface TEXT,
  online INTEGER, random_mac INTEGER, first_seen REAL, last_seen REAL);
CREATE TABLE IF NOT EXISTS alarms(id INTEGER PRIMARY KEY, ts REAL, kind TEXT, mac TEXT, message TEXT);
CREATE TABLE IF NOT EXISTS queue(id INTEGER PRIMARY KEY AUTOINCREMENT, event TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS sessions(sid TEXT PRIMARY KEY, expires REAL);
CREATE TABLE IF NOT EXISTS blocks(hour INTEGER, mac TEXT, dst TEXT, port INTEGER, n INTEGER,
  PRIMARY KEY(hour, mac, dst, port)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS holds(mac TEXT PRIMARY KEY, mode TEXT, until REAL);
CREATE TABLE IF NOT EXISTS rules(id INTEGER PRIMARY KEY AUTOINCREMENT, spec TEXT, active INTEGER, applied INTEGER, trial_until REAL, created REAL);
CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY, ts REAL, who TEXT, message TEXT);
CREATE TABLE IF NOT EXISTS usage(hour INTEGER, mac TEXT, dst TEXT, down INTEGER, up INTEGER, PRIMARY KEY(hour, mac, dst)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS rate(ts INTEGER PRIMARY KEY, down INTEGER, up INTEGER);
CREATE TABLE IF NOT EXISTS geo(hour INTEGER, mac TEXT, dst TEXT, n INTEGER, PRIMARY KEY(hour, mac, dst)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS threats(hour INTEGER, cat TEXT, mac TEXT, text TEXT, other TEXT, detail TEXT, n INTEGER, ts REAL, PRIMARY KEY(hour, cat, mac, text, other, detail)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS sites(hour INTEGER, mac TEXT, host TEXT, blocked INTEGER, n INTEGER, ts REAL, why TEXT, policy TEXT, PRIMARY KEY(hour, mac, host, blocked)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS reasons(hour INTEGER, reason TEXT, n INTEGER, PRIMARY KEY(hour, reason)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS fingers(mac TEXT PRIMARY KEY, fp TEXT, vendor TEXT, ts REAL) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS trap(id TEXT PRIMARY KEY, first REAL, last REAL, ip TEXT, mac TEXT, inside INTEGER, cc TEXT, verdict TEXT, n INTEGER, data TEXT, told INTEGER) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS knocks(hour INTEGER, ip TEXT, port INTEGER, n INTEGER, PRIMARY KEY(hour, ip, port)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS hosts(mac TEXT PRIMARY KEY, name TEXT, ts REAL) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS kinds(sig TEXT PRIMARY KEY, name TEXT, kind TEXT, score INTEGER, ts REAL) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS scans(id INTEGER PRIMARY KEY AUTOINCREMENT, mac TEXT, ts REAL, state TEXT, ports TEXT, found TEXT, error TEXT, secs INTEGER, logins INTEGER);
CREATE TABLE IF NOT EXISTS apps(hour INTEGER, who TEXT, app TEXT, down INTEGER, up INTEGER, secs INTEGER, PRIMARY KEY(hour, who, app)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS habits(mac TEXT, net TEXT, first REAL, last REAL, PRIMARY KEY(mac, net)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS daily(day TEXT, mac TEXT, down INTEGER, up INTEGER, PRIMARY KEY(day, mac)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS active(day TEXT, who TEXT, secs INTEGER, PRIMARY KEY(day, who)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS groups(id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT, daily INTEGER, sched TEXT, pause_until REAL, extra_until REAL);
CREATE TABLE IF NOT EXISTS members(gid INTEGER, mac TEXT, PRIMARY KEY(gid, mac)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS line(slot INTEGER PRIMARY KEY, tries INTEGER, lost INTEGER, ms REAL, worst REAL);
CREATE TABLE IF NOT EXISTS outages(id INTEGER PRIMARY KEY, start REAL, stop REAL);
CREATE TABLE IF NOT EXISTS phone(id INTEGER PRIMARY KEY, number TEXT, start REAL, stop REAL);
CREATE TABLE IF NOT EXISTS briefs(day TEXT PRIMARY KEY, ts REAL, text TEXT, facts TEXT);
CREATE TABLE IF NOT EXISTS proposals(id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, kind TEXT, body TEXT, sentence TEXT, reason TEXT, state TEXT);
CREATE TABLE IF NOT EXISTS inquiries(id INTEGER PRIMARY KEY AUTOINCREMENT, alarm INTEGER, ts REAL, state TEXT, model TEXT, usd REAL, result TEXT, error TEXT);
CREATE TABLE IF NOT EXISTS rounds(id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, why TEXT, state TEXT, model TEXT, usd REAL, steps INTEGER, result TEXT, error TEXT);
CREATE TABLE IF NOT EXISTS signal(ts INTEGER, ap TEXT, q INTEGER, weak INTEGER, n INTEGER, PRIMARY KEY(ts, ap)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS air(ts INTEGER, ap TEXT, band TEXT, channel TEXT, busy INTEGER, PRIMARY KEY(ts, ap, band)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS census(mac TEXT PRIMARY KEY, ts REAL, ports TEXT, ever TEXT, fresh TEXT, alive INTEGER) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS faces(ip TEXT PRIMARY KEY, host TEXT, sure INTEGER, ts REAL, sent REAL, step INTEGER) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS reputation(target TEXT PRIMARY KEY, ts REAL, bad INTEGER, odd INTEGER, total INTEGER, names TEXT) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v TEXT);
"""


class Store:
    def __init__(self, path, max_queue=200_000):
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.executescript(SCHEMA)
        for table, col, kind in (("alarms", "handled", "INTEGER DEFAULT 0"), ("alarms", "mute", "TEXT DEFAULT ''"), ("alarms", "about", "TEXT DEFAULT ''"), ("alarms", "parent", "INTEGER DEFAULT 0"), ("alarms", "hints", "TEXT DEFAULT ''"), ("devices", "custom_name", "TEXT DEFAULT ''"), ("devices", "note", "TEXT DEFAULT ''"), ("groups", "soft", "INTEGER DEFAULT 0"), ("devices", "guess", "TEXT DEFAULT ''"), ("devices", "guess_kind", "TEXT DEFAULT ''"), ("devices", "guess_score", "INTEGER DEFAULT 0"), ("devices", "guess_from", "TEXT DEFAULT ''"), ("sessions", "fresh", "REAL DEFAULT 0"),
                                 ("devices", "quarantine", "INTEGER DEFAULT 0"), ("devices", "name_from", "TEXT DEFAULT ''"), ("devices", "called", "TEXT DEFAULT ''"), ("devices", "safe", "INTEGER DEFAULT 0"), ("devices", "p2p", "INTEGER DEFAULT 0"), ("rules", "last_hit", "REAL"), ("geo", "country", "TEXT DEFAULT ''")):
            if col not in {r[1] for r in self.db.execute(f"PRAGMA table_info({table})")}:  # aggiorna i dati della 0.1
                self.db.execute(f"ALTER TABLE {table} ADD COLUMN {col} {kind}")
        self.db.commit()
        self.lock = threading.RLock()
        self.seen_hour, self.seen = 0, {}
        self.max_queue = max_queue
        self.dropped = 0

    def rows(self, sql, args=()):
        with self.lock:
            return [dict(r) for r in self.db.execute(sql, args)]

    def meta(self, k, default=None):
        r = self.one("SELECT v FROM meta WHERE k=?", (k,))
        return json.loads(r["v"]) if r else default

    def set_meta(self, k, v):
        self.write("INSERT INTO meta VALUES(?,?) ON CONFLICT DO UPDATE SET v=excluded.v", (k, json.dumps(v)))

    def sync(self, found, quarantine=False):
        """Aggiorna i dispositivi. Restituisce quelli mai visti (nessuno al primo avvio)."""
        now, new = time.time(), []
        with self.lock, self.db:
            baseline = not self.db.execute("SELECT 1 FROM meta WHERE k='baseline'").fetchone()
            known = {r[0] for r in self.db.execute("SELECT mac FROM devices")}
            self.db.execute("UPDATE devices SET online=0")
            for d in found:
                if d["mac"] in known:
                    self.db.execute(
                        "UPDATE devices SET ip=?, called=CASE WHEN ?='' THEN called ELSE ? END, name_from=CASE WHEN ?='' THEN name_from ELSE ? END, name=CASE WHEN ?='' THEN name ELSE ? END, interface=?,"
                        " online=?, last_seen=CASE WHEN ? THEN ? ELSE last_seen END WHERE mac=?",
                        (d["ip"], d["name"], d.get("called", ""), d["name"], d.get("name_from", ""), d["name"], d["name"], d["interface"], d["online"], d["online"], now, d["mac"]))
                else:
                    self.db.execute("INSERT INTO devices(mac,ip,name,vendor,interface,online,random_mac,first_seen,last_seen,name_from,called) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                                    (d["mac"], d["ip"], d["name"], d["vendor"], d["interface"], d["online"],
                                     d["random_mac"], now, now, d.get("name_from", ""), d.get("called", "")))
                    if not baseline:
                        new.append(d)
                        if quarantine: self.db.execute("UPDATE devices SET quarantine=1 WHERE mac=?", (d["mac"],))
            if baseline and found:
                self.db.execute("INSERT INTO meta VALUES('baseline',?)", (str(now),))
        return new

    def one(self, sql, args=()):
        r = self.rows(sql, args)
        return r[0] if r else None

    def write(self, sql, args=()):
        with self.lock, self.db:
            return self.db.execute(sql, args).rowcount

    def insert(self, sql, args=()):
        with self.lock, self.db:
            return self.db.execute(sql, args).lastrowid

    def add_session(self, sid, expires):
        self.write("DELETE FROM sessions WHERE expires<?", (time.time(),))
        self.write("INSERT INTO sessions(sid,expires,fresh) VALUES(?,?,?)", (sid, expires, time.time()))

    def has_session(self, sid):
        return self.one("SELECT 1 FROM sessions WHERE sid=? AND expires>?", (sid, time.time())) is not None

    def fresh_session(self, sid, age):
        return self.one("SELECT 1 FROM sessions WHERE sid=? AND fresh>?", (sid, time.time() - age)) is not None

    def renew_session(self, sid):
        self.write("UPDATE sessions SET fresh=? WHERE sid=?", (time.time(), sid))

    def del_session(self, sid):
        self.write("DELETE FROM sessions WHERE sid=?", (sid,))

    def count_blocks(self, items):
        """items: (mac, destinazione, porta). Oltre 300 destinazioni l'ora per dispositivo si sommano in una riga."""
        hour = int(time.time() // 3600)
        with self.lock, self.db:
            if hour != self.seen_hour:
                self.seen_hour, self.seen = hour, {}
                self.db.execute("DELETE FROM blocks WHERE hour<?", (hour - 24 * 7,))
            for mac, dst, port in items:
                s = self.seen.setdefault(mac, set())
                if not mac: dst = ""  # da fuori interessa solo quale porta cercano
                if (dst, port) not in s and len(s) >= 300: dst, port = "", 0
                s.add((dst, port))
                self.db.execute("INSERT INTO blocks VALUES(?,?,?,?,1) ON CONFLICT DO UPDATE SET n=n+1", (hour, mac, dst, port))

    def count_geo(self, items):
        """Collegamenti fermati dal blocco per paese: (mac, destinazione, paese)."""
        hour = int(time.time() // 3600)
        with self.lock, self.db:
            self.db.execute("DELETE FROM geo WHERE hour<?", (hour - 24 * 7,))
            for mac, dst, country in items: self.db.execute("INSERT INTO geo(hour,mac,dst,country,n) VALUES(?,?,?,?,1) ON CONFLICT DO UPDATE SET n=n+1", (hour, mac, dst, country))

    def push(self, events):
        with self.lock, self.db:
            self.db.executemany("INSERT INTO queue(event) VALUES(?)",
                                [(json.dumps(e, ensure_ascii=False),) for e in events])
            extra = self.db.execute("SELECT COUNT(*) FROM queue").fetchone()[0] - self.max_queue
            if extra > 0:  # disco protetto: si perdono i piu' vecchi, e si contano
                self.db.execute("DELETE FROM queue WHERE id IN (SELECT id FROM queue ORDER BY id LIMIT ?)", (extra,))
                self.dropped += extra

    def peek(self, n=200):
        with self.lock:
            return [(r[0], json.loads(r[1])) for r in
                    self.db.execute("SELECT id,event FROM queue ORDER BY id LIMIT ?", (n,))]

    def ack(self, ids):
        with self.lock, self.db:
            self.db.executemany("DELETE FROM queue WHERE id=?", [(i,) for i in ids])

    def queued(self):
        return self.rows("SELECT COUNT(*) n FROM queue")[0]["n"]
