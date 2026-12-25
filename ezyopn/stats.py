"""Statistiche: DNS, chieste a Unbound solo quando si apre la pagina, e blocchi del firewall, contati qui."""
import threading, time
from .opnsense import OpnError
from .protect import PORTS

KNOWN = {**PORTS, 25: "posta", 53: "DNS", 67: "DHCP", 68: "DHCP", 80: "web", 123: "orologio", 137: "nomi Windows", 138: "nomi Windows", 443: "web cifrato", 853: "DNS cifrato", 1900: "ricerca UPnP", 5060: "telefonia", 5353: "ricerca mDNS", 8080: "web", 8443: "web cifrato"}
REASONS = {"feeds": "Indirizzi pericolosi", "geo": "Paesi", "rule": "Le tue regole", "hold": "Pausa, blocco e quarantena", "vpn": "VPN caduta", "other": "Regole di OPNsense"}
KEEP = 120  # secondi: ogni lettura costa a OPNsense qualche secondo di lavoro


def count(x):
    try: return int(float(x or 0))
    except (TypeError, ValueError): return 0


def table(x): return x if isinstance(x, dict) else {}  # quando e' vuoto, PHP lo trasforma in una lista


class Stats:
    def __init__(self, svc): self.svc, self.store, self.fw, self.lock, self.saved = svc, svc.store, svc.fw, threading.Lock(), (0, None)

    def dns(self):
        with self.lock:
            at, old = self.saved
            if old and time.time() - at < KEEP: return old
            if not self.fw.dns_stats(): return {"off": True}
            new = self._dns()
            self.saved = (time.time(), new)
            return new

    def _dns(self):
        now, by = int(time.time() // 3600), {}
        for ts, x in self.fw.dns_hours().items():
            h, x = by.setdefault(count(ts) // 3600, [0, 0, 0, 0]), table(x)
            for i, k in enumerate(("total", "blocked", "dropped", "cached")): h[i] += count(x.get(k))
        hours = list(range(now - 23, now + 1))
        col = lambda i: [by.get(h, [0] * 4)[i] for h in hours]
        total, blocked, failed, cached = (col(i) for i in range(4))
        t, who = self.fw.dns_totals(), {}
        for part in self.fw.dns_active().values():
            for ip, x in table(part).items():
                d, name = self.svc.by_ip.get(str(ip)), str(table(x).get("hostname") or "")
                k = d["mac"] if d else "ip:" + str(ip)
                w = who.setdefault(k, {"mac": d["mac"] if d else None, "ip": str(ip), "name": name, "n": 0})
                w["n"] += count(table(x).get("count"))
        names = {r["mac"]: r for r in self.store.rows("SELECT mac, name, custom_name, vendor, ip FROM devices")}
        def top(key): return [{"site": str(d).rstrip(".")[:253], "n": count(table(x).get("total")), "list": str(table(x).get("blocklist") or "")[:80]} for d, x in list(table(t.get(key)).items())[:10]]
        try: ms = round(float(self.fw.dns_speed()) * 1000, 1)
        except (OpnError, TypeError, ValueError): ms = None
        return {"times": [h * 3600 for h in hours], "ok": [max(0, a - b - c) for a, b, c in zip(total, blocked, failed)], "blocked": blocked, "failed": failed, "total": sum(total), "cached": sum(cached), "ms": ms,
                "list_size": count(t.get("blocklist_size")), "since": count(t.get("start_time")) or None, "all": count(t.get("total")), "all_blocked": count(table(t.get("blocked")).get("total")),
                "top": top("top"), "top_blocked": top("top_blocked"), "devices": [{**w, **names.get(w["mac"], {})} for w in sorted(who.values(), key=lambda w: -w["n"])[:8]]}

    def count_reasons(self, codes):
        """Perche' il firewall ha bloccato: un totale all'ora per motivo."""
        hour = int(time.time() // 3600)
        with self.store.lock, self.store.db:
            self.store.db.execute("DELETE FROM reasons WHERE hour<?", (hour - 24 * 7,))
            for r, n in codes.items(): self.store.db.execute("INSERT INTO reasons VALUES(?,?,?) ON CONFLICT DO UPDATE SET n=n+excluded.n", (hour, r, n))

    def blocks(self, q):
        step, n = (6, 28) if q.get("range") == "week" else (1, 24)
        side = "mac=''" if q.get("side") == "net" else "mac<>''"
        last = int(time.time() // 3600) // step
        first, by = (last - n + 1) * step, {}
        for r in self.store.rows(f"SELECT hour, mac, SUM(n) n FROM blocks WHERE hour>=? AND {side} GROUP BY hour, mac", (first,)):
            if 0 <= (i := r["hour"] // step - last + n - 1) < n: by.setdefault(r["mac"], [0] * n)[i] += r["n"]
        rank = sorted(by, key=lambda m: -sum(by[m]))
        rest = [sum(by[m][i] for m in rank[5:]) for i in range(n)]
        names = {r["mac"]: r for r in self.store.rows("SELECT mac, name, custom_name, vendor, ip FROM devices")}
        dst = self.store.rows("SELECT dst, SUM(n) n FROM blocks WHERE hour>=? AND mac<>'' AND dst<>'' GROUP BY dst ORDER BY SUM(n) DESC LIMIT 8", (first,)) if side != "mac=''" else []
        known = self.svc.traffic.resolve([d["dst"] for d in dst]) if self.svc.traffic else {}
        here = {ip: d["name"] for ip, d in self.svc.by_ip.items()}
        both = {r["net"]: r["n"] for r in self.store.rows("SELECT mac='' net, SUM(n) n FROM blocks WHERE hour>=? GROUP BY mac=''", (first,))}
        return {"times": [(last - n + 1 + i) * step * 3600 for i in range(n)], "step": step * 3600, "home": both.get(0, 0), "net": both.get(1, 0),
                "devices": [{"mac": m, "n": sum(by[m]), "values": by[m] if k < 5 else None, **names.get(m, {})} for k, m in enumerate(rank[:12])], "rest": rest,
                "ports": [{**r, "name": KNOWN.get(r["port"], "")} for r in self.store.rows(f"SELECT port, SUM(n) n FROM blocks WHERE hour>=? AND {side} AND port>0 GROUP BY port ORDER BY SUM(n) DESC LIMIT 8", (first,))],
                "top": [{**d, "name": here.get(d["dst"]) or known.get(d["dst"], "")} for d in dst],
                "reasons": [{"name": REASONS.get(r["reason"], r["reason"]), "n": r["n"]} for r in self.store.rows("SELECT reason, SUM(n) n FROM reasons WHERE hour>=? GROUP BY reason ORDER BY SUM(n) DESC", (first,))]}
