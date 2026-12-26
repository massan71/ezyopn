"""Velocita' della linea con il Traffic Shaper di OPNsense: una coda giusta per tutti, e la linea lenta per chi si sceglie."""
import logging, socket, statistics, threading, time
from .opnsense import SHAPE_PIPES, SHAPE_QUEUES, SHAPE_RULES, OpnError
from .rules import LOCAL, RuleError

log = logging.getLogger("shaper")
BASE = "/api/trafficshaper/settings/"
SLOW = {"down": 1000, "up": 500, "delay": 80}  # kbit/s e millisecondi: i messaggi passano, i video no
SHARE = .9  # quanto della velocita' misurata si usa: la coda deve formarsi qui, non dall'operatore
KIND = {"p": "pipe", "q": "queue", "r": "rule"}


def numbers(fw, path, mine, first):
    """Un numero libero per ciascuno dei nostri: quelli di altri non si toccano."""
    used = {str(r.get("number")) for r in fw.table(path) if r.get("uuid") not in mine}
    free = (str(n) for n in range(first, 65000) if str(n) not in used)
    return [next(free) for _ in mine]


def write(fw, store, _id, key, want):
    """Porta OPNsense agli oggetti voluti: {nome: corpo}, dove il nome comincia per p, q o r. Prima di togliere un condotto si toglie chi lo usa."""
    have = store.meta(key) or []
    if not want and not have: return
    store.set_meta(key, sorted(set(have) | set(want)))
    for k in "pqr":
        for n in want:
            if n[0] == k: fw.save(f"{BASE}set_{KIND[k]}/{_id('shape:' + n)}", {KIND[k]: want[n]})
    for k in "rqp":
        for n in have:
            if n[0] == k and n not in want: fw.save(f"{BASE}del_{KIND[k]}/{_id('shape:' + n)}", {}, ok=("deleted", "not found"))
    fw.save("/api/trafficshaper/service/reconfigure", {}, ok=("ok",), timeout=120)
    store.set_meta(key, sorted(want))


def rule(seq, nic, way, target, about, source="any", source_not="0", destination="any", destination_not="0"):
    return {"enabled": "1", "sequence": str(seq), "interface": nic, "interface2": "", "proto": "ip", "source": source, "source_not": source_not, "src_port": "any", "destination": destination, "destination_not": destination_not, "dst_port": "any",
            "direction": way, "target": target, "description": "EzyOpn: " + about}


def slow(fw, store, _id, places):
    """places: {rete: [indirizzi]}. Ogni dispositivo ha il suo condotto stretto, in entrambe le direzioni. La rete di casa resta veloce."""
    if not places: return write(fw, store, _id, "shape_slow", {})
    want, local = {}, ",".join(LOCAL)
    n_ = numbers(fw, SHAPE_PIPES, [_id(f"shape:p-slow-{w}") for w in ("down", "up")], 9101)
    for i, (way, mask) in enumerate((("down", "dst-ip"), ("up", "src-ip"))):
        n = f"p-slow-{way}"
        want[n] = {"number": n_[i], "enabled": "1", "bandwidth": str(SLOW[way]), "bandwidthMetric": "Kbit", "mask": mask, "delay": str(SLOW["delay"]), "description": f"EzyOpn: linea lenta, {'arrivo' if way == 'down' else 'invio'}"}
    for i, (nic, ips) in enumerate(sorted(places.items())):
        who = ",".join(ips)
        want[f"r-slow-{nic}-down"] = rule(10 + 2 * i, nic, "out", _id("shape:p-slow-down"), "linea lenta", source=local, source_not="1", destination=who)
        want[f"r-slow-{nic}-up"] = rule(11 + 2 * i, nic, "in", _id("shape:p-slow-up"), "linea lenta", source=who, destination=local, destination_not="1")
    write(fw, store, _id, "shape_slow", want)


def turn_off(fw, store, _id):
    for k in ("shape_slow", "shape_fluid"): write(fw, store, _id, k, {})


def online():
    """Internet risponde da qui?"""
    for host in ("1.1.1.1", "9.9.9.9", "8.8.8.8"):
        try:
            with socket.create_connection((host, 443), 4): return True
        except OSError: pass
    return False


class Fluid:
    """«Linea fluida»: FQ-CoDel in entrata e in uscita. Un download non fa piu' scattare le videochiamate."""
    def __init__(self, svc):
        self.svc, self.store, self.fw, self.step, self.error, self.online = svc, svc.store, svc.fw, "", None, online

    def settings(self): return {"on": False, "down": 0, "up": 0, **self.svc.house.settings()["fluid"]}

    def measured(self):
        """La velocita' tipica delle ultime prove, in Mbit/s. Da accesa non serve piu': misurerebbe il nostro limite."""
        last = (self.store.meta("speed", []) or [])[-6:]
        return {k: int(statistics.median(x[k] for x in last) / 1e6) for k in ("down", "up")} if last else None

    def save(self, b):
        c, s = self.svc.need(), self.settings()
        if self.step: raise RuleError("Sto già applicando un cambio: aspetta qualche secondo.")
        for k in ("down", "up"):
            if k in b:
                try: s[k] = int(b[k])
                except (TypeError, ValueError): raise RuleError("Scrivi la velocità in Mbit al secondo, per esempio 900.") from None
        if "on" in b: s["on"] = b["on"] is True
        if s["on"] and not (1 <= s["down"] <= 10_000 and 1 <= s["up"] <= 10_000): raise RuleError("La velocità va da 1 a 10000 Mbit al secondo. Se non la sai, fai prima una prova.")
        if not c.ready: raise RuleError("OPNsense non è ancora pronto: riprova tra poco.")
        self.step, self.error = "Comincio", None
        threading.Thread(target=self._go, args=(s,), daemon=True, name="fluid").start()
        return {"ok": True}

    def want(self, s):
        if not s["on"]: return {}
        i, wan, out = self.svc.control._id, self.svc.control.wan, {}
        ps, qs = (numbers(self.fw, path, [i(f"shape:{k}-fluid-{w}") for w in ("down", "up")], 9111) for path, k in ((SHAPE_PIPES, "p"), (SHAPE_QUEUES, "q")))
        for n, (way, side, about) in enumerate((("down", "in", "arrivo"), ("up", "out", "invio"))):
            p, q = f"p-fluid-{way}", f"q-fluid-{way}"
            out[p] = {"number": ps[n], "enabled": "1", "bandwidth": str(int(s[way] * 1000 * SHARE)), "bandwidthMetric": "Kbit", "mask": "none", "scheduler": "fq_codel", "codel_ecn_enable": "1", "description": f"EzyOpn: linea fluida, {about}"}
            out[q] = {"number": qs[n], "enabled": "1", "pipe": i("shape:" + p), "weight": "100", "mask": "none", "description": f"EzyOpn: linea fluida, {about}"}
            out[f"r-fluid-{way}"] = rule(500 + n, wan, side, i("shape:" + q), f"linea fluida, {about}")
        return out

    def _go(self, s):
        old = self.settings()
        try:
            with self.svc.control.lock:
                if s["on"]:
                    ours = {self.svc.control._id("shape:" + n) for k in ("shape_slow", "shape_fluid") for n in self.store.meta(k) or []}
                    if any(str(r.get("enabled", "1")) == "1" and r.get("uuid") not in ours for r in self.fw.table(SHAPE_RULES)): raise RuleError("In OPNsense ci sono già regole del Traffic Shaper create a mano. Toglile in Firewall, Shaper, Rules, poi riprova.")
                before = self.online()
                self.step = "Aggiorno la linea"
                put = lambda x: write(self.fw, self.store, self.svc.control._id, "shape_fluid", self.want(x))
                try:
                    put(s)
                    self.step = "Controllo che la casa navighi"
                    self.fw.arp()
                    if before and not any(self.online() or time.sleep(1) for _ in range(5)): raise OpnError("Internet non rispondeva più")
                except OpnError as e:
                    self.step = "Torno a com'era"
                    try: put(old)
                    except OpnError as x: log.error("linea fluida non ripristinata: %s", x)
                    raise OpnError(f"Tornato tutto come prima: {e}") from None
            self.svc.house.change(fluid=s)
            self.svc.audit(f"Linea fluida accesa, {s['down']} e {s['up']} Mbit/s" if s["on"] else "Linea fluida spenta", "app")
        except (OpnError, RuleError) as e: self.error = str(e)
        except Exception as e:
            log.exception("linea fluida")
            self.error = str(e)
        finally: self.step = ""

    def view(self): return {**self.settings(), "step": self.step, "error": self.error, "measured": self.measured()}
