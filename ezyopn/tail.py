"""Entrare in casa da fuori con Tailscale, tramite il plugin os-tailscale di OPNsense. Nessuna chiave passa da qui: l'accesso si fa sul sito di Tailscale."""
import ipaddress, logging, threading, time
from datetime import datetime
from .inventory import clean
from .opnsense import OpnError
from .rules import RuleError

log = logging.getLogger("tail")
MAX, EVERY, SOON = 5, 300, 7 * 86400
LOGIN = "https://login.tailscale.com/"


def stamp(t):
    """Data di Go in secondi; None se manca o e' quella vuota."""
    try: x = datetime.fromisoformat(str(t)[:19] + "+00:00").timestamp()
    except (ValueError, OverflowError): return None
    return x if x > 1e9 else None


def network(text):
    try: n = ipaddress.ip_network(str(text).strip(), strict=False)
    except ValueError: raise RuleError(f"Rete non valida: «{str(text)[:40]}». Per esempio: 192.168.1.0/24") from None
    if n.version != 4 or not n.is_private or not 16 <= n.prefixlen <= 32 or n.is_loopback or n.is_link_local: raise RuleError("Si possono condividere solo reti di casa, per esempio 192.168.1.0/24.")
    return str(n)


def turn_off(fw, store, ident):
    """Spegne Tailscale e riporta com'erano le impostazioni toccate da EzyOpn."""
    was = store.meta("ts_was") or {}
    fw.save("/api/tailscale/settings/set", {"settings": {"enabled": "0", **{k: was[k] for k in ("acceptDNS", "advertiseExitNode") if k in was}}})
    for i in range(MAX): fw.save(f"/api/tailscale/settings/del_subnet/{ident(f'ts:{i}')}", {}, ok=("deleted", "not found"))
    fw.save("/api/tailscale/service/reconfigure", {}, ok=("ok", "failed"), timeout=90)
    for k in ("ts_was", "ts_seen", "ts_peers"): store.set_meta(k, None)


class Tailscale(threading.Thread):
    def __init__(self, svc):
        super().__init__(daemon=True, name="tail")
        self.svc, self.store, self.fw, self.lock = svc, svc.store, svc.fw, threading.Lock()

    def _status(self):
        r = self.fw.tail_status()
        return r if isinstance(r, dict) and r.get("BackendState") else {}

    def _suggest(self):
        out = []
        for ip in [self.svc.fw_ip, *self.svc.by_ip]:
            a = ipaddress.ip_address(ip.split("%")[0])
            if a.version == 4 and a.is_private and not a.is_loopback and not a.is_link_local and (n := str(ipaddress.ip_network(f"{a}/24", strict=False))) not in out: out.append(n)
        return out[:MAX]

    def view(self):
        try: s = self.fw.tail_settings()
        except OpnError as e:
            if "HTTP 404" in str(e): return {"state": "missing"}
            if "HTTP 403" in str(e): return {"state": "denied"}
            raise
        nets, mine = s["nets"], {self.svc.control._id(f"ts:{i}") for i in range(MAX)}
        out = {"state": "off", "nets": list(nets.values()), "others": [n for i, n in nets.items() if i not in mine], "exit": s["exit"], "suggest": self._suggest(), "own": self.store.meta("ts_was") is not None}
        if not s["on"]: return out
        t = self._status()
        me, state = t.get("Self") or {}, t.get("BackendState")
        url = str(t.get("AuthURL") or "")
        out |= {"state": {"Running": "ready", "NeedsLogin": "login", "NeedsMachineAuth": "approve", "Stopped": "stopped", None: "down"}.get(state, "starting"), "url": url if url.startswith(LOGIN) else None}
        if out["state"] != "ready": return out
        self.store.set_meta("ts_seen", True)
        given = {str(x) for k in ("PrimaryRoutes", "AllowedIPs") for x in me.get(k) or []}
        peer = lambda p: {"name": clean(str(p.get("DNSName") or "").split(".")[0] or p.get("HostName"), 60), "ip": clean((p.get("TailscaleIPs") or [""])[0], 45), "os": clean(p.get("OS"), 20)}
        return {**out, "me": {**peer(me), "expires": stamp(me.get("KeyExpiry")), "online": bool(me.get("Online"))}, "waiting": [n for n in nets.values() if n not in given], "exit_ok": bool(me.get("ExitNodeOption")),
                "peers": sorted(({**peer(p), "online": bool(p.get("Online")), "seen": stamp(p.get("LastSeen")), "direct": bool(p.get("CurAddr"))} for p in (t.get("Peer") or {}).values() if not p.get("ShareeNode")), key=lambda p: (not p["online"], p["name"]))[:100]}

    def save(self, b):
        c = self.svc.need()
        with self.lock, c.lock:
            c._need()
            s = self.fw.tail_settings()
            if b.get("on") is not True:
                turn_off(self.fw, self.store, c._id)
                self.svc.audit("Tailscale: spento", "app")
                return {"ok": True}
            want = list(dict.fromkeys(network(n) for n in b.get("nets") or []))
            if len(want) > MAX: raise RuleError(f"Al massimo {MAX} reti.")
            if self.store.meta("ts_was") is None: self.store.set_meta("ts_was", {"acceptDNS": s["dns"], "advertiseExitNode": "1" if s["exit"] else "0"})
            # il DNS di Tailscale non deve prendere il posto di quello del firewall, che serve tutta la casa
            self.fw.save("/api/tailscale/settings/set", {"settings": {"enabled": "1", "advertiseExitNode": "1" if b.get("exit") is True else "0", **({} if s["on"] else {"acceptDNS": "0"})}})
            ids = [c._id(f"ts:{i}") for i in range(MAX)]
            want = [n for n in want if n not in {x for i, x in s["nets"].items() if i not in ids}]
            for i, ident in enumerate(ids):
                if i < len(want): self.fw.save(f"/api/tailscale/settings/set_subnet/{ident}", {"subnet4": {"subnet": want[i], "description": "EzyOpn: rete di casa"}})
                elif ident in s["nets"]: self.fw.save(f"/api/tailscale/settings/del_subnet/{ident}", {}, ok=("deleted", "not found"))
            # prima dell'accesso l'avvio risulta «failed», ma il servizio e' partito: lo dice poi lo stato
            self.fw.save("/api/tailscale/service/reconfigure", {}, ok=("ok", "failed"), timeout=90)
        self.svc.audit(f"Tailscale: acceso, {', '.join(want) or 'nessuna rete condivisa'}" + (", uscita da casa" if b.get("exit") is True else ""), "app")
        return {"ok": True}

    def tick(self):
        """Avvisa se nella VPN entra un dispositivo nuovo, e prima che l'accesso di OPNsense scada."""
        if not self.store.meta("ts_seen"): return
        t = self._status()
        if t.get("BackendState") != "Running": return
        now = {str(p.get("ID") or k): clean(str(p.get("DNSName") or "").split(".")[0] or p.get("HostName"), 60) for k, p in (t.get("Peer") or {}).items() if not p.get("ShareeNode")}
        known = self.store.meta("ts_peers")
        for i, name in now.items():
            if known is not None and i not in known: self.svc.alarm("vpn", None, f"Nuovo dispositivo nella VPN Tailscale: {name}. Se non è tuo, toglilo subito da login.tailscale.com", page="vpn")
        self.store.set_meta("ts_peers", sorted(set(known or []) | now.keys()))
        end = stamp((t.get("Self") or {}).get("KeyExpiry"))
        if end and end - time.time() < SOON: self.svc.habits.tell("tail-key", None, f"L'accesso di OPNsense a Tailscale scade il {datetime.fromtimestamp(end, self.svc.tz).strftime('%d/%m')}: dopo non potrai più entrare da fuori. Su login.tailscale.com scegli «Disable key expiry»", days=2, kind="vpn")

    def run(self):
        while not self.svc.stop.wait(EVERY):
            try: self.tick()
            except OpnError as e: log.debug("tailscale: %s", e)
            except Exception: log.exception("tailscale")
