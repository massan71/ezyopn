"""Orologio di casa: chi chiede l'ora a Internet la riceve da OPNsense. E l'accensione da remoto dei dispositivi."""
import logging, re, socket
from .opnsense import OpnError
from .rules import RuleError

log = logging.getLogger("clock")


def answers(server, port=123, wait=3):
    """OPNsense da' l'ora, ed e' a sua volta sincronizzato?"""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(wait)
            s.connect((server, port))
            s.send(b"\x23" + bytes(47))
            a = s.recv(200)
        return len(a) >= 48 and a[0] & 7 == 4 and a[0] >> 6 != 3 and 1 <= a[1] <= 15
    except OSError: return False


def turn_off(fw, store, _id, tag):
    if not store.meta("ntp_nat"): return
    fw.save(f"/api/firewall/d_nat/del_rule/{_id('nat:ntpall')}", {}, ok=("deleted", "not found"))
    fw.save("/api/firewall/d_nat/apply", {}, ok=None)
    fw.save(f"/api/firewall/alias/del_item/{_id('alias:' + tag + '_ntpfree')}", {}, ok=("deleted", "not found"))
    fw.save("/api/firewall/alias/reconfigure", {}, ok=("ok",))
    store.set_meta("ntp_nat", False)


class Clock:
    def __init__(self, svc): self.svc, self.store, self.answers = svc, svc.store, answers

    def save(self, b):
        c, on = self.svc.need(), b.get("on") is True
        if not c.ready: raise RuleError("OPNsense non è ancora pronto: riprova tra poco.")
        with c.lock:
            if not on: turn_off(self.svc.fw, self.store, c._id, c.tag)
            else:
                if not self.answers(self.svc.fw_ip): raise RuleError("OPNsense non dà l'ora ai dispositivi. Controlla in Services, Network Time, che sia acceso, poi riprova.")
                name, fw = c.tag + "_ntpfree", self.svc.fw
                self.store.set_meta("ntp_nat", True)
                try:
                    c._alias(name, "mac", sorted({self.svc.world().my_mac, c.plug_mac} - {""}) or ["02:00:00:00:00:00"], "possono chiedere l'ora fuori")
                    c._reload()
                    fw.save(f"/api/firewall/d_nat/set_rule/{c._id('nat:ntpall')}", {"rule": {"disabled": "0", "sequence": "3", "interface": ",".join(c.nets()), "ipprotocol": "inet", "protocol": "udp", "source": {"network": name, "not": "1"},
                            "destination": {"network": c.tag + "_local", "not": "1", "port": "123"}, "target": self.svc.fw_ip, "local-port": "123", "pass": "pass", "natreflection": "disable", "descr": "EzyOpn: orologio di casa per tutti"}})
                    fw.save("/api/firewall/d_nat/apply", {}, ok=None)
                    fw.arp()  # OPNsense risponde ancora?
                except OpnError:
                    try: turn_off(fw, self.store, c._id, c.tag)
                    except OpnError as e: log.error("orologio non ripulito: %s", e)
                    raise
        self.svc.audit("Orologio di casa per tutti: " + ("acceso" if on else "spento"), "app")
        return self.view()

    def view(self): return {"on": bool(self.store.meta("ntp_nat"))}


def magic(mac):
    if not re.fullmatch(r"([0-9a-f]{2}:){5}[0-9a-f]{2}", mac): raise RuleError("Dispositivo non valido.")
    return b"\xff" * 6 + bytes.fromhex(mac.replace(":", "")) * 16


def wake(mac, send=None):
    """Il pacchetto che accende un computer: arriva solo a chi sta nella stessa rete di EzyOpn."""
    p = magic(mac)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        for port in (9, 7, 9): (send or s.sendto)(p, ("255.255.255.255", port))
