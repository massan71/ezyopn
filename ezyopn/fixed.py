"""IP fisso per un dispositivo: una riserva nel server DHCP di OPNsense, Kea o Dnsmasq. Le riserve fatte a mano si leggono e non si toccano."""
import ipaddress, logging
from .opnsense import DHCP_RANGES, DHCP_RESERVED, DHCP_RUNS, OpnError
from .rules import RuleError

log = logging.getLogger("fixed")
PLACE = {"kea": ("/api/kea/dhcpv4/", "reservation"), "dnsmasq": ("/api/dnsmasq/settings/", "host")}
PERMIT = {"kea": "Services: DHCP: Kea(v4)", "dnsmasq": "Services: Dnsmasq DNS/DHCP: Settings"}


def _drop(fw, kind, uuid):
    base, name = PLACE[kind]
    fw.save(f"{base}del_{name}/{uuid}", {}, ok=("deleted", "not found"))


def _apply(fw, kind): fw.save(f"/api/{kind}/service/reconfigure", {}, ok=("ok",), timeout=90)


def turn_off(fw, store, _id):
    """Toglie le riserve create da qui."""
    made = store.meta("fixed") or {}
    for mac, kind in made.items(): _drop(fw, kind, _id("fixed:" + mac))
    for kind in set(made.values()): _apply(fw, kind)
    store.set_meta("fixed", {})


class Fixed:
    def __init__(self, svc): self.svc, self.store, self.fw = svc, svc.store, svc.fw

    def kind(self):
        """Quale server DHCP lavora: quello scritto nella configurazione, altrimenti quello acceso."""
        if self.fw.dhcp in PLACE: return self.fw.dhcp
        denied = None
        for k in PLACE:
            try:
                if self.fw.get(DHCP_RUNS[k]).get("status") == "running" and (k == "kea" or self.ranges(k)): return k
            except OpnError as e: denied = denied or ("403" in str(e) and e) or None
        if denied: raise denied
        return None

    def ranges(self, kind):
        """[(rete, uuid)] servite dal DHCP."""
        out = []
        for r in self.fw.table(DHCP_RANGES[kind]):
            try:
                if kind == "kea": out.append((ipaddress.IPv4Network(r["subnet"]), r["uuid"]))
                else: out.append((ipaddress.IPv4Interface(f"{r['start_addr']}/{r.get('subnet_mask') or 24}").network, r["uuid"]))
            except (ValueError, KeyError): pass  # IPv6, o un intervallo incompleto
        return out

    def rows(self, kind):
        """[(uuid, {mac}, ip)] di tutte le riserve."""
        a, b = ("hw_address", "ip_address") if kind == "kea" else ("hwaddr", "ip")
        return [(r.get("uuid"), {m.strip().lower().replace("-", ":") for m in str(r.get(a) or "").split(",") if m.strip()}, next((x.strip() for x in str(r.get(b) or "").split(",") if ":" not in x), "")) for r in self.fw.table(DHCP_RESERVED[kind])]

    def view(self, mac):
        try:
            k = self.kind()
            if not k: return {"state": "none"}
            uuid, _, ip = next((r for r in self.rows(k) if mac in r[1]), (None, None, ""))
            return {"state": "ok", "ip": ip, "mine": uuid == self.svc.control._id("fixed:" + mac) if uuid else None}
        except OpnError as e: return {"state": "denied" if "403" in str(e) else "error", "need": PERMIT.get(self.fw.dhcp, " oppure ".join(PERMIT.values())), "error": str(e)}

    def save(self, b):
        c, mac = self.svc.need(), str(b["mac"]).lower()
        if not c.ready: raise RuleError("OPNsense non è ancora pronto: riprova tra poco.")
        w = self.svc.world()
        d = w.devices.get(mac)
        if not d: raise RuleError("Dispositivo non conosciuto.")
        if mac == w.my_mac: raise RuleError("È EzyOpn: il suo indirizzo si cambia da Impostazioni, Indirizzo di EzyOpn.")
        with c.lock:
            kind, uid = self.kind(), c._id("fixed:" + mac)
            if not kind: raise RuleError("In OPNsense non trovo un server DHCP Kea o Dnsmasq acceso.")
            rows = self.rows(kind)
            old = next((r for r in rows if mac in r[1]), None)
            if old and old[0] != uid: raise RuleError(f"Ha già un indirizzo fisso, {old[2] or 'senza IP'}, impostato a mano in OPNsense: cambialo da lì.")
            made = self.store.meta("fixed") or {}
            if b.get("ip") is None:
                _drop(self.fw, kind, uid)
                _apply(self.fw, kind)
                self.store.set_meta("fixed", {k: v for k, v in made.items() if k != mac})
                self.svc.audit(f"Indirizzo non più fisso: {w.name(mac)}", "app")
                return {"ok": True}
            try: ip = ipaddress.IPv4Address(str(b["ip"]).strip())
            except ValueError: raise RuleError("Indirizzo non valido. Per esempio: 192.168.1.50") from None
            nets = self.ranges(kind)
            net, sub = next(((n, u) for n, u in nets if ip in n), (None, None))
            if not net or ip in (net.network_address, net.broadcast_address): raise RuleError("Questo indirizzo non è in una rete servita dal DHCP.")
            try: here = ipaddress.ip_address(d["ip"]) in net
            except ValueError: here = True
            if not here: raise RuleError(f"Il dispositivo adesso è in un'altra rete: scegli un indirizzo vicino a {d['ip']}.")
            if str(ip) == self.svc.fw_ip: raise RuleError("È l'indirizzo di OPNsense.")
            if any(r[2] == str(ip) and r[0] != uid for r in rows): raise RuleError("È già riservato a un altro dispositivo.")
            for m, x in w.devices.items():
                if m != mac and x["ip"] == str(ip) and x["online"]: raise RuleError(f"Lo sta usando {w.name(m)}.")
            about = f"EzyOpn: {w.name(mac)}"
            body = {"reservation": {"subnet": sub, "ip_address": str(ip), "hw_address": mac, "description": about}} if kind == "kea" else {"host": {"hwaddr": mac, "ip": str(ip), "descr": about}}
            base, name = PLACE[kind]
            self.store.set_meta("fixed", {**made, mac: kind})
            try:
                self.fw.save(f"{base}set_{name}/{uid}", body)
                _apply(self.fw, kind)
            except OpnError:
                try:
                    if old: self.fw.save(f"{base}set_{name}/{uid}", {name: {**body[name], "ip_address" if kind == "kea" else "ip": old[2]}})
                    else: _drop(self.fw, kind, uid)
                    _apply(self.fw, kind)
                    if not old: self.store.set_meta("fixed", made)
                except OpnError as e: log.error("riserva non ripulita: %s", e)
                raise
        self.svc.audit(f"Indirizzo fisso per {w.name(mac)}: {ip}", "app")
        return {"ok": True, "same": str(ip) == d["ip"]}
