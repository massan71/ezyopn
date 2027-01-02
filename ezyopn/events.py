"""Eventi in stile ECS e conversione nei tre formati di uscita."""
import json
from datetime import datetime, timezone
from .lang import tr

VERSION = "0.89"
SEV = {"new_device": 5, "blocks": 5, "upload": 7, "line": 4, "threat": 8, "strange": 6, "port": 7, "trap": 8, "firewall_down": 6, "phone": 6, "wifi": 5}


def now():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _side(ip, port, dev):
    s = {"ip": ip}
    if port is not None:
        s["port"] = port
    if dev:
        s["mac"] = dev["mac"].replace(":", "-").upper()
        if dev["name"]:
            s["domain"] = dev["name"]
    return s


def firewall(e, by_ip, host):
    s, d = by_ip.get(e["src"]), by_ip.get(e["dst"])
    who = (s or {}).get("name") or e["src"]
    there = f"{d['name']}, {e['dst']}" if d and not s and d.get("name") else e["dst"]
    denied = e["action"] in ("block", "reject")
    port = f":{e['dport']}" if "dport" in e else ""
    return {"@timestamp": now(), "ecs": {"version": "8.11.0"},
            "message": f"{who}: {e['action']} {e['proto']} {tr('verso')} {there}{port}",
            "event": {"kind": "event", "module": "ezyopn", "dataset": "opnsense.firewall", "category": ["network"],
                      "type": ["connection", "denied" if denied else "allowed"], "action": e["action"]},
            "observer": {"vendor": "Deciso", "product": "OPNsense", "type": "firewall", "name": host,
                         "ingress" if e["direction"] == "in" else "egress": {"interface": {"name": e["interface"]}}},
            "rule": {"id": e["tracker"] or e["rule"]},
            "network": {"transport": e["proto"], "type": f"ipv{e['ipver']}"},
            "source": _side(e["src"], e.get("sport"), s), "destination": _side(e["dst"], e.get("dport"), d)}


def new_device(d, host):
    return {"@timestamp": now(), "ecs": {"version": "8.11.0"},
            "message": f"{tr('Nuovo dispositivo')}: {d['name'] or tr('senza nome')} ({d['ip']})",
            "event": {"kind": "alert", "module": "ezyopn", "dataset": "ezyopn.alarm", "category": ["network"],
                      "type": ["info"], "action": "new_device"},
            "observer": {"vendor": "Deciso", "product": "OPNsense", "type": "firewall", "name": host},
            "source": _side(d["ip"], None, d), "labels": {"random_mac": str(bool(d["random_mac"])).lower()}}


def alarm(kind, text, dev, host):
    e = {"@timestamp": now(), "ecs": {"version": "8.11.0"}, "message": tr(text),
         "event": {"kind": "alert", "module": "ezyopn", "dataset": "ezyopn.alarm", "category": ["network"], "type": ["info"], "action": kind},
         "observer": {"vendor": "Deciso", "product": "OPNsense", "type": "firewall", "name": host}}
    return {**e, "source": _side(dev["ip"], None, dev)} if dev else e


def audit(text, who, host):
    return {"@timestamp": now(), "ecs": {"version": "8.11.0"}, "message": tr(text),
            "event": {"kind": "event", "module": "ezyopn", "dataset": "ezyopn.audit", "category": ["configuration"], "type": ["change"], "action": "change"},
            "observer": {"vendor": "Deciso", "product": "OPNsense", "type": "firewall", "name": host}, "labels": {"origin": who}}


def console(what, user, ip, dev, own, via, path, host):
    """Un accesso a OPNsense, o una modifica fatta senza EzyOpn."""
    who, there = user or tr("sconosciuto"), own or (dev or {}).get("name") or ip
    text = {"login": f"{who} è entrato in OPNsense da {there}", "logout": f"{who} è uscito da OPNsense, da {there}", "login_failed": f"Accesso a OPNsense rifiutato a {who}, da {there}",
            "config_change": f"{who} ha cambiato la configurazione di OPNsense" + (f" da {there}" if there else "") + f": {path}"}[what]
    e = {"@timestamp": now(), "ecs": {"version": "8.11.0"}, "message": tr(text),
         "event": {"kind": "event", "module": "ezyopn", "dataset": "opnsense.audit", "category": ["configuration" if what == "config_change" else "authentication"], "type": ["change" if what == "config_change" else "end" if what == "logout" else "start"],
                   "action": what, "outcome": "failure" if what == "login_failed" else "success"},
         "observer": {"vendor": "Deciso", "product": "OPNsense", "type": "firewall", "name": host}, "user": {"name": user or "unknown"}, "labels": {"via": via}}
    return {**e, **({"source": _side(ip, None, dev)} if ip else {}), **({"url": {"path": path}} if path else {})}


def trap(ip, ts, dev, found, host):
    """Una visita alla trappola. L'ora e' quella dell'ultimo gesto di chi e' passato."""
    who = {"ai": "Agente AI", "maybe": "Probabile agente AI", "human": "Persona alla tastiera", "bot": "Programma automatico", "touch": "Ha solo bussato"}[found["verdict"]]
    return {"@timestamp": datetime.fromtimestamp(ts, timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z"), "ecs": {"version": "8.11.0"},
            "message": f"{tr('Trappola')}: {(dev or {}).get('name') or ip}, {tr(who)}",
            "event": {"kind": "alert", "module": "ezyopn", "dataset": "ezyopn.trap", "category": ["intrusion_detection"], "type": ["info"], "action": "trap_visit"},
            "observer": {"vendor": "EzyOpn", "product": "EzyOpn", "type": "honeypot", "name": host}, "source": _side(ip, None, dev), "trap": found}


def _hdr(e):
    alert = e["event"]["kind"] == "alert"
    pri = 16 * 8 + (4 if alert else 6)  # local0, warning o info
    return f"<{pri}>1 {e['@timestamp']} ezyopn ezyopn - {e['event']['action']} - "


def _h(s): return str(s).replace("\\", "\\\\").replace("|", "\\|")
def _x(s): return str(s).replace("\\", "\\\\").replace("=", "\\=").replace("\n", "\\n").replace("\r", "")


def render(e, fmt):
    if fmt == "ecs":
        return json.dumps(e, ensure_ascii=False, separators=(",", ":"))
    if fmt == "syslog":
        return _hdr(e) + e["message"]
    if fmt == "cef":
        act = e["event"]["action"]
        s, d = e.get("source", {}), e.get("destination", {})
        ext = {"src": s.get("ip"), "spt": s.get("port"), "shost": s.get("domain"),
               "smac": s.get("mac", "").replace("-", ":"), "dst": d.get("ip"), "dpt": d.get("port"),
               "dhost": d.get("domain"), "proto": e.get("network", {}).get("transport"), "act": act, "msg": e["message"]}
        body = " ".join(f"{k}={_x(v)}" for k, v in ext.items() if v not in (None, ""))
        sev = SEV.get(act, 3)
        return _hdr(e) + f"CEF:0|EzyOpn|EzyOpn|{VERSION}|{_h(act)}|{_h(e['event']['dataset'])}|{sev}|{body}"
    raise ValueError(f"formato sconosciuto: {fmt}")
