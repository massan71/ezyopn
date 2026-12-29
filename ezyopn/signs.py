"""Segnali seri dal plugin di ntopng. Dei suoi oltre cento avvisi se ne tengono pochi: gli altri, in una casa, sono quasi sempre rumore."""
import ipaddress, time
from .habits import RESOLVERS
from .sites import HOST, LOCAL, SHARED, base

MALICIOUS = {"blacklisted", "blacklisted_server_contact", "blacklisted_client_contact", "ndpi_malware_host_contacted"}
KNOWN = {"ndpi_malicious_sha1_certificate"}
ATTACK = {"ndpi_url_possible_rce_injection", "ndpi_url_possible_sql_injection"}
ODD = {"ndpi_suspicious_dga_domain", "ndpi_dns_suspicious_traffic", "ndpi_dns_large_packet", "ndpi_suspicious_entropy", "ndpi_invalid_characters"}
WINDOW, RANDOM, TUNNEL = 600, (3, 10), (10, 40)  # in dieci minuti: siti dal nome casuale, e nomi diversi sotto lo stesso sito. Prima il dubbio, poi l'allarme
TEXTS = {"bad": "Contatta un indirizzo segnalato come malevolo", "seen": "Raggiunto da un indirizzo segnalato come malevolo", "known": "Usa il certificato di un server malevolo noto", "mining": "Collegato a un servizio che crea criptovalute",
         "attack": "Lancia un possibile attacco", "hit": "Riceve un possibile attacco", "random": "Cerca siti dai nomi casuali, come fanno i malware", "tunnel": "Potrebbe far uscire dati attraverso il DNS",
         "looks": "Apre i collegamenti in modo simile a un malware, spesso è un falso allarme", "maybe": "Traffico simile a un attacco, spesso è un falso allarme",
         "odd": "Cerca qualche sito dal nome insolito", "chatty": "Fa molte richieste DNS sotto lo stesso sito", "hidden": "Nasconde il suo traffico, come fanno VPN e alcuni malware", "clear": "Invia una password senza cifratura"}

# da soli non bastano per un allarme: restano nello storico, e avvisano solo se il dispositivo ha dato anche un segnale serio
DOUBT = {TEXTS[k] for k in ("looks", "maybe", "odd", "chatty", "hidden")}
OLD = {"Comunica come un malware noto", "Lancia un possibile attacco", "Riceve un possibile attacco"}  # scritti fino alla 0.26 anche per segnali deboli


def outside(ip):
    """Un indirizzo di Internet che si puo' proporre di bloccare senza far danni."""
    try: a = ipaddress.ip_address(str(ip))
    except ValueError: return None
    return str(a) if a.is_global and not a.is_multicast and str(a) not in RESOLVERS else None


class Signs:
    def __init__(self, svc): self.svc, self.names = svc, {}

    def read(self, rows, now=None):
        """rows: avvisi del plugin {cli, srv, port, name, keys}."""
        now, by, me = now or time.time(), self.svc.by_ip, self.svc.fw_ip
        for r in rows:
            cli, srv, port, name, keys = str(r["cli"]), str(r["srv"]), int(r["port"]), str(r.get("name") or "").lower().rstrip("."), set(r["keys"])
            # la trappola non apre mai collegamenti: se ntopng la indica come chi chiama, ha letto il verso al contrario
            if cli in by and srv not in by and by[cli]["mac"] == self.svc.protect.bait(): cli, srv = srv, cli
            out = cli in by and cli != me
            if not out and (srv not in by or srv == me): continue
            mac, other, dns = by[cli if out else srv]["mac"], srv if out else cli, port in (53, 853, 5353)
            if dns and keys & ODD and name and not name.endswith(LOCAL): self.names[(mac, name)] = (now, "ndpi_suspicious_dga_domain" in keys)
            site = name if out and HOST.fullmatch(name) and base(name) not in SHARED and not name.endswith(LOCAL) else None
            kind = "attack" if keys & ATTACK else "known" if keys & KNOWN else "mining" if "web_mining" in keys else "bad" if keys & MALICIOUS else "maybe" if "ndpi_possible_exploit" in keys else "looks" if "ndpi_malicious_fingerprint" in keys else "hidden" if "ndpi_obfuscated_traffic" in keys else "clear" if "ndpi_clear_text_credentials" in keys and outside(other) else None
            if not kind: continue
            if not out and kind == "looks": continue  # parla di chi chiama, che qui sta su Internet
            if not out: kind = {"attack": "hit", "bad": "seen"}.get(kind, kind)
            cat = {"attack": "exploit", "hit": "exploit", "maybe": "exploit", "seen": "scan", "hidden": "behave", "clear": "other"}.get(kind, "malware")
            detail = name if site else f"verso {other}, porta {port}" if dns else ""
            if kind in ("bad", "seen") and not name and self.svc.protect.torrent(mac, port): cat, detail = "other", "probabile scambio BitTorrent"
            about = {"ip": None if dns else outside(other), "site": site}
            self.tell(cat, mac, "" if dns else other, TEXTS[kind], detail, about, port=0 if dns else port, what=kind, where="" if kind in ("looks", "hidden") else site and base(site) or other)
        self.names = {k: v for k, v in list(self.names.items())[-20000:] if v[0] > now - WINDOW}
        under, random = {}, {}
        for (mac, name), (_, dga) in self.names.items():
            b = base(name)
            if not HOST.fullmatch(b) or b in SHARED: continue
            under.setdefault((mac, b), set()).add(name)
            if dga: random.setdefault(mac, {})[b] = name
        tunnels = {k for k, v in under.items() if len(v) >= TUNNEL[0]}
        for mac, b in tunnels:
            n = len(under[(mac, b)])
            self.tell("behave", mac, "", TEXTS["tunnel" if n >= TUNNEL[1] else "chatty"], f"{n} nomi diversi sotto {b}", {"site": b}, key=b, what="tunnel", where=b)
        for mac, found in random.items():
            found = [b for b in found if (mac, b) not in tunnels]
            if len(found) >= RANDOM[0]: self.tell("behave", mac, "", TEXTS["random" if len(found) >= RANDOM[1] else "odd"], f"{len(found)} siti, per esempio {', '.join(x[:40] for x in sorted(found)[:3])}", {}, what="random")

    def tell(self, cat, mac, other, text, detail, about, key=None, what="", where="", port=0):
        """Una volta all'ora nello storico; niente se Suricata ha gia' segnalato lo stesso incontro o se la persona lo ignora sempre."""
        s, hour, mute = self.svc.store, time.time() - 3600, f"sign:{what}:{mac}:{where}"
        if mute in self.svc.house.settings()["mute"]: return
        if s.one("SELECT 1 FROM threats WHERE mac=? AND ts>? AND text=? AND (other=? AND ?='' OR ?<>'' AND detail LIKE '% sotto ' || ?)", (mac, hour, text, other, key or "", key or "", key or "")): return
        if other and self.twin(mac, other, False): return
        about = {k: v for k, v in about.items() if v}
        if text in DOUBT:
            if self.serious(mac): detail = ", ".join(filter(None, (detail, "oggi il dispositivo ha dato anche un segnale serio")))
            else: cat = "other"  # si annota senza avvisare
        self.svc.protect.record(cat, mac, other, text, detail, about=about or None, mute=mute, port=port)
        if cat == "other" and text in DOUBT and self.svc.rep: self.svc.rep.later(about, mac, mute)

    def serious(self, mac):
        """Nell'ultimo giorno il dispositivo ha dato un segnale che da solo merita un allarme?"""
        weak = [*DOUBT, *OLD]
        return bool(self.svc.store.one(f"SELECT 1 FROM threats WHERE mac=? AND ts>? AND cat IN ('list','malware','exploit') AND text NOT IN ({','.join('?' * len(weak))})", (mac, time.time() - 86400, *weak)))

    def twin(self, mac, other, ours):
        """Lo stesso dispositivo e lo stesso indirizzo, segnalati nell'ultima ora da ntopng (ours) o da altri."""
        q = ",".join("?" * len(TEXTS))
        return bool(self.svc.store.one(f"SELECT 1 FROM threats WHERE mac=? AND other=? AND ts>? AND cat<>'other' AND text {'' if ours else 'NOT '}IN ({q})", (mac, other, time.time() - 3600, *TEXTS.values())))
