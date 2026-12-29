"""Prova, in sola lettura, ogni cosa che EzyOpn chiede a OPNsense. Non mostra nomi, indirizzi o chiavi."""
from . import inventory
from .opnsense import FILTERS, FORWARDS, INCOMING, SYSTEM, OpnError
from .traffic import outside


def run(fw, wan="wan", skip=("WAN",), say=None):
    """Restituisce il numero di problemi. I permessi facoltativi mancanti non contano."""
    say = say or print  # looked up now: the command line replaces print to speak the chosen language
    bad, by_ip = 0, {}

    def step(title, fn, optional=""):
        nonlocal bad
        try: say(f"  ok      {title}: {fn()}")
        except OpnError as e:
            if optional and "HTTP 403" in str(e): return say(f"  manca   {title}: permesso facoltativo «{optional}»")
            bad += 1
            say(f"  ERRORE  {title}: {e}")
        except Exception as e:  # risposta di forma diversa da quella attesa
            bad += 1
            say(f"  ERRORE  {title}: risposta inattesa ({type(e).__name__}: {e})")

    def devices():
        found, ips = inventory.merge(fw.leases(), fw.arp(), skip)
        by_ip.update(ips)
        return f"{len(found)}"

    def nets():
        n = fw.networks()
        if wan not in n: raise OpnError(f"l'interfaccia Internet «{wan}» non c'è; ci sono: {', '.join(n)}")
        return f"{len(n)}, Internet su {wan}"

    def traffic():
        rows = fw.states()
        good = [r for r in rows if isinstance(r.get("bytes"), list) and len(r["bytes"]) == 2 and r.get("id")]
        mine = [r for r in good if by_ip.get(r.get("src_addr" if r.get("direction") == "in" else "dst_addr")) and outside(str(r.get("dst_addr" if r.get("direction") == "in" else "src_addr")))]
        if rows and not good: raise OpnError(f"{len(rows)} collegamenti ma senza i byte; campi: {', '.join(sorted(rows[0]))}")
        if good and by_ip and not mine: raise OpnError(f"{len(good)} collegamenti, nessuno riconducibile ai dispositivi")
        return f"{len(rows)} collegamenti, {len(mine)} dei dispositivi verso Internet"

    step("Dispositivi", devices)
    step("Stato del firewall", lambda: "acceso da " + str(fw.status()["uptime"]))
    step("Versione", lambda: str(fw.get(SYSTEM)["versions"][0]))
    step("Reti", nets, "Firewall: Rules")
    step("Regole di EzyOpn", lambda: f"{len(fw.our_rules())}", "Firewall: Rules")
    step("Uso delle regole", lambda: f"contatori di {len(fw.rule_stats())} regole", "Firewall: Rules")
    step("Gateway per la VPN", lambda: f"{len(fw.gateways())}", "Firewall: Rules")
    step("Regole in entrata", lambda: f"{len(fw.table(INCOMING + wan))}, comprese quelle automatiche", "Firewall: Rules")
    step("Traffico", traffic, "Diagnostics: Show States")
    step("Filtri DNS", lambda: f"{len(fw.table(FILTERS))} elenchi presenti", "Services: Unbound")
    step("Registro dei siti", lambda: f"{len(fw.dns_queries())} richieste leggibili" if fw.dns_stats() else "statistiche DNS spente in OPNsense, servono solo per il registro", "Services: Unbound")
    step("Indirizzi per paese", lambda: f"{fw.countries()['count']}" + ("" if fw.countries()["count"] else ", da impostare in OPNsense se vuoi bloccare dei paesi"), "Firewall: Alias: Edit")
    step("Porte inoltrate", lambda: f"{len(fw.table(FORWARDS))}", "Firewall: NAT: Destination NAT")
    step("Suricata", lambda: "acceso" if fw.ids()["enabled"] else f"spento, {len(fw.rulesets())} gruppi di regole disponibili", "Services: Intrusion Detection")
    step("CrowdSec", lambda: "alias presente" if fw.has_crowdsec() else "alias non creato, facoltativo", "Firewall: Alias: Edit")
    step("Indirizzi IPv6", lambda: f"{len(fw.neighbours())}", "Diagnostics: NDP Table")
    return bad
