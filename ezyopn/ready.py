"""Altri elenchi pronti, di autori diversi: qui ci sono solo nomi e indirizzi, i file si scaricano da chi li mantiene."""
_HZ, _H = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/%s.txt", "HaGeZi"
REMOTE = ["anydesk.com", "teamviewer.com", "teamviewer.cn", "dyngate.com", "ultraviewer.net", "supremocontrol.com", "rustdesk.com", "screenconnect.com", "logmein.com", "logmeinrescue.com", "logmein123.com", "fastsupport.com", "gotoassist.com", "gotoresolve.com",
          "gotomypc.com", "zohoassist.com", "assist.zoho.com", "splashtop.com", "remotepc.com", "aweray.com", "aweray.net", "todesk.com", "getscreen.me", "hoptodesk.com", "helpwire.app", "iperiusremote.com", "litemanager.com", "remoteutilities.com", "alpemix.com", "ammyy.com",
          "showmypc.com", "dwservice.net", "islonline.net", "deskviewer.me", "anyviewer.com", "realvnc.com", "remotedesktop.google.com"]
# chiave: (gruppo, nome, spiegazione, autore, indirizzo o siti, quanti siti all'incirca)
LISTS = {
    "oisd": ("Pubblicità e siti dannosi", "OISD Big", "Pubblicità, tracciamento, truffe. Pensato per non rompere i siti", "OISD", "https://raw.githubusercontent.com/sjhgvr/oisd/main/domainswild_big.txt", 218000),
    "black": ("Pubblicità e siti dannosi", "StevenBlack", "Il classico file hosts: pubblicità e malware", "Steven Black", "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts", 92000),
    "pro": ("Pubblicità e siti dannosi", "HaGeZi Pro", "Più severo: a volte ferma qualcosa che serve", _H, _HZ % "pro", 241000),
    "popup": ("Pubblicità e siti dannosi", "Finestre pubblicitarie", "I pop-up che si aprono da soli", _H, _HZ % "popupads", 73000),
    "redpill": ("Pericoli", "Red Pill", "Siti usati dai malware negli ultimi sette giorni, visti da ThreatFox. Attiva anche gli avvisi", "Red Pill", "https://massan71.github.io/breach-monitor/api/domains.txt", 2000),
    "spy": ("Pericoli", "App spia", "Le app installate di nascosto per controllare un telefono", "Echap", "https://raw.githubusercontent.com/AssoEchap/stalkerware-indicators/master/generated/hosts_full", 990),
    "remote": ("Pericoli", "Controllo a distanza", "AnyDesk, TeamViewer e simili, usati dai finti tecnici al telefono. Ferma anche l'assistenza vera", "EzyOpn", REMOTE, len(REMOTE)),
    "dyn": ("Pericoli", "Indirizzi dinamici", "DuckDNS, No-IP e simili, comodi per i malware. Se ne usi uno per entrare in casa, non attivarlo", _H, _HZ % "dyndns", 1900),
    "samsung": ("Apparecchi che inviano dati", "Samsung", "Pubblicità e statistiche di TV e telefoni", _H, _HZ % "native.samsung", 190),
    "lg": ("Apparecchi che inviano dati", "LG", "Pubblicità e statistiche delle TV", _H, _HZ % "native.lgwebos", 460),
    "amazon": ("Apparecchi che inviano dati", "Amazon", "Statistiche di Fire TV, Echo e Kindle", _H, _HZ % "native.amazon", 370),
    "roku": ("Apparecchi che inviano dati", "Roku", "Pubblicità e statistiche", _H, _HZ % "native.roku", 50),
    "xiaomi": ("Apparecchi che inviano dati", "Xiaomi", "Statistiche di telefoni e apparecchi per la casa", _H, _HZ % "native.xiaomi", 360),
    "huawei": ("Apparecchi che inviano dati", "Huawei", "Statistiche dei telefoni", _H, _HZ % "native.huawei", 150),
    "apple": ("Apparecchi che inviano dati", "Apple", "Statistiche di iPhone, iPad e Mac", _H, _HZ % "native.apple", 100),
    "windows": ("Apparecchi che inviano dati", "Windows e Office", "Statistiche inviate a Microsoft", _H, _HZ % "native.winoffice", 400),
    "dating": ("Famiglia", "Incontri", "Tinder, Badoo, Meetic e simili", "ShadowWhisperer", "https://raw.githubusercontent.com/ShadowWhisperer/BlockLists/master/Lists/Dating", 1470),
}
WHOLE = {"pro_spy", "pro_dating"}  # elenchi corti senza asterischi: OPNsense fermerebbe solo il nome esatto, quindi i siti glieli diamo noi con i sottodomini
MOST = 3000


def about(i): return f"{LISTS[i[4:]][2]}. Di {LISTS[i[4:]][3]}" if i[:4] == "pro_" and i[4:] in LISTS else ""
