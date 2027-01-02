"""Configurazione guidata: fa le domande, prova OPNsense e scrive i file."""
import base64, contextlib, getpass, hashlib, json, os, re, secrets, shutil, socket, sqlite3, ssl, subprocess, sys, time, tomllib, urllib.request
from urllib.parse import urlsplit
from . import auth, leaks
from .opnsense import Opnsense, OpnError


def set_values(text, values):
    """Cambia i valori nel TOML riga per riga, conservando commenti e resto."""
    todo, sec, out = {(s, k): v for s, d in values.items() for k, v in d.items()}, "", []
    for line in text.splitlines():
        if m := re.match(r"\[(\w+)\]", line): sec = m[1]
        m = re.match(r'(\w+)\s*=\s*("(?:[^"\\]|\\.)*"|\[[^\]]*\]|[^#]*?)(\s*(?:#.*)?)$', line)
        if m and (sec, m[1]) in todo:
            line = f"{m[1]} = {json.dumps(todo.pop((sec, m[1])), ensure_ascii=False)}{m[3]}"
        out.append(line)
    if todo: raise KeyError(f"voci mancanti nella configurazione: {sorted(todo)}")
    new = "\n".join(out) + "\n"
    tomllib.loads(new)
    return new


def write(path, text, mode):
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "w") as f: f.write(text)
    if os.geteuid() == 0 and mode & 0o040: shutil.chown(tmp, 0, os.stat(os.path.dirname(path)).st_gid)
    os.replace(tmp, path)


def set_secrets(text, values):
    for v in values.values():
        if not re.fullmatch(r"[\w+/=.\-]{16,512}", v): raise ValueError("chiave o secret non valido")
    keep = [l for l in text.splitlines() if l.split("=")[0] not in values]
    return "\n".join([*(f"{k}='{v}'" for k, v in values.items()), *keep]) + "\n"


def fingerprint(host, port):
    ctx = ssl.create_default_context()
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    with socket.create_connection((host, port), timeout=10) as s, ctx.wrap_socket(s, server_hostname=host) as t:
        return hashlib.sha256(t.getpeercert(binary_form=True)).hexdigest()


def ask(q, default=""):
    return input(f"{q}{f' [{default}]' if default else ''}: ").strip() or default


def yes(q): return ask(q + " (s/n)").lower() in ("s", "si", "sì", "y", "yes")


def choose(q, options):
    while (v := ask(f"{q} ({', '.join(options)})", options[0]).lower()) not in options: print("Scegli una delle voci indicate.")
    return v


def my_ip(host):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.connect((host, 9))
        return s.getsockname()[0]


def run(config):
    d = os.path.dirname(os.path.abspath(config))
    print("\nConfigurazione di EzyOpn. Ctrl+C per uscire: si riprende con «ezyopn --setup».\n")
    while True:
        a = ask("Indirizzo di OPNsense, oppure «dopo» se non è ancora pronto", "192.168.1.1")
        if a.lower() in ("dopo", "later"):
            return print("\nVa bene. EzyOpn è installato ma resta spento: quando OPNsense è pronto esegui «ezyopn --setup».")
        u = urlsplit(a if "://" in a else "https://" + a)
        try:
            host, port = u.hostname, u.port or 443
            ip = socket.getaddrinfo(host, port, socket.AF_INET)[0][4][0]
            fp = fingerprint(host, port)
        except (OSError, ValueError, TypeError) as e:
            print(f"Non riesco a collegarmi: {e}")
            continue
        print("\nImpronta SHA-256 del certificato di OPNsense:\n  " + ":".join(re.findall("..", fp.upper())))
        print("Confrontala con quella che il browser mostra per la pagina di OPNsense.")
        if yes("È la stessa?"): break
    url = f"https://{host}" + (f":{port}" if port != 443 else "")
    print("\nServe la chiave API dell'utente «ezyopn» (System > Access > Users). Quello che incolli non si vede.")
    while True:
        key, sec = getpass.getpass("key: ").strip(), getpass.getpass("secret: ").strip()
        try:
            set_secrets("", {"K": key, "S": sec})
            print(f"Collegamento riuscito: {len(Opnsense(url, key, sec, fingerprint=fp).arp())} dispositivi visibili.")
            break
        except (OpnError, ValueError) as e: print(f"Non funziona: {e}")
    with open(config, "rb") as f: plug = tomllib.load(f).get("logs", {}).get("enabled")
    siem = {} if plug else {"enabled": False}  # con il plugin del registro non si tocca nulla
    if h := "" if plug else ask("\nIndirizzo del SIEM (Invio per saltare)"):
        proto = choose("Protocollo", ("tls", "tcp", "udp"))
        while not (p := ask("Porta", "6514" if proto == "tls" else "514")).isdigit() or not 0 < int(p) < 65536: print("Porta non valida.")
        siem = {"enabled": True, "host": h, "port": int(p), "protocol": proto, "format": choose("Formato", ("ecs", "cef", "syslog"))}
    print()
    while True:
        pw = getpass.getpass(f"Password per l'app (almeno {auth.MIN_PASSWORD} caratteri): ")
        if len(pw) < auth.MIN_PASSWORD: print("Troppo corta.")
        elif pw != getpass.getpass("Ripeti: "): print("Le due password sono diverse.")
        elif leaks.count(pw): print("Questa password compare tra quelle già rubate ad altri siti: scegline un'altra.")
        else: break
    with open(config) as f: text = f.read()
    text = set_values(text, {"opnsense": {"url": url, "fingerprint": fp}, "syslog": {"allow_from": [ip]}, "siem": siem})
    env = os.path.join(d, "secrets.env")
    with open(env) as f: old = f.read()
    write(env, set_secrets(old, {"EZYOPN_API_KEY": key, "EZYOPN_API_SECRET": sec}), 0o600)
    write(config, text, 0o640)
    c = tomllib.loads(text)
    auth.reset(c.get("password_file", os.path.join(d, "password")), c.get("database", "/var/lib/ezyopn/ezyopn.db"), pw)
    subprocess.run(["systemctl", "enable", "ezyopn"], check=True, capture_output=True)
    subprocess.run(["systemctl", "restart", "ezyopn"], check=True)
    subprocess.run(["systemctl", "restart", "ezyopn-dhcp"], capture_output=True)  # i nomi che i dispositivi dichiarano: se non parte, il resto funziona
    subprocess.run(["systemctl", "restart", "ezyopn-ears"], capture_output=True)
    me = my_ip(ip)
    print(f"\nEzyOpn è attivo.\n\n  App:  https://{me}:{c['api']['port']}   (il browser avvisa: il certificato è autofirmato)\n"
          f"\n  Ultimo passo in OPNsense, System > Settings > Logging > Remote:\n"
          f"  trasporto UDP(4), applicazione filterlog, indirizzo {me}, porta {c['syslog']['port']}\n")


def enable_share(config):
    from .share import GitHub, ShareError
    text, c = _load(config)
    if not c.get("trap", {}).get("enabled"): raise SystemExit("Prima serve la trappola.")
    print("""
Pubblica su GitHub la lista nera della trappola, una volta al giorno, per Red Pill.
Escono solo indirizzi di Internet che hanno attaccato, il giorno e il tipo di attacco. Niente su casa tua.
La lista è pubblica, e l'archivio porta il nome del tuo utente GitHub.

1. Crea un archivio pubblico vuoto: https://github.com/new?name=redpill-trap
2. Crea una chiave che valga SOLO per quello: https://github.com/settings/personal-access-tokens/new
   Repository access: Only select repositories, e scegli redpill-trap
   Permissions, Repository, Contents: Read and write
Non usare una chiave che possa scrivere anche in Red Pill o in EzyOpn.
""")
    if not yes("Procedo?"): return print("Nessuna modifica.")
    while True:
        repo = ask("Archivio (utente/archivio)", c.get("share", {}).get("repo") or "")
        key = getpass.getpass("Chiave (non si vede mentre la incolli): ").strip()
        try:
            if not re.fullmatch(r"github_pat_\w{60,250}", key): raise ShareError("serve una chiave «fine-grained»: comincia con github_pat_")
            GitHub(repo, key).check()
            break
        except ShareError as e: print(f"Non funziona: {e}.")
    _store(config, text, "share", {"enabled": True, "repo": repo}, {"EZYOPN_SHARE_TOKEN": key})
    print("Fatto. La prima lista parte entro cinque minuti: la vedi nella pagina Trappola.")


def disable_share(config):
    text, c = _load(config)
    if not c.get("share", {}).get("enabled"): return print("La lista nera non è collegata.")
    _forget(config, "EZYOPN_SHARE_TOKEN")
    _store(config, text, "share", {"enabled": False})
    print("Fatto. La chiave è stata tolta dal container. La lista già pubblicata resta su GitHub: cancella l'archivio se non la vuoi più.")


def enable_misp(config):
    from .misp import Misp, MispError
    text, c = _load(config)
    if not c.get("trap", {}).get("enabled"): raise SystemExit("Prima serve la trappola.")
    print("""
Collega il tuo MISP.
A MISP vanno gli indirizzi di Internet che hanno attaccato la trappola, un evento al giorno, visibile solo alla tua organizzazione. Niente su casa tua.
Da MISP a Splunk, se lo usi, vanno gli indirizzi segnalati: Splunk li confronta con il registro.

Serve una chiave API di un'utenza dedicata, non quella dell'amministratore. Con massan71/misp-lxc, nella shell di Proxmox e con l'ID del container di MISP:
   pct exec ID -- misp-extra user ezyopn
""")
    while True:
        a = ask("Indirizzo di MISP", c.get("misp", {}).get("url") or "https://")
        u = urlsplit(a if "://" in a else "https://" + a)
        try: host, port = u.hostname, u.port or 443; fp = fingerprint(host, port)
        except (OSError, ValueError, TypeError) as e:
            print(f"Non riesco a collegarmi: {e}")
            continue
        print("\nImpronta SHA-256 del certificato di MISP:\n  " + ":".join(re.findall("..", fp.upper())))
        print("Confrontala con quella che mostra il container di MISP:\n  pct exec ID -- openssl x509 -in /etc/ssl/certs/misp.crt -noout -fingerprint -sha256")
        if yes("È la stessa?"): break
    url = f"https://{host}" + (f":{port}" if port != 443 else "")
    while True:
        key = getpass.getpass("Chiave (non si vede mentre la incolli): ").strip()
        try:
            if not re.fullmatch(r"[A-Za-z0-9]{40}", key): raise MispError("la chiave di MISP ha 40 lettere e cifre")
            print(f"Collegamento riuscito: MISP {Misp(url, key, fp).check()}.")
            break
        except MispError as e: print(f"Non funziona: {e}.")
    _store(config, text, "misp", {"enabled": True, "url": url, "fingerprint": fp}, {"EZYOPN_MISP_KEY": key})
    print("Fatto. Il primo evento parte entro un minuto: lo vedi nella pagina Trappola.")


def disable_misp(config):
    text, c = _load(config)
    if not c.get("misp", {}).get("enabled"): return print("MISP non è collegato.")
    _forget(config, "EZYOPN_MISP_KEY")
    _store(config, text, "misp", {"enabled": False})
    print("Fatto. La chiave è stata tolta dal container. Gli eventi già in MISP restano.")


# --- attivazione delle funzioni facoltative

EXTRA = {"control": '\n[control]\nenabled = false\nwan = "wan"\ntimezone = "Europe/Rome"\n',
         "ai": '\n[ai]\nenabled = false\nurl = ""\nmodel = ""\n',
         "notify": '\n[notify]\nenabled = false\nurl = "https://ntfy.sh"\ntopic = ""\nprivate = false\nwebhook = ""\napp_url = ""\n',
         "ha": '\n[ha]\nenabled = false\n', "mcp": '\n[mcp]\nenabled = false\n', "fingerbank": '\n[fingerbank]\nenabled = false\n', "claude": '\n[claude]\nenabled = false\nmodel = ""\nlimit = 5\n', "virustotal": '\n[virustotal]\nenabled = false\n', "phone": '\n[phone]\nenabled = false\nhost = ""\nuser = ""\n', "omada": '\n[omada]\nenabled = false\nhost = ""\nport = 8043\nfingerprint = ""\ncontroller = ""\nclient = ""\nsite = ""\n', "nuclei": '\n[nuclei]\nenabled = false\n', "ntopng": '\n[ntopng]\nenabled = false\nurl = ""\nfingerprint = ""\nmac = ""\n',
         "trap": '\n[trap]\nenabled = false\nurl = ""\nfingerprint = ""\nmac = ""\n',
         "share": '\n[share]\nenabled = false\nrepo = ""\n',
         "misp": '\n[misp]\nenabled = false\nurl = ""\nfingerprint = ""\n',
         "logs": '\n[logs]\nenabled = false\nurl = ""\nfingerprint = ""\nmac = ""\n',
         "gluetun": '\n[gluetun]\nenabled = false\nurl = ""\nfingerprint = ""\nmac = ""\nnic = ""\n',
         "console": '\n[console]\nenabled = false\nuser = "root"\nport = 22\n',
         "access": '\n[access]\nenabled = false\nport = 8788\nteam = ""\naud = ""\nemails = []\n'}


def _load(config):
    with open(config) as f: text = f.read()
    c = tomllib.loads(text)
    if not c["opnsense"].get("fingerprint") and not os.environ.get("EZYOPN_API_KEY"): raise SystemExit("Completa prima la configurazione: ezyopn --setup")
    return text, c


def _store(config, text, section, values, keys=None):
    """Aggiunge la sezione se manca (configurazioni di versioni precedenti) e riavvia."""
    if section not in tomllib.loads(text): text = text.rstrip("\n") + "\n" + EXTRA[section]
    text = set_values(text, {section: values})
    if keys is not None:
        env = os.path.join(os.path.dirname(os.path.abspath(config)), "secrets.env")
        with open(env) as f: old = f.read()
        write(env, set_secrets(old, keys), 0o600)
    write(config, text, 0o640)
    subprocess.run(["systemctl", "restart", "ezyopn"], check=True)


def _local(c, path, token, tries=15):
    """Una lettura dal servizio appena riavviato."""
    a, ctx = c["api"], ssl.create_default_context()
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE  # solo verso questo stesso container
    for _ in range(tries):
        time.sleep(2)
        try:
            q = urllib.request.Request(f"http{'s' if a.get('cert_file') else ''}://127.0.0.1:{a['port']}{path}", headers={"Authorization": "Bearer " + token})
            with urllib.request.urlopen(q, timeout=10, context=ctx) as r: return json.load(r)
        except OSError as e: last = e
    raise SystemExit(f"Attivato, ma il servizio non risponde: {last}. Guarda journalctl -u ezyopn")


def _token(name):
    """Il token gia' in uso, oppure uno nuovo."""
    t = os.environ.get(name, "")
    return t if len(t) >= 16 else secrets.token_urlsafe(32)


def _app(c): return f"http{'s' if c['api'].get('cert_file') else ''}://{my_ip(urlsplit(c['opnsense']['url']).hostname)}:{c['api']['port']}"


def _caps(c, tries=25):
    """Chiede al servizio appena riavviato come sta."""
    a, ctx = c["api"], ssl.create_default_context()
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE  # solo verso questo stesso container
    last = "il servizio non risponde: guarda journalctl -u ezyopn"
    for _ in range(tries):
        time.sleep(2)
        try:
            q = urllib.request.Request(f"http{'s' if a.get('cert_file') else ''}://127.0.0.1:{a['port']}/api/caps",
                                       headers={"Authorization": "Bearer " + os.environ["EZYOPN_APP_TOKEN"]})
            with urllib.request.urlopen(q, timeout=10, context=ctx) as r: x = json.load(r)
            if x["control"] and x["nets"]: return None
            last = x["control_error"] or "OPNsense sta ancora applicando le modifiche"
        except OSError as e: last = str(e)
    return last


def enable_control(config):
    text, c = _load(config)
    p = c["opnsense"]
    print("""
Con questa funzione l'app può mettere in pausa, bloccare e creare regole in OPNsense.

In OPNsense, System > Access > Users, modifica l'utente «ezyopn»:
  togli      System: Deny config write
  aggiungi   Firewall: Rules
             Firewall: Alias: Edit
             Diagnostics: Show States

EzyOpn tocca solo ciò che crea, ma la sua chiave potrà modificare tutte le regole: proteggi questo container.
""")
    if not yes("Hai cambiato i permessi?"): return print("Nessuna modifica.")
    fw = Opnsense(p["url"], os.environ["EZYOPN_API_KEY"], os.environ["EZYOPN_API_SECRET"], ca_file=p.get("ca_file", ""), fingerprint=p.get("fingerprint", ""))
    try: nets = fw.networks()
    except OpnError as e: raise SystemExit(f"Non riesco a leggere le reti: {e}")
    print("\nReti di OPNsense: " + ", ".join(f"{k} ({v})" for k, v in nets.items()))
    wan = choose("Qual è quella verso Internet?", sorted(nets, key=lambda k: k != "wan"))
    _store(config, text, "control", {"enabled": True, "wan": wan})
    print("Preparo OPNsense, può volerci un minuto...")
    if e := _caps(c): raise SystemExit(f"Attivato, ma qualcosa non va: {e}")
    print("Fatto. Nell'app ora trovi Regole, e la pausa nella scheda di ogni dispositivo.")


def disable_control(config):
    from .control import Control
    from .dns import Filters
    from .guard import turn_off
    from .store import Store
    text, c = _load(config)
    if not c.get("control", {}).get("enabled"): return print("Le modifiche non sono attive.")
    print("Elimino da OPNsense regole, elenchi e filtri DNS creati da EzyOpn. Pause, blocchi, quarantena e VPN per dispositivo finiscono subito.")
    if not yes("Procedo?"): return print("Nessuna modifica.")
    subprocess.run(["systemctl", "stop", "ezyopn"], check=True)
    p = c["opnsense"]
    try:
        fw = Opnsense(p["url"], os.environ["EZYOPN_API_KEY"], os.environ["EZYOPN_API_SECRET"], ca_file=p.get("ca_file", ""), fingerprint=p.get("fingerprint", ""))
        store = Store(c["database"])
        ctl = Control(c["control"], fw, store, None, None)
        Filters(fw, store, None, ctl, None, None).apply({})
        if store.meta("ids_made"):  # Suricata torna com'era
            from types import SimpleNamespace
            from .protect import Protect
            Protect(SimpleNamespace(store=store, fw=fw, control=ctl)).ids_off()
            store.set_meta("ids_ready", False)
        turn_off(fw, store, ctl._id)
        ctl.remove_all()
    except OpnError as e:
        subprocess.run(["systemctl", "start", "ezyopn"], check=True)
        raise SystemExit(f"Non riuscito: {e}")
    _store(config, text, "control", {"enabled": False})
    if c.get("gluetun", {}).get("enabled"): print("Il plugin della VPN resta installato ma fermo. Per toglierlo usa il menu dei plugin, plugins.sh.")
    print("Fatto. In OPNsense puoi rimettere «System: Deny config write» all'utente ezyopn.")


def enable_ai(config):
    from .ettore import AiError, Ettore
    text, c = _load(config)
    print("""
Ettore usa l'API di Ollama: quella sul tuo computer o server, oppure il servizio online.
Riceve nomi, IP e produttori dei dispositivi, blocchi, allarmi e regole. Con il servizio online
questi dati escono di casa. Non può modificare nulla: propone, e applichi tu.
""")
    while True:
        url = ask("Indirizzo di Ollama, per esempio http://192.168.1.50:11434 oppure https://ollama.com").rstrip("/")
        key = getpass.getpass("Chiave API (Invio se non serve): ").strip()
        try:
            if key: set_secrets("", {"K": key})
            names = Ettore({"url": url}, key).models()
            if names: break
            print("Ollama risponde, ma non ha modelli. Scaricane uno e riprova.")
        except (AiError, ValueError, KeyError) as e: print(f"Non funziona: {e}\nOllama deve accettare collegamenti dalla rete: sul suo computer imposta OLLAMA_HOST=0.0.0.0.")
    print("\nModelli:\n" + "\n".join(f"  {i}. {n}" for i, n in enumerate(names, 1)))
    while not (n := ask("Quale uso? Numero", "1")).isdigit() or not 1 <= int(n) <= len(names): print("Numero non valido.")
    model = names[int(n) - 1]
    print("Provo il modello, la prima volta può essere lento...")
    try: Ettore({"url": url, "model": model}, key).call("POST", "/api/chat", {"model": model, "stream": False, "messages": [{"role": "user", "content": "Rispondi solo: ok"}]})
    except AiError as e: raise SystemExit(f"Il modello non risponde: {e}")
    _store(config, text, "ai", {"enabled": True, "url": url, "model": model}, {"EZYOPN_AI_KEY": key} if key else None)
    print("Fatto. Nell'app trovi Ettore in basso.")


def restore(config, path):
    """Rimette una copia di sicurezza."""
    from . import backup
    if os.geteuid(): raise SystemExit("Serve root.")
    try:
        with open(path, "rb") as f: blob = f.read()
        phrase = getpass.getpass("Frase segreta della copia: ")
        info = json.loads(backup.unpack(backup.unseal(blob, phrase)).get("leggimi.json", b"{}"))
    except (OSError, backup.BackupError, ValueError) as e: raise SystemExit(f"Non riesco a leggerla: {e}")
    print(f"\nCopia del {time.strftime('%d/%m/%Y alle %H:%M', time.localtime(info.get('quando', 0)))}, EzyOpn {info.get('versione', '?')}.\nSostituisce impostazioni, chiavi, nomi, gruppi e regole di questo EzyOpn. OPNsense non viene toccato.")
    if not yes("Procedo?"): return print("Nessuna modifica.")
    with open(config, "rb") as f: db = tomllib.load(f).get("database", "/var/lib/ezyopn/ezyopn.db")
    env, aside = os.path.join(os.path.dirname(os.path.abspath(config)), "secrets.env"), time.strftime("/root/ezyopn-prima-%Y%m%d-%H%M%S")
    subprocess.run(["systemctl", "stop", "ezyopn"], check=True)
    try: done = backup.restore(blob, phrase, config, env, db, aside)
    finally:
        for f in (db, db + "-wal", db + "-shm"):
            if os.path.exists(f): shutil.chown(f, "ezyopn", "ezyopn")
        subprocess.run(["systemctl", "start", "ezyopn"])
    print("Fatto. Ripristinati: " + "; ".join(done) + f".\nQuello che c'era prima è in {aside}. Se è un'installazione nuova, imposta la password con --set-password.")
    print("La verifica in due passaggi non sta nelle copie: se la usavi, riaccendila da Impostazioni.")


def enable_claude(config):
    from .detective import HIGH, LOW, Claude, KeyFile, cost
    from .ettore import AiError
    text, c = _load(config)
    print("""
Claude indaga sugli avvisi quando premi «Indaga»: mette insieme ciò che la rete ha registrato, dice quanto è grave
e propone cosa fare. Non può modificare nulla: applichi tu.

Ogni indagine manda ad Anthropic i dati dell'avviso e del dispositivo. I nomi di persone e dispositivi diventano sigle;
i MAC e il registro dei siti non partono. Parte solo quando lo chiedi tu.

Serve una chiave API di Anthropic, da creare su platform.claude.com. Si paga a consumo, a parte dall'abbonamento a Claude.
""")
    if not yes("Procedo?"): return print("Nessuna modifica.")
    while True:
        key = getpass.getpass("Chiave API (non si vede mentre la incolli): ").strip()
        try:
            set_secrets("", {"K": key})
            models = Claude({}, key).models()
            if models: break
            print("La chiave funziona, ma non vede nessun modello.")
        except (AiError, ValueError) as e: print(f"Non funziona: {e}")
    print("\nModelli, con il costo stimato di un'indagine in dollari:\n" + "\n".join(f"  {i}. {m['name']}: {cost(m['id'], *LOW):.3f}-{cost(m['id'], *HIGH):.3f}" for i, m in enumerate(models, 1)))
    best = str(next((i for i, m in enumerate(models, 1) if m["line"] == "sonnet"), 1))
    while not (n := ask("Quale uso? Numero", best)).isdigit() or not 1 <= int(n) <= len(models): print("Numero non valido.")
    while not (l := ask("Tetto di spesa al mese, in dollari", "5")).isdigit() or not 1 <= int(l) <= 200: print("Un numero da 1 a 200.")
    KeyFile(c.get("database", "/var/lib/ezyopn/ezyopn.db")).drop()  # vale quella appena scritta, non una di prima messa nell'app
    _store(config, text, "claude", {"enabled": True, "model": models[int(n) - 1]["id"], "limit": int(l)}, {"EZYOPN_CLAUDE_KEY": key})
    print("Fatto. Negli avvisi trovi «Indaga». Modello e tetto si cambiano dalle Impostazioni dell'app.")
    print("Per una sorveglianza automatica accendi la Sentinella, nella pagina Claude dell'app.")


def _forget(config, name):
    """Toglie una chiave dal file dei segreti."""
    env = os.path.join(os.path.dirname(os.path.abspath(config)), "secrets.env")
    with open(env) as f: keep = [l for l in f.read().splitlines() if not l.startswith(name + "=")]
    write(env, "\n".join(keep) + "\n", 0o600)


def enable_virustotal(config):
    from .reputation import RepError, VirusTotal
    text, c = _load(config)
    print("""
VirusTotal raccoglie il giudizio di decine di antivirus ed elenchi su indirizzi e siti.
EzyOpn gli chiede solo se conosce un indirizzo o un sito: non dice quale dispositivo l'ha contattato e non manda file.
VirusTotal vede comunque l'indirizzo Internet di casa tua, come ogni sito.

Serve un account gratuito su virustotal.com: la chiave è nel menu del profilo, API key.
Il piano gratuito è solo per uso personale: 4 ricerche al minuto, 500 al giorno.
""")
    if not yes("Procedo?"): return print("Nessuna modifica.")
    while True:
        key = getpass.getpass("Chiave API (non si vede mentre la incolli): ").strip()
        try:
            if not re.fullmatch(r"[0-9a-fA-F]{64}", key): raise ValueError("la chiave ha 64 caratteri, cifre e lettere da a a f")
            VirusTotal(key).ask("example.com")
            break
        except (RepError, ValueError) as e: print(f"Non funziona: {e}")
    _store(config, text, "virustotal", {"enabled": True}, {"EZYOPN_VIRUSTOTAL_KEY": key})
    print("Fatto. Negli avvisi trovi «Verifica su VirusTotal». Il controllo automatico si accende dalla pagina Protezione.")


def disable_virustotal(config):
    text, c = _load(config)
    if not c.get("virustotal", {}).get("enabled"): return print("VirusTotal non è collegato.")
    _forget(config, "EZYOPN_VIRUSTOTAL_KEY")
    _store(config, text, "virustotal", {"enabled": False})
    print("Fatto. La chiave è stata tolta dal container.")


def enable_omada(config):
    from .omada import Controller, OmadaError, address
    from .phone import PhoneError
    text, c = _load(config)
    print("""
EzyOpn legge dal controller Omada, ogni minuto e nella rete di casa, a quale access point o switch è collegato ogni dispositivo,
con che segnale, e ti avvisa se un access point o uno switch non è raggiungibile. Se vuoi, può anche escludere un dispositivo, accendere la rete ospiti, riavviare, aggiornare e ottimizzare i canali.

Prima, nel controller Omada:
  1. apri Settings, Platform Integration, Open API e scegli Add New App;
  2. modo «Client», ruolo «Viewer», e solo il sito di casa. Per usare anche i comandi serve «Administrator»;
  3. copia Client ID e Client Secret. Non mandarli a nessuno: li incolli qui.
""")
    old = c.get("omada", {})
    while True:
        a = ask("Indirizzo del controller", f"{old['host']}:{old['port']}" if old.get("host") else "")
        try:
            u = urlsplit(a if "://" in a else "https://" + a)
            host, port = address(u.hostname), u.port or 8043
            fp = fingerprint(host, port)
            box = Controller(host, port, fp)
            v = box.info()["version"]
        except (PhoneError, OmadaError, OSError, ValueError) as e:
            print(f"Non funziona: {e}.")
            continue
        print(f"\nController Omada {v}. Impronta SHA-256 del suo certificato:\n  " + ":".join(re.findall("..", fp.upper())))
        print("Confrontala con quella che il browser mostra per la pagina del controller.")
        if yes("È la stessa?"): break
    while True:
        box.client, box.secret, box.token = ask("Client ID", old.get("client") or ""), getpass.getpass("Client Secret (non si vede mentre lo incolli): ").strip(), ""
        try:
            set_secrets("", {"K": box.secret})
            sites = box.sites()
            if not sites: raise OmadaError("il client non vede nessun sito: aggiungilo nella sua scheda")
            names = [n for _, n in sites]
            for i, n in enumerate(names, 1): print(f"  {i}. {n}")
            box.site = sites[int(choose("Quale sito è casa tua?", [str(i + 1) for i in range(len(sites))])) - 1][0] if len(sites) > 1 else sites[0][0]
            found = box.devices()
            try: seen = len(box.clients())
            except OmadaError as e: seen = None; print(f"Attenzione, non leggo chi è collegato: {e}")
            break
        except (OmadaError, ValueError) as e: print(f"Non funziona: {e}.")
    print(f"Collegamento riuscito: {len(found)} apparecchi Omada" + (f", {seen} dispositivi collegati." if seen is not None else "."))
    _store(config, text, "omada", {"enabled": True, "host": host, "port": port, "fingerprint": fp, "controller": box.cid, "client": box.client, "site": box.site}, {"EZYOPN_OMADA_SECRET": box.secret})
    print("Fatto. Trovi la pagina Wi-Fi nell'app, e la posizione nella pagina di ogni dispositivo. Dai al controller un indirizzo che non cambia.")


def _readmit(config, c):
    """Prima di scollegare Omada riammette chi e' stato escluso da EzyOpn: dopo non si potrebbe piu'."""
    from .omada import Controller, OmadaError
    o = c["omada"]
    try:
        with contextlib.closing(sqlite3.connect(c.get("database", "/var/lib/ezyopn/ezyopn.db"), timeout=10)) as db:
            r = db.execute("SELECT v FROM meta WHERE k='omada_out'").fetchone()
            out = list(json.loads(r[0]) or {}) if r else []
            if not out: return
            with open(os.path.join(os.path.dirname(os.path.abspath(config)), "secrets.env")) as f: key = next((l.split("=", 1)[1].strip().strip("'") for l in f if l.startswith("EZYOPN_OMADA_SECRET=")), "")
            box, left = Controller(o["host"], o["port"], o["fingerprint"], o["controller"], o["client"], key, o["site"]), {}
            for m in out:
                try: box.block(m, False)
                except OmadaError as e: left[m] = 1; print(f"Non riesco a riammettere {m} nel Wi-Fi ({e}): fallo da Omada.")
            db.execute("UPDATE meta SET v=? WHERE k='omada_out'", (json.dumps(left),))
            db.commit()
            if len(left) < len(out): print(f"Riammessi nel Wi-Fi: {len(out) - len(left)}.")
    except (OSError, sqlite3.Error) as e: print(f"Non riesco a controllare chi è escluso dal Wi-Fi ({e}): guarda in Omada.")


def disable_omada(config):
    text, c = _load(config)
    if not c.get("omada", {}).get("enabled"): return print("Omada non è collegato.")
    _readmit(config, c)
    _forget(config, "EZYOPN_OMADA_SECRET")
    _store(config, text, "omada", {"enabled": False})
    print("Fatto. La chiave è stata tolta dal container. L'app nella pagina Open API di Omada la elimini tu.\nLa rete ospiti resta com'è adesso: se è accesa, non si spegnerà più da sola.")


def _fritz(c):
    """L'indirizzo di un apparecchio AVM gia' visto in rete, da proporre."""
    try:
        with contextlib.closing(sqlite3.connect(f"file:{c.get('database', '/var/lib/ezyopn/ezyopn.db')}?mode=ro", uri=True)) as db:
            r = db.execute("SELECT ip FROM devices WHERE vendor LIKE 'AVM%' OR vendor LIKE 'FRITZ%' ORDER BY online DESC, last_seen DESC").fetchone()
        return r[0] if r else ""
    except sqlite3.Error: return ""


def enable_phone(config):
    from .phone import Fritz, PhoneError, address, masked
    text, c = _load(config)
    print("""
EzyOpn chiede ogni minuto al FRITZ!Box se i numeri di telefono sono registrati presso l'operatore, e ti avvisa se cadono.
Legge soltanto: non cambia nulla nel box.

Prima, nel FRITZ!Box:
  1. in Rete domestica, Rete, Impostazioni di rete, consenti l'accesso alle applicazioni;
  2. in Sistema, Utenti FRITZ!Box, crea un utente solo per EzyOpn, senza accesso da Internet,
     con il permesso per la telefonia (messaggi vocali, FRITZ!App Fon ed elenco chiamate).
""")
    old = c.get("phone", {})
    while True:
        try:
            host, user = address(ask("Indirizzo del FRITZ!Box", old.get("host") or _fritz(c))), ask("Nome utente", old.get("user") or "ezyopn")
            pw = getpass.getpass("Password (non si vede mentre la scrivi): ")
            if not pw: raise PhoneError("manca la password")
            found = Fritz(host, user, pw).numbers()
            break
        except PhoneError as e: print(f"Non funziona: {e}.")
    if not found: print("Collegamento riuscito, ma il box non ha numeri VoIP: per una linea analogica o ISDN lo stato non è disponibile.")
    if not found and not yes("Attivo lo stesso?"): return print("Nessuna modifica.")
    said = {"ok": "operativo", "call": "operativo, in chiamata", "bad": "non operativo", "off": "disattivato nel box", "unknown": "stato sconosciuto"}
    for n in found: print(f"  {masked(n['number'])}: {said[n['state']]}")
    key = base64.b64encode(pw.ljust(16, "\n").encode()).decode()  # nel file dei segreti ogni carattere e' ammesso cosi'
    _store(config, text, "phone", {"enabled": True, "host": host, "user": user}, {"EZYOPN_PHONE_PASSWORD": key})
    print("Fatto. Trovi la pagina Telefono nell'app. Riserva al FRITZ!Box un indirizzo che non cambia.")


def disable_phone(config):
    text, c = _load(config)
    if not c.get("phone", {}).get("enabled"): return print("Il telefono non è collegato.")
    _forget(config, "EZYOPN_PHONE_PASSWORD")
    _store(config, text, "phone", {"enabled": False})
    print("Fatto. La password è stata tolta dal container. L'utente nel FRITZ!Box lo elimini tu.")


def disable_claude(config):
    from .detective import KeyFile
    text, c = _load(config)
    if not KeyFile(c.get("database", "/var/lib/ezyopn/ezyopn.db")).drop() and not c.get("claude", {}).get("enabled"): return print("Claude non è collegato.")
    _forget(config, "EZYOPN_CLAUDE_KEY")
    _store(config, text, "claude", {"enabled": False})
    print("Fatto. Revoca la chiave su platform.claude.com, se non ti serve più.")


def enable_cloudflare(config):
    text, c = _load(config)
    print("""
Accesso da fuori casa con Cloudflare. Prima, nel sito di Cloudflare:

1. Zero Trust > Access controls > Applications > Create new application > Self-hosted and private.
   Aggiungi un nome pubblico, per esempio ezyopn.tuodominio.it.
   Una sola regola: consenti la tua email. Attiva la verifica a più fattori.
2. Zero Trust, Networks: crea un tunnel (cloudflared) e copia il token.
   Collega il nome pubblico a  http://127.0.0.1:8788
""")
    team = ask("Nome del team, quello in NOME.cloudflareaccess.com").removeprefix("https://").strip("/").lower()
    if not team.endswith(".cloudflareaccess.com"): team += ".cloudflareaccess.com"
    try:
        if not auth.Access(team, "x", ["x"])._fetch()["keys"]: raise ValueError("nessuna chiave")
    except (OSError, ValueError, KeyError) as e: raise SystemExit(f"Non trovo il team {team}: {e}")
    while not re.fullmatch(r"[0-9a-f]{64}", aud := ask("Application Audience (AUD) Tag dell'applicazione").lower()): print("Sono 64 cifre e lettere da a a f.")
    while True:
        mails = ask("Email che possono entrare, separate da virgola").replace(" ", "").split(",")
        if all(re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", e) for e in mails): break
        print("Email non valida.")
    while not re.fullmatch(r"[\w+/=\-]{50,2000}", token := getpass.getpass("Token del tunnel (non si vede): ").strip().split(" ")[-1]): print("Token non valido.")
    if not shutil.which("cloudflared"):
        print("Installo cloudflared dal repository di Cloudflare...")
        with urllib.request.urlopen("https://pkg.cloudflare.com/cloudflare-main.gpg", timeout=30) as r: key = r.read(100_000)
        os.makedirs("/usr/share/keyrings", exist_ok=True)
        with open("/usr/share/keyrings/cloudflare-main.gpg", "wb") as f: f.write(key)
        with open("/etc/apt/sources.list.d/cloudflared.list", "w") as f:
            f.write("deb [signed-by=/usr/share/keyrings/cloudflare-main.gpg] https://pkg.cloudflare.com/cloudflared any main\n")
        subprocess.run(["apt-get", "update", "-qq"], check=True)
        subprocess.run(["apt-get", "install", "-y", "-qq", "cloudflared"], check=True)
    _store(config, text, "access", {"enabled": True, "team": team, "aud": aud, "emails": mails})
    write(os.path.join(os.path.dirname(os.path.abspath(config)), "tunnel.env"), f"TUNNEL_TOKEN={token}\n", 0o600)
    subprocess.run(["systemctl", "enable", "ezyopn-tunnel"], check=True, capture_output=True)
    subprocess.run(["systemctl", "restart", "ezyopn-tunnel"], check=True)
    print("Fatto. Prova dal telefono con il Wi-Fi spento, poi in una finestra anonima: deve fermarsi alla pagina di Cloudflare.")


def enable_notify(config):
    from .notify import post
    text, c = _load(config)
    print("""
Gli avvisi arrivano con ntfy, un'app gratuita per iPhone e Android. Installala sul telefono prima di continuare.
Il server predefinito, ntfy.sh, è pubblico: chi conosce il nome del canale legge gli avvisi. Ne creo uno casuale,
trattalo come una password. In alternativa puoi usare un server ntfy tuo.
""")
    old = c.get("notify", {})
    url = ask("Server ntfy", old.get("url") or "https://ntfy.sh").rstrip("/")
    topic = old.get("topic") or "ezyopn-" + secrets.token_urlsafe(18)
    token = ""
    if url == "https://ntfy.sh": print("Con ntfy.sh non servono account, password o token.")
    else:
        while (token := getpass.getpass("Token del tuo server ntfy, comincia con tk_ (non si vede; Invio se non serve): ").strip()) and not re.fullmatch(r"tk_\w{13,}", token):
            print("Non è un token di ntfy: comincia con tk_. Se il server non lo chiede premi solo Invio.")
    private = not yes("Scrivo negli avvisi i nomi dei dispositivi? Con «n» dicono solo di aprire l'app")
    app = ask("Indirizzo da aprire toccando l'avviso; se usi Cloudflare metti quello pubblico", old.get("app_url") or _app(c)).rstrip("/")
    hook = ask("Webhook per Home Assistant o n8n (Invio per saltare)", old.get("webhook") or "")
    text = text if "notify" in c else text.rstrip("\n") + "\n" + EXTRA["notify"]
    text = set_values(text, {"notify": {"topic": topic}})
    write(config, text, 0o640)  # se ci si ferma qui, la volta dopo il canale resta lo stesso
    print(f"\nNell'app ntfy tocca +, poi iscriviti al canale:\n\n  {topic}\n" + (f"  server: {url}\n" if url != "https://ntfy.sh" else ""))
    input("Premi Invio quando hai fatto: ")
    try:
        post(url, {"topic": topic, "title": "EzyOpn", "message": "Le notifiche funzionano.", "click": app}, {"Authorization": "Bearer " + token} if token else {})
    except (OSError, ValueError) as e: raise SystemExit(f"Non riesco a inviare: {e}")
    if not yes("È arrivato l'avviso di prova?"): return print("Notifiche non attivate. Controlla il nome del canale e ripeti il comando: il canale resta lo stesso.")
    _store(config, text, "notify", {"enabled": True, "url": url, "topic": topic, "private": private, "webhook": hook, "app_url": app}, {"EZYOPN_NTFY_TOKEN": token} if token else None)
    print("Fatto. In Impostazioni scegli per cosa essere avvisato.")


def enable_fingerbank(config):
    from .fingerbank import Refused, ask as interrogate, read
    text, c = _load(config)
    print("""
Fingerbank riconosce che tipo di apparecchio è ogni dispositivo: una TV, una telecamera, una console.
EzyOpn ascolta gli annunci DHCP della sua rete e invia a Fingerbank solo l'impronta DHCP e le prime tre
coppie del MAC, che indicano il produttore. Mai nomi, indirizzi IP o MAC completi. Le impronte che
Fingerbank non conosce entrano nel suo archivio.

Serve una chiave gratuita: registrati su https://api.fingerbank.org/users/register e copia la «API key».
Usane una sola per tutta la casa: Fingerbank blocca chi ne usa più di una dalla stessa linea.
""")
    if not yes("Hai la chiave e vuoi procedere?"): return print("Nessuna modifica.")
    while True:
        key = getpass.getpass("API key (non si vede): ").strip()
        try:
            set_secrets("", {"K": key})
            x = interrogate(key, {"dhcp_fingerprint": "1,33,3,6,12,15,28,51,58,59,119"})
            print("Chiave valida" + (f": un'impronta di prova risulta «{read(x)[0]}»." if x else "."))
            break
        except (Refused, ValueError) as e: print(f"Non funziona: {e}")
    _store(config, text, "fingerbank", {"enabled": True}, {"EZYOPN_FINGERBANK_KEY": key})
    subprocess.run(["systemctl", "enable", "ezyopn-dhcp"], check=True, capture_output=True)
    subprocess.run(["systemctl", "restart", "ezyopn-dhcp"], check=True)
    time.sleep(2)
    if subprocess.run(["systemctl", "is-active", "--quiet", "ezyopn-dhcp"]).returncode: print("Attenzione: l'ascolto DHCP non è partito, quindi vedrai solo i produttori. Il motivo: journalctl -u ezyopn-dhcp")
    print("Fatto. I primi risultati arrivano in pochi minuti, in Dispositivi. Diventano precisi quando ogni dispositivo si ricollega alla rete.")


def disable_fingerbank(config):
    from .store import Store
    text, c = _load(config)
    if not c.get("fingerbank", {}).get("enabled"): return print("Il riconoscimento non è attivo.")
    _store(config, text, "fingerbank", {"enabled": False})
    s = Store(c["database"])
    s.write("DELETE FROM fingers")
    s.write("DELETE FROM kinds")
    s.write("UPDATE devices SET guess='', guess_kind='', guess_score=0, guess_from=''")
    print("Fatto: riconoscimento spento e risultati cancellati.")


def _memory():
    """MB di memoria del container."""
    with open("/proc/meminfo") as f: return int(re.search(r"MemTotal:\s+(\d+)", f.read())[1]) // 1024


def enable_console(config):
    from .console import HOSTS, USER
    text, c = _load(config)
    host = Opnsense(c["opnsense"]["url"], "x", "x").host
    print(f"""
La console apre nell'app un terminale SSH su OPNsense ({host}). Chi la usa puo' cambiare tutto nel firewall.
Si apre solo dalla rete di casa, mai da Cloudflare, e ogni volta chiede la password dell'app e poi quella di OPNsense.

Prima, in OPNsense, System, Settings, Administration, Secure Shell:
  - Secure Shell Server: acceso, con Listen Interfaces solo LAN
  - Login: serve un accesso con password. Per root anche «Permit root user login»
Lascia chiusa la porta SSH verso Internet.
""")
    if not yes("Procedo?"): return print("Nessuna modifica.")
    user = ask("Utente di OPNsense", c.get("console", {}).get("user", "root"))
    port = ask("Porta SSH", str(c.get("console", {}).get("port", 22)))
    if not USER.fullmatch(user) or not port.isdigit() or not 0 < int(port) < 65536: raise SystemExit("Utente o porta non validi.")
    if not shutil.which("ssh"):
        print("Installo il client ssh...")
        subprocess.run("apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends openssh-client >/dev/null", shell=True, check=True)
    r = subprocess.run(["ssh-keyscan", "-T", "8", "-p", port, "--", host], capture_output=True, text=True)
    keys = [l.split(" ", 1)[1] for l in r.stdout.splitlines() if l and not l.startswith("#") and len(l.split()) == 3]
    if not keys: raise SystemExit(f"OPNsense non risponde in SSH su {host}, porta {port}. Accendi Secure Shell come sopra e ripeti.")
    lines = "".join(f"opnsense {k}\n" for k in keys)
    print("\nImpronte di OPNsense:\n")
    print(subprocess.run(["ssh-keygen", "-lf", "-"], input=lines, capture_output=True, text=True).stdout)
    print("Sono le stesse che mostra la console di OPNsense, nella macchina virtuale in Proxmox, alla voce SSH.")
    if not yes("Coincidono?"): return print("Nessuna modifica.")
    write(HOSTS, lines, 0o640)
    _store(config, text, "console", {"enabled": True, "user": user, "port": int(port)})
    print("Fatto. Nell'app apri Avanzate.")


def disable_2fa(config):
    """Per chi ha perso il telefono: chi arriva qui comanda gia' il container."""
    import contextlib, sqlite3
    from .twofa import KEY
    _, c = _load(config)
    with contextlib.closing(sqlite3.connect(c.get("database", "/var/lib/ezyopn/ezyopn.db"), timeout=10)) as db:
        n = db.execute("DELETE FROM meta WHERE k=?", (KEY,)).rowcount
        db.commit()
    print("Verifica in due passaggi tolta: per entrare basta la password. Puoi riaccenderla dall'app, in Impostazioni." if n else "La verifica in due passaggi è già spenta.")


def disable_console(config):
    from .console import HOSTS
    text, c = _load(config)
    if os.path.exists(HOSTS): os.remove(HOSTS)
    if not c.get("console", {}).get("enabled"): return print("La console non è attiva.")
    _store(config, text, "console", {"enabled": False})
    print("Console tolta. Se non ti serve ad altro, spegni anche Secure Shell in OPNsense.")


def enable_nuclei(config):
    from . import scanner
    text, c = _load(config)
    print("""
Nuclei cerca falle note e password di fabbrica nei dispositivi di casa. Lo lanci tu, un dispositivo alla volta,
dalla sua pagina nell'app. Gira in un processo separato che non vede chiavi e dati di EzyOpn.

Apparecchi vecchi o delicati possono bloccarsi durante un controllo. Usalo solo su dispositivi tuoi.
Scarica circa 60 MB e ne occupa 150.
""")
    m, free = _memory(), shutil.disk_usage("/opt").free // 1_000_000
    if m < 900: raise SystemExit(f"Il container ha {m} MB di memoria e ne servono 1024. Nella shell di Proxmox, con il numero del tuo container:\n\n  pct set 105 --memory 1024\n\nVale subito, senza riavviare. Poi ripeti questo comando.")
    if free < 400: raise SystemExit(f"Sul disco del container restano {free} MB e ne servono 400. Nella shell di Proxmox:\n\n  pct resize 105 rootfs +2G")
    if not yes("Procedo?"): return print("Nessuna modifica.")
    try: scanner.install()
    except (OSError, ValueError) as e: raise SystemExit(f"Non riesco a scaricare Nuclei: {e}")
    subprocess.run(["systemctl", "enable", "ezyopn-scan"], check=True, capture_output=True)
    subprocess.run(["systemctl", "restart", "ezyopn-scan"], check=True)
    _store(config, text, "nuclei", {"enabled": True})
    time.sleep(2)
    if subprocess.run(["systemctl", "is-active", "--quiet", "ezyopn-scan"]).returncode: raise SystemExit("Il servizio dei controlli non è partito. Il motivo: journalctl -u ezyopn-scan")
    print("Fatto. Nell'app apri un dispositivo e scegli Controllo di sicurezza.")


def disable_nuclei(config):
    from . import scanner
    text, c = _load(config)
    subprocess.run(["systemctl", "disable", "--now", "ezyopn-scan"], capture_output=True)
    shutil.rmtree(os.path.dirname(scanner.BIN), ignore_errors=True)
    if c.get("nuclei", {}).get("enabled"): _store(config, text, "nuclei", {"enabled": False})
    print("Fatto: Nuclei è stato tolto.")


def enable_ntopng(config):
    """Collega il plugin: indirizzo, impronta, MAC e token arrivano in JSON dallo script di installazione."""
    from .apps import Plugin, PluginError
    text, c = _load(config)
    if sys.stdin.isatty():
        return print("""
Il plugin delle app usate è facoltativo. Si installa dalla shell del nodo Proxmox, e si collega da solo:

  bash -c "$(curl -fsSL https://raw.githubusercontent.com/massan71/ezyopn/main/plugins.sh)" -- install ntopng
""")
    try:
        x = json.load(sys.stdin)
        set_secrets("", {"K": x["token"]})
        Plugin(x, x["token"]).status()
    except (PluginError, ValueError, KeyError) as e: raise SystemExit(f"Il plugin non è utilizzabile: {e}")
    _store(config, text, "ntopng", {"enabled": True, "url": x["url"], "fingerprint": x["fingerprint"], "mac": x.get("mac", "")}, {"EZYOPN_NTOPNG_TOKEN": x["token"]})
    print("Plugin collegato a EzyOpn.")


def disable_ntopng(config):
    from .store import Store
    text, c = _load(config)
    if not c.get("ntopng", {}).get("enabled"): return print("Il plugin non è collegato.")
    _store(config, text, "ntopng", {"enabled": False})
    Store(c["database"]).write("DELETE FROM apps")
    print("Plugin scollegato e dati sulle app cancellati.")


def enable_logs(config):
    """Collega il plugin del registro: gli eventi del SIEM vanno li'."""
    from .apps import PluginError
    from .logs import Logs
    text, c = _load(config)
    if sys.stdin.isatty():
        return print("""
Il registro degli eventi è facoltativo. Si installa dalla shell del nodo Proxmox, e si collega da solo:

  bash -c "$(curl -fsSL https://raw.githubusercontent.com/massan71/ezyopn/main/plugins.sh)" -- install logs

Con Splunk al posto di VictoriaLogs: scrivi splunk invece di logs.
""")
    if c["siem"].get("enabled") and c["siem"].get("protocol") != "plugin": raise SystemExit("EzyOpn invia già gli eventi a un SIEM: togli prima quello dalla configurazione.")
    try:
        x = json.load(sys.stdin)
        set_secrets("", {"K": x["token"]})
        p = Logs(x, x["token"])
        for i in range(10):  # e' appena partito
            if p.status().get("on"): break
            time.sleep(3)
        else: raise PluginError("il registro non è partito")
    except (PluginError, ValueError, KeyError) as e: raise SystemExit(f"Il plugin non è utilizzabile: {e}")
    _store(config, set_values(text, {"siem": {"enabled": True, "protocol": "plugin"}}), "logs", {"enabled": True, "url": x["url"], "fingerprint": x["fingerprint"], "mac": x.get("mac", "")}, {"EZYOPN_LOGS_TOKEN": x["token"]})
    print("Plugin collegato a EzyOpn.")


def disable_logs(config):
    from .store import Store
    text, c = _load(config)
    if not c.get("logs", {}).get("enabled"): return print("Il plugin non è collegato.")
    _store(config, set_values(text, {"siem": {"enabled": False, "protocol": "tls"}}), "logs", {"enabled": False})
    Store(c["database"]).write("DELETE FROM queue")
    print("Registro scollegato.")


def enable_trap(config):
    """Collega la trappola, dopo aver verificato che sia davvero chiusa."""
    from .apps import Plugin, PluginError
    text, c = _load(config)
    if sys.stdin.isatty():
        return print("""
La trappola è facoltativa. Si installa dalla shell del nodo Proxmox, e si collega da sola:

  bash -c "$(curl -fsSL https://raw.githubusercontent.com/massan71/ezyopn/main/plugins.sh)" -- install trap
""")
    try:
        x = json.load(sys.stdin)
        set_secrets("", {"K": x["token"]})
        p = Plugin(x, x["token"])
        for i in range(8):
            s = p.status()
            if s.get("on"): break
            time.sleep(2)
        else: raise PluginError("la trappola non è partita")
        if s.get("sealed") is not True: raise PluginError("il recinto sul nodo Proxmox non tiene")
    except (PluginError, ValueError, KeyError) as e: raise SystemExit(f"La trappola non è utilizzabile: {e}")
    _store(config, text, "trap", {"enabled": True, "url": x["url"], "fingerprint": x["fingerprint"], "mac": x.get("mac", "")}, {"EZYOPN_TRAP_TOKEN": x["token"]})
    print("Trappola collegata a EzyOpn.")


def disable_trap(config):
    """Prima chiude le porte verso Internet: senza la trappola porterebbero a un indirizzo di nessuno."""
    from .store import Store
    text, c = _load(config)
    if not c.get("trap", {}).get("enabled"): return print("La trappola non è collegata.")
    s = Store(c["database"])
    s.set_meta("doors_open", {n: {**x, "until": 1} if x["mac"] == c["trap"]["mac"].lower() else x for n, x in (s.meta("doors_open") or {}).items()})  # il servizio le chiude appena riparte
    s.write("DELETE FROM trap")
    for k in ("trap_signs", "trap_rev", "trap_breach", "trap_flaws", "trap_baits"): s.set_meta(k, None)  # i blocchi dello scudo li toglie il servizio, che senza trappola non ne vuole
    _store(config, text, "trap", {"enabled": False})
    print("Trappola scollegata.")


def enable_gluetun(config):
    """Collega il plugin della VPN: i dati arrivano in JSON dallo script di installazione. OPNsense si prepara poi dall'app."""
    from .apps import PluginError
    from .tunnel import Gluetun
    text, c = _load(config)
    if sys.stdin.isatty():
        return print("""
Il plugin della VPN è facoltativo. Si installa dalla shell del nodo Proxmox, e si collega da solo:

  bash -c "$(curl -fsSL https://raw.githubusercontent.com/massan71/ezyopn/main/plugins.sh)" -- install gluetun
""")
    if not c.get("control", {}).get("enabled"): raise SystemExit("Attiva prima le modifiche: ezyopn --enable-control")
    try:
        x = json.load(sys.stdin)
        set_secrets("", {"K": x["token"]})
        nic = x["transit"]["mac"].lower()
        if not re.fullmatch(r"([0-9a-f]{2}:){5}[0-9a-f]{2}", nic): raise ValueError("scheda di OPNsense non valida")
        Gluetun(x, x["token"]).status()
    except (PluginError, ValueError, KeyError, TypeError) as e: raise SystemExit(f"Il plugin non è utilizzabile: {e}")
    _store(config, text, "gluetun", {"enabled": True, "url": x["url"], "fingerprint": x["fingerprint"], "mac": x["mac"], "nic": nic}, {"EZYOPN_GLUETUN_TOKEN": x["token"]})
    print("Plugin collegato a EzyOpn.")


def disable_gluetun(config):
    """Libera la scheda in OPNsense, poi scollega. Se OPNsense non risponde non cambia nulla: lo script di rimozione si ferma."""
    from .control import Control
    from .household import VPN
    from .store import Store
    from .tunnel import NAME, help_for, unlink
    text, c = _load(config)
    if not c.get("gluetun", {}).get("enabled"): return print("Il plugin non è collegato.")
    subprocess.run(["systemctl", "stop", "ezyopn"], check=True)
    p = c["opnsense"]
    try:
        store = Store(c["database"])
        s = store.meta("settings", {})
        fw = Opnsense(p["url"], os.environ["EZYOPN_API_KEY"], os.environ["EZYOPN_API_SECRET"], ca_file=p.get("ca_file", ""), fingerprint=p.get("fingerprint", ""))
        if s.get("vpn", {}).get("gateway") == NAME:
            Control(c["control"], fw, store, None, None)._vpn_off()
            store.set_meta("settings", {**s, "vpn": VPN})
        if store.meta("vpn_plug"): unlink(fw, store)
    except OpnError as e:
        subprocess.run(["systemctl", "start", "ezyopn"], check=True)
        raise SystemExit(f"Non riuscito: {help_for(e)}")
    _store(config, text, "gluetun", {"enabled": False})
    print("Plugin scollegato: regole, gateway e scheda tolti da OPNsense.")


def enable_ha(config):
    text, c = _load(config)
    if not c.get("control", {}).get("enabled"): raise SystemExit("Attiva prima le modifiche: ezyopn --enable-control")
    token = _token("EZYOPN_HA_TOKEN")
    _store(config, text, "ha", {"enabled": True}, {"EZYOPN_HA_TOKEN": token})
    items, base = _local(c, "/api/ha", token)["items"], _app(c)
    print("\nIn Home Assistant aggiungi a secrets.yaml:\n\n" + f'ezyopn: "Bearer {token}"' + "\n\nE a configuration.yaml:\n\nswitch:")
    for i in items:
        print(f"""  - platform: rest
    name: {json.dumps(i['name'], ensure_ascii=False)}
    unique_id: ezyopn_{i['item'].replace(':', '_')}
    resource: {base}/api/ha?item={i['item']}
    headers:
      Authorization: !secret ezyopn
      Content-Type: application/json
    body_on: '{{"on": true}}'
    body_off: '{{"on": false}}'
    is_on_template: "{{{{ value_json.on }}}}"
    verify_ssl: false""")
    print("""
Riavvia Home Assistant. Il token può solo mettere in pausa gruppi e dispositivi e cambiare modalità.
Per Alexa, esponi questi interruttori da Home Assistant. Se crei altri gruppi, ripeti questo comando.""")


def enable_mcp(config):
    text, c = _load(config)
    print("""
Claude potrà leggere stato, dispositivi, traffico, allarmi e regole, e preparare proposte.
Non può applicarle: le approvi tu nell'app. I dati che legge vengono inviati a Claude.
""")
    if not yes("Procedo?"): return print("Nessuna modifica.")
    token = _token("EZYOPN_MCP_TOKEN")
    _store(config, text, "mcp", {"enabled": True}, {"EZYOPN_MCP_TOKEN": token})
    env = {"EZYOPN_URL": _app(c), "EZYOPN_TOKEN": token}
    if c["api"].get("cert_file"):
        with open(c["api"]["cert_file"]) as f: env["EZYOPN_FINGERPRINT"] = hashlib.sha256(ssl.PEM_cert_to_DER_cert(f.read().split("-----END CERTIFICATE-----")[0] + "-----END CERTIFICATE-----\n")).hexdigest()
    print("\nSul computer dove usi Claude, scarica il collegamento:\n\n  curl -fsSLO https://raw.githubusercontent.com/massan71/ezyopn/main/tools/ezyopn-mcp.py\n"
          "\nCon Claude Code, dalla stessa cartella:\n\n  claude mcp add --scope user ezyopn " + " ".join(f"-e {k}={v}" for k, v in env.items()) + ' -- python3 "$PWD/ezyopn-mcp.py"\n'
          "\nCon l'app Claude per computer, in Impostazioni > Sviluppatore > Modifica configurazione:\n\n"
          + json.dumps({"mcpServers": {"ezyopn": {"command": "python3", "args": ["/percorso/ezyopn-mcp.py"], "env": env}}}, indent=2) + "\n\nIl token vale come una password.")
