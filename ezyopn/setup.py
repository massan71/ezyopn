"""Configurazione guidata: fa le domande, prova OPNsense e scrive i file."""
import getpass, hashlib, json, os, re, shutil, socket, ssl, subprocess, tomllib
from urllib.parse import urlsplit
from . import auth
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


def yes(q): return ask(q + " (s/n)").lower() in ("s", "si", "sì", "y")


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
        if a.lower() == "dopo":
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
    siem = {"enabled": False}
    if h := ask("\nIndirizzo del SIEM (Invio per saltare)"):
        proto = choose("Protocollo", ("tls", "tcp", "udp"))
        while not (p := ask("Porta", "6514" if proto == "tls" else "514")).isdigit() or not 0 < int(p) < 65536: print("Porta non valida.")
        siem = {"enabled": True, "host": h, "port": int(p), "protocol": proto, "format": choose("Formato", ("ecs", "cef", "syslog"))}
    print()
    while True:
        pw = getpass.getpass(f"Password per l'app (almeno {auth.MIN_PASSWORD} caratteri): ")
        if len(pw) < auth.MIN_PASSWORD: print("Troppo corta.")
        elif pw != getpass.getpass("Ripeti: "): print("Le due password sono diverse.")
        else: break
    with open(config) as f: text = f.read()
    text = set_values(text, {"opnsense": {"url": url, "fingerprint": fp}, "syslog": {"allow_from": [ip]}, "siem": siem})
    env = os.path.join(d, "secrets.env")
    with open(env) as f: old = f.read()
    write(env, set_secrets(old, {"EZYOPN_API_KEY": key, "EZYOPN_API_SECRET": sec}), 0o600)
    write(config, text, 0o640)
    c = tomllib.loads(text)
    auth.write_password(c.get("password_file", os.path.join(d, "password")), pw)
    subprocess.run(["systemctl", "enable", "ezyopn"], check=True, capture_output=True)
    subprocess.run(["systemctl", "restart", "ezyopn"], check=True)
    me = my_ip(ip)
    print(f"\nEzyOpn è attivo.\n\n  App:  https://{me}:{c['api']['port']}   (il browser avvisa: il certificato è autofirmato)\n"
          f"\n  Ultimo passo in OPNsense, System > Settings > Logging > Remote:\n"
          f"  trasporto UDP(4), applicazione filterlog, indirizzo {me}, porta {c['syslog']['port']}\n")
