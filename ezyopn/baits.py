"""Le esche: file finti da lasciare nelle cartelle di casa. Le credenziali che contengono aprono solo la trappola: chi le usa ha letto quel file."""
import csv, io, secrets, time
from .inventory import clean
from .rules import RuleError

MOST = 12
KINDS = {"txt": ("password.txt", "Appunti con password"), "csv": ("Passwords.csv", "Password esportate dal browser"), "env": ("portale.env", "Configurazione di un programma")}
USERS = ("svc_backup", "svc_report", "adm_portale", "svc_sync", "adm_web", "svc_scan", "adm_archivio", "svc_stampa")
CHARS = "abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"


def make(name, kind, taken):
    name = clean(name, 60).strip()
    if not name: raise RuleError("Scrivi dove metterai il file, per riconoscerlo quando scatta.")
    if kind not in KINDS: raise RuleError("Scegli un tipo di file.")
    if len(taken) >= MOST: raise RuleError(f"Al massimo {MOST} esche: togline una.")
    r = lambda n: "".join(secrets.choice(CHARS) for _ in range(n))
    free = [u for u in USERS if u not in {b["user"] for b in taken}] or USERS
    return {"id": secrets.token_hex(4), "name": name, "kind": kind, "user": secrets.choice(free), "password": f"{r(5)}-{r(6)}!{secrets.randbelow(90) + 10}", "token": r(22), "ts": time.time()}


def text(b, ip):
    """Solo indirizzi della trappola: chi li prova non deve disturbare nessun altro."""
    u, p, link = b["user"], b["password"], f"http://{ip}/p/{b['token']}"
    if b["kind"] == "csv":
        f = io.StringIO()
        w = csv.writer(f)
        w.writerows([("name", "url", "username", "password", "note"), ("Portale", link, u, p, ""), ("Backup", f"http://{ip}/backup/", u, p, "copie notturne"), ("SQL", f"http://{ip}:8530/", "sa", p, "")])
        return f.getvalue()
    if b["kind"] == "env": return f"APP_ENV=production\nPORTAL_URL={link}\nPORTAL_USER={u}\nPORTAL_PASSWORD={p}\nPORTAL_API_KEY={b['token']}\nDB_HOST={ip}\nDB_PORT=1433\nDB_USER={u}\nDB_PASSWORD={p}\nSSH_HOST={ip}\n"
    return f"Portale\r\n{link}\r\nutente: {u}\r\npassword: {p}\r\n\r\nServer (ssh e desktop remoto)\r\n{ip}\r\nutente: {u}\r\npassword: la stessa\r\n\r\nCopie: http://{ip}/backup/\r\n"
