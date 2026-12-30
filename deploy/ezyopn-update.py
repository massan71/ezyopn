#!/usr/bin/python3
"""Aggiorna EzyOpn all'ultima release pubblicata su GitHub. Lo avvia systemd come root quando l'app lascia la richiesta.

L'app non sceglie che cosa installare: il contenuto della richiesta non viene letto, e il repository e' scritto qui.
Se la versione nuova non risponde, torna quella di prima.
"""
import io, json, os, re, shutil, ssl, subprocess, sys, tarfile, tempfile, time, tomllib, urllib.request

REPO = "massan71/ezyopn"
APP, REQUEST, STATE, CONFIG = "/opt/ezyopn", "/var/lib/ezyopn/update-request", "/run/ezyopn-update/state.json", "/etc/ezyopn/ezyopn.toml"


def say(step, text="", **more):
    """Lo stato, leggibile dall'app. Sta in una cartella dove scrive solo root."""
    os.makedirs(os.path.dirname(STATE), mode=0o755, exist_ok=True)
    with open(STATE + ".tmp", "w") as f: json.dump({"step": step, "text": text, "ts": time.time(), **more}, f)
    os.chmod(STATE + ".tmp", 0o644)
    os.replace(STATE + ".tmp", STATE)
    print(step, text, flush=True)


def get(url, limit):
    with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "EzyOpn"}), timeout=60) as r: data = r.read(limit + 1)
    if len(data) > limit: raise ValueError("risposta troppo grande")
    return data


def download(into):
    tags = [r["tag_name"] for r in json.loads(get(f"https://api.github.com/repos/{REPO}/releases?per_page=30", 5_000_000)) if not r["draft"] and not r["prerelease"] and re.fullmatch(r"v?\d{1,5}(\.\d{1,5}){1,3}", r["tag_name"])]
    if not tags: raise ValueError("nessuna release trovata")
    tag = max(tags, key=numbers)
    sha = json.loads(get(f"https://api.github.com/repos/{REPO}/commits/{tag}", 5_000_000))["sha"]
    if not re.fullmatch(r"[0-9a-f]{40}", sha): raise ValueError("versione non riconosciuta")
    with tarfile.open(fileobj=io.BytesIO(get(f"https://codeload.github.com/{REPO}/tar.gz/{sha}", 60_000_000)), mode="r:gz") as t: t.extractall(into, **({"filter": "data"} if hasattr(tarfile, "data_filter") else {}))
    top, = os.listdir(into)
    src = os.path.join(into, top)
    new, now = version(src), version(APP)
    if new != numbers(tag): raise ValueError("il contenuto non corrisponde alla versione pubblicata")
    if now and new < now: raise ValueError("la versione installata è già più recente dell'ultima release")
    return src, sha


def numbers(text): return tuple(map(int, text.lstrip("v").split(".")))


def version(folder):
    try:
        with open(os.path.join(folder, "ezyopn", "events.py"), encoding="utf-8") as f: m = re.search(r'^VERSION = "(\d+(?:\.\d+)*)"', f.read(), re.M)
        return m and numbers(m[1])
    except OSError: return None


def check(src):
    """Prima di toccare qualcosa: i file ci sono e Python li capisce."""
    for f in ("install.sh", "ezyopn/__main__.py", "ezyopn/web/index.html"):
        if not os.path.isfile(os.path.join(src, f)): raise ValueError(f"manca {f}")
    for f in os.listdir(os.path.join(src, "ezyopn")):
        if f.endswith(".py"):
            with open(os.path.join(src, "ezyopn", f), encoding="utf-8") as h: compile(h.read(), f, "exec")


def healthy(tries=20):
    """Il servizio e' acceso e l'app risponde, per tre volte di seguito."""
    with open(CONFIG, "rb") as f: a = tomllib.load(f).get("api", {})
    ctx, good = ssl.create_default_context(), 0
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE  # solo verso questo stesso container
    url = f"http{'s' if a.get('cert_file') else ''}://127.0.0.1:{a.get('port', 8787)}/"
    for _ in range(tries):
        time.sleep(2)
        try:
            with urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=ctx)).open(url, timeout=5) as r: good = good + 1 if b"EzyOpn" in r.read(100_000) else 0
        except OSError: good = 0
        if good == 3: return True
    return False


def swap(old):
    """Scambia la versione in uso con quella messa da parte: cosi' si puo' anche cambiare idea."""
    shutil.rmtree(APP + ".scambio", ignore_errors=True)
    os.rename(APP, APP + ".scambio")
    os.rename(old, APP)
    os.rename(APP + ".scambio", old)
    subprocess.run(["systemctl", "restart", "ezyopn"])
    subprocess.run(["systemctl", "try-restart", "ezyopn-dhcp", "ezyopn-ears", "ezyopn-scan"])


def back(old):
    if not os.path.isfile(os.path.join(old, "ezyopn", "__main__.py")): return say("failed", "Non c'è una versione precedente a cui tornare")
    say("rollback", "Torno alla versione di prima")
    try:
        swap(old)
        if healthy(): return say("done", "È tornata la versione di prima", back=True)
        swap(old)
        say("failed", "La versione di prima non risponde: resta quella attuale" if healthy() else "Nessuna delle due versioni risponde: guarda journalctl -u ezyopn")
    except OSError as e: say("failed", f"Non riuscito: {e}")


def main():
    undo = REQUEST.replace("update-", "rollback-")
    if undo != REQUEST and os.path.exists(undo):
        os.unlink(undo)
        return back(APP + ".prima")
    try: os.unlink(REQUEST)
    except FileNotFoundError: pass
    old, tmp = APP + ".prima", tempfile.mkdtemp(prefix="ezyopn-")
    try:
        say("download", "Scarico la nuova versione")
        src, sha = download(tmp)
        check(src)
        say("install", "Installo e riavvio")
        shutil.rmtree(old, ignore_errors=True)
        shutil.copytree(APP, old)
    except Exception as e: return say("failed", f"Niente è cambiato: {e}")
    else:
        try:
            r = subprocess.run(["sh", "install.sh"], cwd=src, capture_output=True, text=True, timeout=600)
            if r.returncode: raise RuntimeError((r.stderr or r.stdout).strip()[-300:] or "installazione non riuscita")
            say("check", "Controllo che funzioni")
            if not healthy(): raise RuntimeError("la nuova versione non risponde")
            return say("done", "Aggiornamento riuscito", revision=sha)
        except Exception as e:
            say("rollback", "Torno alla versione di prima")
            shutil.rmtree(APP, ignore_errors=True)
            shutil.copytree(old, APP)
            subprocess.run(["systemctl", "restart", "ezyopn"])
            return say("failed", f"È tornata la versione di prima: {e}" if healthy() else f"Aggiornamento non riuscito e la versione di prima non risponde: guarda journalctl -u ezyopn. Motivo: {e}")
    finally: shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    if os.geteuid(): sys.exit("Serve root")
    main()
