"""Esegue Nuclei su un dispositivo di casa. Processo a parte, con un utente temporaneo: non vede configurazione, chiavi e archivio di EzyOpn."""
import concurrent.futures, hashlib, http.client, io, ipaddress, json, os, platform, pwd, re, shutil, signal, socket, ssl, struct, subprocess, sys, tarfile, tempfile, threading, time, urllib.request, zipfile

# versione provata, con l'impronta pubblicata dal progetto: un file diverso non viene installato
VERSION, SUMS = "3.11.1", {"amd64": "ea63d4ae232808cd7c6bc00d0142428e231fab59dae01042246097d195835ab6", "arm64": "8044e3d9768ba0a744b2872c1a87e813006f013da97ca9f50f7661a4203bec07"}
BIN, SOCK, HOME = "/opt/ezyopn-nuclei/nuclei", "/run/ezyopn-scan/sock", os.environ.get("STATE_DIRECTORY", "/var/lib/ezyopn-scan")
ARCHIVE = "https://codeload.github.com/projectdiscovery/nuclei-templates/tar.gz/refs/heads/main"
WEEK, LIMIT = 7 * 86400, 20 * 60
# mai la 9100 e simili: una stampante stampa tutto cio' che riceve
PORTS = [21, 22, 23, 25, 53, 80, 81, 88, 110, 139, 143, 443, 445, 548, 554, 631, 873, 1080, 1883, 2049, 2121, 2222, 2375, 3000, 3306, 3389, 4443, 5000, 5001, 5060, 5432, 5555, 5601, 5900, 6052, 6379, 6380, 7000, 7443, 7547, 8000, 8006, 8008, 8009, 8080,
         8081, 8083, 8088, 8090, 8096, 8123, 8291, 8443, 8554, 8883, 8888, 8899, 9000, 9090, 9200, 9443, 10000, 11211, 27017, 32400, 34567, 37777, 49152]
SILENT = {21, 22, 23, 25, 53, 110, 139, 143, 445, 554, 873, 1883, 2049, 3306, 3389, 5060, 5432, 5900, 6379, 6380, 8291, 8554, 8883, 11211, 27017, 34567, 37777}  # non sono pagine web
WEB = 6  # al massimo quante pagine web per dispositivo
WANT = set("""iot router camera nas printer dvr nvr upnp network ssh ftp telnet smb redis mqtt mysql mongodb docker plex jellyfin grafana homeassistant proxmox opnsense pfsense hikvision dahua synology qnap tplink tp-link dlink d-link netgear asus
 zyxel mikrotik ubiquiti unifi tenda totolink huawei zte avtech axis foscam vmware portainer kubernetes nextcloud pihole adguard sonarr radarr esphome tasmota tomcat jenkins elasticsearch kev""".split())
SKIP = set("""dos intrusive fuzz fuzzing bruteforce brute-force local wordpress wp-plugin wp-theme wp joomla drupal magento txt-service osint token-spray credential-stuffing headless oast oob cloud aws azure gcp""".split())
LEVELS = ("low", "medium", "high", "critical")


def choose(path, text):
    """In quale cartella va un controllo («base», «rete», «login»), oppure None se non serve in casa o e' rischioso."""
    part = path.split("/")[0]
    if part not in ("http", "network", "ssl"): return None
    tags, level = re.search(r"^\s+tags:\s*(.+)$", text, re.M), re.search(r"^\s+severity:\s*(\w+)", text, re.M)
    if not tags or not level or level[1] not in LEVELS: return None
    t = {x.strip(" \"'").lower() for x in tags[1].split(",")}
    if t & SKIP or re.search(r"interactsh|helpers/|reboot|factory.?reset|restore.?default|reset\.cgi", text, re.I) or re.search(r"^\s*-?\s*method:\s*[\"']?(PUT|DELETE|PATCH)|^\s*(PUT|DELETE|PATCH) /", text, re.M): return None
    if part != "http": return None if re.search(r":(9100|515)\b|port:.*\b(9100|515)\b", text) else "rete" if t & WANT else None
    if "default-login" in t or "/default-logins/" in path: return "login"
    return "base" if t & WANT else None


def templates(folder, url=ARCHIVE):
    """Scarica i controlli e ne tiene solo una piccola parte. L'archivio si legge al volo: non serve spazio ne' memoria."""
    new = folder + ".nuovi"
    shutil.rmtree(new, ignore_errors=True)
    n = 0
    with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "EzyOpn"}), timeout=60) as r, tarfile.open(fileobj=r, mode="r|gz") as t:
        for m in t:
            path = m.name.partition("/")[2]
            if not m.isfile() or not re.fullmatch(r"(http|network|ssl)/[\w./-]+\.yaml", path) or ".." in path or m.size > 200_000: continue
            data = t.extractfile(m).read()
            if not (kind := choose(path, data.decode("utf-8", "replace"))): continue
            os.makedirs(os.path.join(new, kind), exist_ok=True)
            with open(os.path.join(new, kind, path.replace("/", "_")), "wb") as f: f.write(data)
            n += 1
    if n < 200: raise ValueError(f"solo {n} controlli nell'archivio")
    old = folder + ".vecchi"
    shutil.rmtree(old, ignore_errors=True)
    if os.path.isdir(folder): os.rename(folder, old)
    os.rename(new, folder)
    shutil.rmtree(old, ignore_errors=True)
    return n


def fresh(folder):
    """Controlli non piu' vecchi di una settimana. Senza Internet si usano quelli che ci sono."""
    try: age = time.time() - os.stat(folder).st_mtime
    except OSError: age = None
    if age is not None and age < WEEK: return
    try: templates(folder)
    except (OSError, ValueError, tarfile.TarError) as e:
        if age is None: raise RuntimeError(f"non riesco a scaricare i controlli: {e}") from None
    else: os.utime(folder)


def knock(ip, port, wait=1.5):
    try:
        with socket.create_connection((ip, port), wait): return port
    except OSError: return None


def web(ip, port):
    """L'indirizzo della pagina web su quella porta, se ce n'e' una."""
    ctx = ssl._create_unverified_context()
    try: ctx.set_ciphers("DEFAULT:@SECLEVEL=0")  # gli apparecchi vecchi usano cifrature deboli
    except ssl.SSLError: pass
    for scheme in ("https", "http"):
        c = http.client.HTTPSConnection(ip, port, timeout=4, context=ctx) if scheme == "https" else http.client.HTTPConnection(ip, port, timeout=4)
        try:
            c.request("GET", "/", headers={"User-Agent": "Mozilla/5.0", "Connection": "close"})
            c.getresponse()
            return f"{scheme}://{ip}:{port}"
        except (OSError, http.client.HTTPException, ValueError): pass
        finally: c.close()
    return None


def clean(s, n): return "".join(c if c.isprintable() else " " for c in str(s or "")).strip()[:n]


def finding(line):
    """Una riga di Nuclei, ridotta a cio' che serve."""
    x = json.loads(line)
    i = x.get("info") or {}
    if i.get("severity") not in LEVELS: return None
    cve = (i.get("classification") or {}).get("cve-id") or []
    at = clean(x.get("matched-at") or x.get("host"), 200)
    return {"id": clean(x.get("template-id"), 100), "name": clean(i.get("name"), 150), "level": i["severity"], "about": clean(i.get("description"), 500), "fix": clean(i.get("remediation"), 400), "cve": [clean(c, 20).upper() for c in (cve if isinstance(cve, list) else [cve])][:3], "at": at}


def scan(ip, logins, say, alive, folder=None, binary=BIN):
    """Porte, pagine web, poi Nuclei. say riceve i passaggi; alive diventa falso se la persona annulla."""
    folder, start = folder or os.path.join(HOME, "controlli"), time.monotonic()
    say({"step": "Aggiorno l'elenco dei controlli"})
    fresh(folder)
    say({"step": "Cerco le porte aperte"})
    with concurrent.futures.ThreadPoolExecutor(12) as pool: ports = [p for p in pool.map(lambda p: knock(ip, p), PORTS) if p]
    say({"ports": ports})
    if not ports: return say({"done": True})
    pages = []
    for p in ports:
        if not alive() or len(pages) == WEB: break
        if p not in SILENT and (u := web(ip, p)): pages.append(u)
    jobs = [("Controllo i servizi", ["rete"], [ip], "tcp,ssl")]
    if pages: jobs.append((f"Controllo {len(pages)} pagin{'a' if len(pages) == 1 else 'e'} web, circa un minuto ciascuna", ["base"] + ["login"] * logins, pages, "http"))
    seen = set()
    for text, kinds, targets, types in jobs:
        if not alive(): return
        say({"step": text})
        dirs = [d for k in kinds if os.path.isdir(d := os.path.join(folder, k))]
        # senza segnalazioni a server esterni (-ni), solo controlli firmati dal progetto (-dut), a ritmo lento
        cmd = [binary, "-duc", "-ni", "-dut", "-nc", "-silent", "-no-stdin", "-jsonl", "-or", "-ot", "-pt", types, "-rl", "50", "-c", "10", "-bs", "3", "-timeout", "6", "-retries", "1"] + [x for d in dirs for x in ("-t", d)] + [x for t in targets for x in ("-u", t)]
        p = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, start_new_session=True, env={"HOME": HOME, "PATH": "/usr/bin:/bin", "GOMEMLIMIT": "450MiB"}, cwd=HOME)
        late = []
        def guard():
            while p.poll() is None:
                if not alive() or time.monotonic() - start > LIMIT:
                    late.append(alive())
                    try: os.killpg(p.pid, signal.SIGKILL)
                    except ProcessLookupError: pass
                time.sleep(1)
        g = threading.Thread(target=guard, daemon=True)
        g.start()
        for line in io.TextIOWrapper(p.stdout, encoding="utf-8", errors="replace"):
            try: f = finding(line)
            except (ValueError, AttributeError, TypeError): continue
            if f and (k := (f["id"], f["at"].split("/")[2] if "//" in f["at"] else f["at"])) not in seen and len(seen) < 200:
                seen.add(k)
                say({"find": f})
        p.wait()
        g.join(3)
        if late:
            if late[0]: raise RuntimeError("si è fermato dopo venti minuti: i risultati sono parziali")
            return
        if p.returncode < 0: raise RuntimeError("Nuclei si è fermato: probabilmente manca memoria al container")
        if p.returncode: raise RuntimeError(f"Nuclei non è partito (codice {p.returncode})")
    say({"done": True})


def allowed(ip):
    a = ipaddress.ip_address(ip)
    return a.version == 4 and any(a in ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))


def serve(c, run=scan):
    """Una richiesta: una riga JSON in arrivo, righe JSON in risposta. Se EzyOpn chiude, la scansione si ferma."""
    gone, lock = threading.Event(), threading.Lock()
    def say(x):
        with lock:
            try: c.sendall(json.dumps(x).encode() + b"\n")
            except OSError: gone.set()
    try:
        c.settimeout(10)
        q = json.loads(c.makefile("rb").readline(2000))
        ip = str(q["ip"])
        if not allowed(ip): return say({"error": "si controllano solo dispositivi di casa"})
        c.settimeout(None)
        def watch():
            try:
                while c.recv(100): pass
            except OSError: pass
            gone.set()
        threading.Thread(target=watch, daemon=True).start()
        run(ip, q.get("logins") is True, say, lambda: not gone.is_set())
    except (ValueError, KeyError, TypeError, OSError): say({"error": "richiesta non valida"})
    except Exception as e: say({"error": clean(e, 200)})
    finally:
        try: c.shutdown(socket.SHUT_RDWR)  # close da solo non basta: un altro thread sta leggendo, e EzyOpn aspetterebbe per sempre
        except OSError: pass
        c.close()


def peer(c): return struct.unpack("3i", c.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))[1]


def main():
    friend = {0, pwd.getpwnam("ezyopn").pw_uid}
    with socket.socket(socket.AF_UNIX) as s:
        s.bind(SOCK)
        os.chmod(SOCK, 0o666)  # chi puo' usarla lo decide il controllo qui sotto
        s.listen(4)
        print("pronto", flush=True)
        while True:
            c, _ = s.accept()
            serve(c) if peer(c) in friend else c.close()


def install():
    """Da root: scarica Nuclei, ne controlla l'impronta e lo mette dove nessun servizio puo' cambiarlo."""
    arch = {"x86_64": "amd64", "aarch64": "arm64"}.get(platform.machine())
    if not arch: sys.exit(f"Nuclei non è disponibile per {platform.machine()}")
    here, mark = os.path.dirname(BIN), os.path.join(os.path.dirname(BIN), "versione")
    try:
        with open(mark) as f:
            if f.read() == SUMS[arch] and os.path.exists(BIN): return print("Nuclei è già aggiornato.")
    except OSError: pass
    os.makedirs(here, mode=0o755, exist_ok=True)
    with tempfile.TemporaryFile(dir=here) as z:
        h = hashlib.sha256()
        with urllib.request.urlopen(f"https://github.com/projectdiscovery/nuclei/releases/download/v{VERSION}/nuclei_{VERSION}_linux_{arch}.zip", timeout=60) as r:
            while b := r.read(1 << 20):
                h.update(b)
                z.write(b)
        if h.hexdigest() != SUMS[arch]: sys.exit("Il file scaricato non ha l'impronta attesa: non lo installo.")
        with zipfile.ZipFile(z) as a, a.open("nuclei") as src, open(BIN + ".nuovo", "wb") as dst: shutil.copyfileobj(src, dst)
    os.chmod(BIN + ".nuovo", 0o755)
    os.replace(BIN + ".nuovo", BIN)
    with open(mark, "w") as f: f.write(SUMS[arch])
    print(f"Nuclei {VERSION} installato.")


if __name__ == "__main__": install() if sys.argv[1:] == ["--install"] else main()
