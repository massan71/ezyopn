"""Copie di sicurezza cifrate: impostazioni di EzyOpn e, se permesso, configurazione di OPNsense. La frase segreta non si conserva: resta solo la chiave ricavata."""
import base64, hashlib, hmac, io, json, logging, os, re, secrets, shutil, sqlite3, subprocess, tarfile, tempfile, threading, time
from datetime import datetime
from .events import VERSION
from .opnsense import OpnError
from .rules import RuleError

log = logging.getLogger("backup")
MAGIC, KEEP, OUTSIDE = b"EZYOPN1\n", {"notte": 7, "aggiornamento": 3, "mano": 3}, "/backup"
TABLES = ["devices", "groups", "members", "rules", "holds", "kinds", "meta"]
HIDDEN = {"backup_key", "claude_models", "twofa", "leaks", "mirror", "pulse"}  # la chiave delle copie non va nelle copie, e nemmeno il segreto dei codici
NAME = re.compile(r"ezyopn-\d{8}-\d{6}-(notte|aggiornamento|mano)\.bak")


class BackupError(Exception):
    pass


def derive(phrase, salt): return hashlib.scrypt(phrase.encode(), salt=salt, n=2**15, r=8, p=1, maxmem=64 * 2**20, dklen=32)


def _aes(data, key, way):
    """AES-256 con il programma openssl, che nel container c'e' gia'. La chiave passa da un canale, non dalla riga di comando."""
    r, w = os.pipe()
    try:
        os.write(w, hmac.new(key, b"aes", "sha256").hexdigest().encode() + b"\n")
        os.close(w)
        w = None
        p = subprocess.run(["openssl", "enc", way, "-aes-256-cbc", "-pbkdf2", "-iter", "10000", "-md", "sha256", "-pass", f"fd:{r}"], input=data, capture_output=True, pass_fds=(r,), timeout=120)
    except (OSError, subprocess.SubprocessError) as e: raise BackupError(f"openssl non funziona: {e}") from None
    finally:
        os.close(r)
        if w is not None: os.close(w)
    if p.returncode: raise BackupError("cifratura non riuscita")
    return p.stdout


def seal(data, key, salt):
    body = salt + _aes(data, key, "-e")
    return MAGIC + hmac.new(key, b"mac" + body, "sha256").digest() + body


def unseal(blob, phrase):
    if not blob.startswith(MAGIC) or len(blob) < len(MAGIC) + 64: raise BackupError("Questo file non è una copia di EzyOpn.")
    mac, body = blob[8:40], blob[40:]
    key = derive(phrase, body[:16])
    if not hmac.compare_digest(mac, hmac.new(key, b"mac" + body, "sha256").digest()): raise BackupError("Frase segreta sbagliata, oppure file danneggiato.")
    return _aes(body[16:], key, "-d")


def pack(files):
    b = io.BytesIO()
    with tarfile.open(fileobj=b, mode="w:gz") as t:
        for name, data in files.items():
            i = tarfile.TarInfo(name)
            i.size, i.mode, i.mtime = len(data), 0o600, int(time.time())
            t.addfile(i, io.BytesIO(data))
    return b.getvalue()


def unpack(data):
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as t: return {m.name: t.extractfile(m).read() for m in t if m.isfile()}


def put_back(db, data):
    """Rimette le tabelle in un archivio esistente, usando le colonne che ci sono in entrambi."""
    d = sqlite3.connect(db)
    try:
        with d:
            for t in TABLES:
                if t not in data: continue
                cols = {r[1] for r in d.execute(f"PRAGMA table_info({t})")}
                d.execute(f"DELETE FROM {t}")
                for row in data[t]:
                    row = {k: v for k, v in row.items() if k in cols}
                    d.execute(f"INSERT INTO {t}({','.join(row)}) VALUES({','.join('?' * len(row))})", list(row.values()))
    finally: d.close()


class Backup(threading.Thread):
    def __init__(self, svc, folder, config="/etc/ezyopn/ezyopn.toml", outside=OUTSIDE):
        super().__init__(daemon=True, name="backup")
        self.svc, self.store, self.folder, self.config, self.outside = svc, svc.store, folder, config, outside
        self.lock, self.wake, self.error, self.note = threading.Lock(), threading.Event(), None, ""

    def files(self):
        out = []
        try: names = sorted((n for n in os.listdir(self.folder) if NAME.fullmatch(n)), reverse=True)
        except OSError: names = []
        for n in names:
            try: out.append({"name": n, "ts": os.path.getmtime(os.path.join(self.folder, n)), "size": os.path.getsize(os.path.join(self.folder, n)), "why": NAME.fullmatch(n)[1]})
            except OSError: pass
        return out

    def view(self):
        f = self.files()
        return {"on": bool(self.store.meta("backup_key")), "files": f, "last": f[0] if f else None, "error": self.error, "note": self.note, "with_firewall": self.store.meta("backup_fw"), "outside": self._outside()}

    def _outside(self): return os.path.isdir(self.outside) and os.access(self.outside, os.W_OK)

    def gather(self):
        rows = {t: self.store.rows(f"SELECT * FROM {t}") for t in TABLES}
        rows["meta"] = [r for r in rows["meta"] if r["k"] not in HIDDEN]
        files = {"dati.json": json.dumps(rows, ensure_ascii=False).encode(), "leggimi.json": json.dumps({"versione": VERSION, "quando": time.time()}).encode(),
                 "secrets.env": "".join(f"{k}='{v}'\n" for k, v in sorted(os.environ.items()) if k.startswith("EZYOPN_") and "'" not in v and "\n" not in v).encode()}
        try:
            with open(self.config, "rb") as f: files["ezyopn.toml"] = f.read()
        except OSError as e: log.debug("configurazione non copiata: %s", e)
        note = ""
        if self.store.meta("backup_fw"):
            try: files["opnsense.xml"] = self.svc.fw.config()
            except OpnError as e: note = "Manca la configurazione di OPNsense: " + ("aggiungi all'utente ezyopn il permesso «Diagnostics: Configuration History»" if "403" in str(e) else str(e))
        return files, note

    def make(self, why="mano"):
        x = self.store.meta("backup_key")
        if not x: raise RuleError("Scegli prima una frase segreta.")
        with self.lock:
            try:
                files, note = self.gather()
                blob = seal(pack(files), base64.b64decode(x["key"]), base64.b64decode(x["salt"]))
                os.makedirs(self.folder, mode=0o700, exist_ok=True)
                name = f"ezyopn-{datetime.now().strftime('%Y%m%d-%H%M%S')}-{why}.bak"
                self._write(self.folder, name, blob)
                self._prune(self.folder)
                if self._outside():
                    try:
                        self._write(self.outside, name, blob)
                        self._prune(self.outside)
                    except OSError as e: note = note or f"Copia fuori dal container non riuscita: {e}"
                self.error, self.note = None, note
                return name
            except (OSError, BackupError) as e:
                self.error = str(e)
                raise BackupError(str(e)) from None

    @staticmethod
    def _write(folder, name, blob):
        p = os.path.join(folder, name)
        with open(os.open(p + ".parte", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "wb") as f:
            f.write(blob)
            f.flush()
            os.fsync(f.fileno())
        os.replace(p + ".parte", p)

    @staticmethod
    def _prune(folder):
        for why, n in KEEP.items():
            for old in sorted((x for x in os.listdir(folder) if (m := NAME.fullmatch(x)) and m[1] == why), reverse=True)[n:]: os.unlink(os.path.join(folder, old))

    def save(self, b):
        if "firewall" in b: self.store.set_meta("backup_fw", b["firewall"] is True)
        if "phrase" in b:
            p = str(b["phrase"])
            if len(p) < 12: raise RuleError("Usa almeno 12 caratteri, meglio se quattro o cinque parole.")
            salt = secrets.token_bytes(16)
            self.store.set_meta("backup_key", {"salt": base64.b64encode(salt).decode(), "key": base64.b64encode(derive(p, salt)).decode()})
            self.svc.audit("Copie di sicurezza: frase segreta impostata", "app")
        if b.get("off") is True:
            with self.lock:
                self.store.set_meta("backup_key", None)
                for f in self.files(): os.unlink(os.path.join(self.folder, f["name"]))
                self.error, self.note = None, ""
            self.svc.audit("Copie di sicurezza: spente e cancellate dal container", "app")
        elif b.get("now") is True or "phrase" in b:
            try: self.make()
            except BackupError as e: raise RuleError(f"Copia non riuscita: {e}") from None
        return self.view()

    def read(self, q):
        """Il file, gia' cifrato, per scaricarlo."""
        n = str(q.get("name", ""))
        if not NAME.fullmatch(n): return None
        try:
            with open(os.path.join(self.folder, n), "rb") as f: return n, f.read()
        except OSError: return None

    def tick(self):
        if not self.store.meta("backup_key"): return
        now, last = datetime.now(self.svc.tz), next((f["ts"] for f in self.files() if f["why"] == "notte"), 0)
        if now.hour >= 3 and datetime.fromtimestamp(last, self.svc.tz).date() < now.date() or time.time() - last > 2 * 86400: self.make("notte")

    def run(self):
        while not self.svc.stop.is_set():
            self.wake.wait(900)
            self.wake.clear()
            if self.svc.stop.is_set(): return
            try: self.tick()
            except BackupError as e: log.warning("copia di sicurezza: %s", e)
            except Exception as e:
                log.exception("copia di sicurezza")
                self.error = str(e)


def restore(blob, phrase, config, env, db, aside):
    """Dal terminale, con il servizio fermo. Mette da parte cio' che sostituisce e restituisce cosa ha fatto."""
    files, done = unpack(unseal(blob, phrase)), []
    os.makedirs(aside, mode=0o700, exist_ok=True)
    for src in (config, env, db):
        if os.path.exists(src): shutil.copy2(src, aside)
    if "ezyopn.toml" in files:
        with open(config, "wb") as f: f.write(files["ezyopn.toml"])
        done.append("configurazione")
    if files.get("secrets.env"):
        with open(env, "r+b" if os.path.exists(env) else "wb") as f:
            f.truncate(0)
            f.write(files["secrets.env"])
        os.chmod(env, 0o600)
        done.append("chiavi")
    from .store import Store
    Store(db).db.close()  # crea le tabelle se l'installazione e' nuova
    put_back(db, json.loads(files["dati.json"]))
    done.append("dispositivi, gruppi, regole e impostazioni")
    if "opnsense.xml" in files:
        p = os.path.join(aside, "opnsense-config.xml")
        with open(os.open(p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "wb") as f: f.write(files["opnsense.xml"])
        done.append(f"configurazione di OPNsense in {p}: si importa da System, Configuration, Backups")
    return done
