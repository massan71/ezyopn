"""Accesso: password locale, sessioni e firma di Cloudflare Access."""
import base64, hashlib, hmac, json, os, secrets, shutil, threading, time, urllib.request

N, R, P = 2 ** 15, 8, 1
SESSION = 7 * 86400
MIN_PASSWORD = 12


def _hash(pw, salt):
    return hashlib.scrypt(pw.encode(), salt=salt, n=N, r=R, p=P, maxmem=128 * N * R * 2, dklen=32)


def write_password(path, pw):
    salt = secrets.token_bytes(16)
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o640)
    with os.fdopen(fd, "w") as f:
        f.write(f"{salt.hex()}:{_hash(pw, salt).hex()}\n")
    if os.geteuid() == 0:  # leggibile dal servizio, non dagli altri
        shutil.chown(tmp, 0, os.stat(os.path.dirname(os.path.abspath(path))).st_gid)
    os.replace(tmp, path)


class Login:
    def __init__(self, path, store):
        self.path, self.store = path, store
        self.lock, self.fails, self.until = threading.Lock(), 0, 0.0

    def _read(self):
        try:
            with open(self.path) as f: return f.read().strip()
        except OSError: return ""

    def ready(self): return bool(self._read())

    def attempt(self, pw, renew=None):
        """Token di sessione, None se la password e' errata, oppure i secondi di attesa."""
        with self.lock:  # un tentativo alla volta: limita anche la memoria usata da scrypt
            if (left := self.until - time.monotonic()) > 0:
                return int(left) + 1
            line = self._read()
            if not line: return None
            salt, want = (bytes.fromhex(x) for x in line.split(":"))
            if not hmac.compare_digest(_hash(pw, salt), want):
                self.fails += 1
                if self.fails >= 5:
                    self.until = time.monotonic() + min(30 * 2 ** (self.fails - 5), 900)
                return None
            self.fails = 0
        if renew:
            self.store.renew_session(self._sid(renew, line))
            return renew
        tok = secrets.token_urlsafe(32)
        self.store.add_session(self._sid(tok, line), time.time() + SESSION)
        return tok

    @staticmethod
    def _sid(tok, line):  # legata alla password: cambiandola, le sessioni decadono
        return hmac.new(line.encode(), tok.encode(), "sha256").hexdigest()

    def valid(self, tok):
        line = self._read()
        return bool(tok and line and self.store.has_session(self._sid(tok, line)))

    def fresh(self, tok, age=600):
        """La password e' stata digitata da poco?"""
        line = self._read()
        return bool(tok and line and self.store.fresh_session(self._sid(tok, line), age))

    def logout(self, tok):
        self.store.del_session(self._sid(tok, self._read()))


def _b64(s): return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


SHA256_DER = bytes.fromhex("3031300d060960864801650304020105000420")


def rs256_ok(n, e, data, sig):
    """Verifica PKCS#1 v1.5: ricostruisce il blocco atteso e lo confronta per intero."""
    k = (n.bit_length() + 7) // 8
    if n.bit_length() < 2048 or e < 3 or len(sig) != k or (s := int.from_bytes(sig, "big")) >= n:
        return False
    t = SHA256_DER + hashlib.sha256(data).digest()
    return hmac.compare_digest(pow(s, e, n).to_bytes(k, "big"), b"\0\1" + b"\xff" * (k - len(t) - 3) + b"\0" + t)


class Access:
    """Controlla l'intestazione Cf-Access-Jwt-Assertion."""
    def __init__(self, team, aud, emails, fetch=None):
        team = team.removeprefix("https://").strip("/")
        if not team.endswith(".cloudflareaccess.com") or not aud or not emails:
            raise ValueError("access: servono team (nome.cloudflareaccess.com), aud ed emails")
        self.iss, self.aud, self.emails = "https://" + team, aud, {e.lower() for e in emails}
        self.fetch = fetch or self._fetch
        self.keys, self.tried, self.lock = {}, -1e9, threading.Lock()

    def _fetch(self):
        with urllib.request.urlopen(self.iss + "/cdn-cgi/access/certs", timeout=10) as r:
            return json.loads(r.read(1_000_000))

    def _key(self, kid):
        with self.lock:
            age = time.monotonic() - self.tried
            if (kid not in self.keys and age > 30) or age > 3600:
                self.tried = time.monotonic()
                try:
                    self.keys = {k["kid"]: (int.from_bytes(_b64(k["n"]), "big"), int.from_bytes(_b64(k["e"]), "big"))
                                 for k in self.fetch()["keys"] if k.get("kty") == "RSA"}
                except Exception: pass  # restano valide le chiavi gia' note
            return self.keys.get(kid)

    def email(self, jwt):
        """L'email verificata, oppure None."""
        try:
            if len(jwt) > 8192: return None
            h, p, s = jwt.split(".")
            head = json.loads(_b64(h))
            if head.get("alg") != "RS256" or not (key := self._key(head.get("kid"))): return None
            if not rs256_ok(*key, f"{h}.{p}".encode(), _b64(s)): return None
            c, now = json.loads(_b64(p)), time.time()
            aud = c["aud"] if isinstance(c["aud"], list) else [c["aud"]]
            if self.aud not in aud or c["iss"] != self.iss or c["exp"] <= now or c.get("nbf", 0) > now + 60: return None
            mail = str(c.get("email", "")).lower()
            return mail if mail in self.emails else None
        except Exception: return None
