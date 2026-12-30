"""Accesso: password locale, sessioni e firma di Cloudflare Access."""
import base64, hashlib, hmac, json, os, secrets, shutil, threading, time, urllib.request
from datetime import datetime
from .rules import RuleError
from .twofa import KEY, TwoFa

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


class NeedCode(Exception):
    """La password e' giusta, ma manca il codice (wrong: c'era, ed era sbagliato)."""
    def __init__(self, wrong=False):
        super().__init__(f"Codice errato o già usato: aspetta il prossimo. Per EzyOpn sono le {datetime.now().strftime('%H:%M')}: il telefono deve avere la stessa ora" if wrong else "Scrivi il codice a 6 cifre dell'app sul telefono")
        self.wrong = wrong


class Login:
    def __init__(self, path, store):
        self.path, self.store = path, store
        self.lock, self.fails, self.until = threading.Lock(), 0, 0.0
        self.two, self.wrong, self.told, self.tell = TwoFa(store), 0, -1e9, lambda n: None  # tell: chi avvisare se la password e' giusta e i codici no

    def _read(self):
        try:
            with open(self.path) as f: return f.read().strip()
        except OSError: return ""

    def ready(self): return bool(self._read())

    def _miss(self):
        self.fails += 1
        if self.fails >= 5: self.until = time.monotonic() + min(30 * 2 ** (self.fails - 5), 900)

    def attempt(self, pw, renew=None, code=None, two=True):
        """Token di sessione, None se la password e' errata, oppure i secondi di attesa. Se serve il codice e manca, o e' sbagliato: NeedCode."""
        with self.lock:  # un tentativo alla volta: limita anche la memoria usata da scrypt
            if (left := self.until - time.monotonic()) > 0:
                return int(left) + 1
            line = self._read()
            if not line: return None
            salt, want = (bytes.fromhex(x) for x in line.split(":"))
            if not hmac.compare_digest(_hash(pw, salt), want):
                self._miss()
                return None
            if two and self.two.on():
                if not str(code or "").strip(): raise NeedCode
                if not self.two.check(code):
                    self._miss()
                    self.wrong += 1
                    if self.wrong >= 3 and time.monotonic() - self.told > 3600: self.told = time.monotonic(); self.tell(self.wrong)
                    raise NeedCode(True)
                self.wrong = 0
            self.fails = 0
        self.proved(pw, self._mark(line))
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

    def two_step(self, b, tok):
        """La pagina della verifica in due passaggi. Accendere, spegnere e cambiare i codici di riserva chiedono sempre la password, e il codice se e' gia' accesa."""
        if "confirm" in b:
            try: spare = self.two.confirm(b["confirm"])
            except LookupError: raise RuleError("Il tempo è scaduto: ricomincia da capo.") from None
            if spare is None: raise RuleError(str(NeedCode(True)))
            self.store.write("DELETE FROM sessions WHERE sid<>?", (self._sid(tok, self._read()),))  # chi era entrato con la sola password deve rientrare
            self.audit("Verifica in due passaggi accesa", "app")
            return {"spare": spare}
        what = next((k for k in ("start", "off", "spare") if b.get(k) is True), None)
        if not what: raise ValueError
        try: r = self.attempt(str(b.get("password", "")), tok, b.get("code"))
        except NeedCode as e: raise RuleError(str(e)) from None
        if r is None: raise RuleError("Password dell'app errata.")
        if type(r) is int: raise RuleError(f"Troppi tentativi. Riprova tra {r} secondi.")
        if what == "start": return self.two.begin()
        if not self.two.on(): raise RuleError("La verifica in due passaggi è già spenta.")
        if what == "off":
            self.two.off()
            self.audit("Verifica in due passaggi spenta", "app")
            return {"ok": True}
        self.audit("Nuovi codici di riserva", "app")
        return {"spare": self.two.renew()}

    def audit(self, text, who): pass  # la mette il servizio

    def proved(self, pw, mark): pass  # la mette il servizio: la password era giusta

    @staticmethod
    def _mark(line): return hashlib.sha256(line.encode()).hexdigest()[:16]

    def mark(self):
        """Cambia quando cambia la password."""
        return self._mark(self._read() or "")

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
