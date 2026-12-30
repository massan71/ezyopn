"""Verifica in due passaggi: dopo la password, il codice a 6 cifre di un'app sul telefono (TOTP, RFC 6238). Tutto resta in casa: nessun servizio esterno.

Il segreto sta solo nel database di EzyOpn, fuori dalle copie di sicurezza. Ogni codice vale una volta sola. Chi perde il telefono usa un codice di
riserva, oppure toglie la verifica dal container: «ezyopn --disable-2fa».
"""
import base64, hashlib, hmac, secrets, struct, threading, time

STEP, SETUP, SPARE = 30, 600, 8
KEY = "twofa"


def code(secret, n):
    d = hmac.new(secret, struct.pack(">Q", n), "sha1").digest()
    i = d[-1] & 15
    return f"{(struct.unpack('>I', d[i:i + 4])[0] & 0x7fffffff) % 1_000_000:06}"


def match(secret, given, last=0, now=None):
    """Il numero del passo a cui corrisponde il codice, oppure None. Tollera mezzo minuto di differenza tra gli orologi; un codice gia' usato non vale piu'."""
    t, found = int((time.time() if now is None else now) // STEP), None
    for n in (t - 1, t, t + 1):
        if hmac.compare_digest(code(secret, n).encode(), given.encode()) and n > last: found = n
    return found


def tidy(x): return "".join(c for c in str(x or "") if c.isalnum()).lower()[:20]
def _hash(x): return hashlib.sha256(x.encode()).hexdigest()


class TwoFa:
    def __init__(self, store):
        self.store, self.lock, self.trial = store, threading.Lock(), None  # trial: (segreto, scadenza), finche' non arriva il primo codice giusto

    def _get(self): return self.store.meta(KEY) or {}
    def on(self): return bool(self._get().get("secret"))

    def check(self, given):
        """Un codice dell'app o uno di riserva. Consuma quello che usa."""
        given = tidy(given)
        with self.lock:
            s = self._get()
            if not s.get("secret") or not given: return False
            if len(given) == 6 and given.isascii() and given.isdigit():
                n = match(bytes.fromhex(s["secret"]), given, s.get("last", 0))
                if n is None: return False
                s["last"] = n
            elif (h := _hash(given)) in s["spare"]: s["spare"].remove(h)
            else: return False
            self.store.set_meta(KEY, s)
            return True

    def view(self):
        s = self._get()
        return {"on": bool(s.get("secret")), "spare": len(s.get("spare", ())), "since": s.get("since")}

    def begin(self):
        secret = secrets.token_bytes(20)
        with self.lock: self.trial = (secret, time.monotonic() + SETUP)
        key = base64.b32encode(secret).decode()
        uri = f"otpauth://totp/EzyOpn?secret={key}&issuer=EzyOpn"
        return {"uri": uri, "key": " ".join(key[i:i + 4] for i in range(0, 32, 4)), "qr": qr(uri)}

    def confirm(self, given):
        """Accende solo dopo un codice giusto: cosi' nessuno resta chiuso fuori per una lettura sbagliata. Restituisce i codici di riserva, None se il codice non va."""
        with self.lock:
            if not self.trial or time.monotonic() > self.trial[1]: self.trial = None; raise LookupError
            n = match(self.trial[0], tidy(given))
            if n is None: return None
            plain, kept = self._spare()
            self.store.set_meta(KEY, {"secret": self.trial[0].hex(), "last": n, "spare": kept, "since": time.time()})
            self.trial = None
            return plain

    @staticmethod
    def _spare():
        raw = [base64.b32encode(secrets.token_bytes(10)).decode().lower()[:12] for _ in range(SPARE)]
        return ["-".join(x[i:i + 4] for i in (0, 4, 8)) for x in raw], [_hash(x) for x in raw]

    def renew(self):
        with self.lock:
            plain, kept = self._spare()
            self.store.set_meta(KEY, {**self._get(), "spare": kept})
            return plain

    def off(self):
        with self.lock: self.store.write("DELETE FROM meta WHERE k=?", (KEY,))


# --- il codice QR, fatto in casa: il segreto non deve passare da un sito
# versione: (parole di correzione per blocco, blocchi [(quanti, dati)]), correzione media
SIZES = {1: (10, ((1, 16),)), 2: (16, ((1, 28),)), 3: (26, ((1, 44),)), 4: (18, ((2, 32),)), 5: (24, ((2, 43),)), 6: (16, ((4, 27),)), 7: (18, ((4, 31),)), 8: (22, ((2, 38), (2, 39)))}
ALIGN = {1: (), 2: (6, 18), 3: (6, 22), 4: (6, 26), 5: (6, 30), 6: (6, 34), 7: (6, 22, 38), 8: (6, 24, 42)}
MASKS = (lambda r, c: (r + c) % 2, lambda r, c: r % 2, lambda r, c: c % 3, lambda r, c: (r + c) % 3, lambda r, c: (r // 2 + c // 3) % 2, lambda r, c: r * c % 2 + r * c % 3, lambda r, c: (r * c % 2 + r * c % 3) % 2, lambda r, c: ((r + c) % 2 + r * c % 3) % 2)


def _mul(a, b):
    r = 0
    while b:
        if b & 1: r ^= a
        a, b = a << 1 ^ (0x11d if a & 128 else 0), b >> 1
    return r


def _fix(data, n):
    gen, root = [1], 1
    for _ in range(n):
        gen = [x ^ _mul(y, root) for x, y in zip(gen + [0], [0] + gen)]
        root = _mul(root, 2)
    rest = list(data) + [0] * n
    for i in range(len(data)):
        if k := rest[i]:
            for j, g in enumerate(gen): rest[i + j] ^= _mul(g, k)
    return rest[-n:]


def _bch(x, poly, n):
    r = x << n
    while r.bit_length() > n: r ^= poly << r.bit_length() - n - 1
    return x << n | r


def qr(text):
    """Le righe del codice QR, come testi di 0 e 1, senza il bordo."""
    b = text.encode()
    v = next(v for v, (_, bl) in SIZES.items() if sum(n * k for n, k in bl) >= len(b) + 2)
    ec, blocks = SIZES[v]
    room, side = sum(n * k for n, k in blocks), 17 + 4 * v
    bits = f"0100{len(b):08b}" + "".join(f"{x:08b}" for x in b)
    bits += "0" * min(4, room * 8 - len(bits))
    bits += "0" * (-len(bits) % 8)
    words = [int(bits[i:i + 8], 2) for i in range(0, len(bits), 8)]
    words += [(0xEC, 0x11)[i % 2] for i in range(room - len(words))]
    parts, at = [], 0
    for n, k in blocks:
        for _ in range(n): parts.append(words[at:at + k]); at += k
    fixes = [_fix(p, ec) for p in parts]
    out = [p[i] for i in range(max(map(len, parts))) for p in parts if i < len(p)] + [f[i] for i in range(ec) for f in fixes]
    grid = [[None] * side for _ in range(side)]
    def square(r, c, size, dark):
        for y in range(size):
            for x in range(size):
                if 0 <= r + y < side and 0 <= c + x < side: grid[r + y][c + x] = int(dark(y, x))
    for r, c in ((0, 0), (0, side - 7), (side - 7, 0)): square(r - 1, c - 1, 9, lambda y, x: max(abs(y - 4), abs(x - 4)) in (0, 1, 3))
    for r in ALIGN[v]:
        for c in ALIGN[v]:
            if (r, c) not in ((6, 6), (6, side - 7), (side - 7, 6)): square(r - 2, c - 2, 5, lambda y, x: max(abs(y - 2), abs(x - 2)) != 1)
    for i in range(8, side - 8): grid[6][i] = grid[i][6] = 1 - i % 2
    if v >= 7:
        x = _bch(v, 0x1f25, 12)
        for i in range(18): grid[i // 3][side - 11 + i % 3] = grid[side - 11 + i % 3][i // 3] = x >> i & 1
    fmt = [((i, 8) if i < 6 else (i + 1, 8) if i < 8 else (side - 15 + i, 8), (8, side - 1 - i) if i < 8 else (8, 7) if i == 8 else (8, 14 - i)) for i in range(15)]
    for a, c in fmt: grid[a[0]][a[1]] = grid[c[0]][c[1]] = 0
    grid[side - 8][8] = 1
    free, up, stream = [], True, (x >> 7 - i & 1 for x in out for i in range(8))
    for c in (c for c in range(side - 1, 0, -2)):
        c -= c <= 6
        for r in (range(side - 1, -1, -1) if up else range(side)): free += [(r, x) for x in (c, c - 1) if grid[r][x] is None]
        up = not up
    put = [(r, c, next(stream, 0)) for r, c in free]
    best = None
    for m, rule in enumerate(MASKS):
        g = [row[:] for row in grid]
        for r, c, bit in put: g[r][c] = bit ^ (rule(r, c) == 0)
        f = _bch(m, 0x537, 10) ^ 0x5412  # correzione media: i suoi due bit sono zero
        for i, (a, c) in enumerate(fmt): g[a[0]][a[1]] = g[c[0]][c[1]] = f >> i & 1
        rows = ["".join(map(str, r)) for r in g]
        lines = rows + ["".join(x) for x in zip(*rows)]
        cost = sum(len(run) - 2 for l in lines for run in l.replace("01", "0 1").replace("10", "1 0").split() if len(run) > 4) + 40 * sum(l.count("10111010000") + l.count("00001011101") for l in lines)
        cost += 3 * sum(rows[r][c:c + 2] in ("00", "11") and rows[r][c:c + 2] == rows[r + 1][c:c + 2] for r in range(side - 1) for c in range(side - 1)) + 10 * int(abs(sum(l.count("1") for l in rows) * 20 / side ** 2 - 10))
        if best is None or cost < best[0]: best = (cost, rows)
    return best[1]
