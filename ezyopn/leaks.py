"""La password dell'app e' gia' finita in un furto di dati? Lo dice Pwned Passwords, di Have I Been Pwned.

Escono solo i primi 5 caratteri dell'impronta SHA-1: uguali per centinaia di password diverse. Il confronto si fa qui.
"""
import hashlib, logging, threading, time, urllib.request

log = logging.getLogger("password")
URL, AGAIN = "https://api.pwnedpasswords.com/range/", 30 * 86400


def ask(prefix):
    with urllib.request.urlopen(urllib.request.Request(URL + prefix, headers={"User-Agent": "EzyOpn", "Add-Padding": "true"}), timeout=8) as r: return r.read(2_000_000).decode("ascii")


def count(pw):
    """In quanti furti compare. None se il servizio non risponde."""
    h = hashlib.sha1(pw.encode(), usedforsecurity=False).hexdigest().upper()
    try: rows = dict(x.strip().split(":") for x in ask(h[:5]).splitlines() if x.strip())
    except (OSError, ValueError) as e:
        log.info("controllo non riuscito: %s", e)
        return None
    return int(rows.get(h[5:], 0))


class Leaks:
    def __init__(self, store): self.store = store

    def state(self, mark):
        """None se la password di adesso non e' stata controllata, altrimenti in quanti furti compare."""
        m = self.store.meta("leaks") or {}
        return m.get("n") if m.get("mark") == mark else None

    def look(self, pw, mark):
        """Dopo un accesso riuscito, in disparte: una volta per password, poi una al mese."""
        m = self.store.meta("leaks") or {}
        if m.get("mark") == mark and time.time() - m["ts"] < AGAIN: return
        threading.Thread(target=self.check, args=(pw, mark), daemon=True, name="password-rubata").start()

    def check(self, pw, mark):
        if (n := count(pw)) is None: return
        try:
            if n and not self.state(mark): self.store.insert("INSERT INTO alarms(ts,kind,mac,message,mute,about) VALUES(?,?,?,?,?,?)", (time.time(), "threat", "", "La password dell'app compare tra quelle già rubate ad altri siti: cambiala. I passi sono in Controlli", "", ""))  # solo nell'app: non e' cosa da mandare in giro
            self.store.set_meta("leaks", {"mark": mark, "ts": time.time(), "n": n})
        except Exception: log.exception("password")  # il servizio si sta spegnendo
