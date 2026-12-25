"""Riconosce il tipo dei dispositivi con Fingerbank. Escono di casa solo l'impronta DHCP e il produttore: mai nomi, indirizzi o MAC completi."""
import http.client, json, logging, os, socket, ssl, threading, time
from urllib.parse import urlsplit
from .inventory import clean

log = logging.getLogger("fingerbank")
URL, OK, NO = "https://api.fingerbank.org", 90 * 86400, 30 * 86400  # quanto vale una risposta, e quanto un «non lo conosco»
SURE = 30  # sotto, per Fingerbank stesso, la risposta non e' affidabile
KINDS = {"Operating System": "Sistema operativo", "Hardware Manufacturer": "Produttore", "Phone, Tablet or Wearable": "Telefono, tablet o orologio", "Internet of Things (IoT)": "Apparecchio smart", "Gaming Console": "Console",
         "Printer or Scanner": "Stampante o scanner", "Audio, Imaging or Video Equipment": "Audio, video o immagini", "Router, Access Point or Femtocell": "Router o access point", "Switch and Wireless Controller": "Switch di rete",
         "VoIP Device": "Telefonia", "Storage Device": "Archiviazione", "Physical Security": "Sicurezza fisica", "Network Boot Agent": "Avvio da rete", "Projectors": "Proiettore", "Monitoring and Testing Devices": "Misura e controllo"}


class Refused(Exception):
    """wait: secondi prima di riprovare."""
    def __init__(self, text, wait): super().__init__(text); self.wait = wait


def ask(key, body, url=URL):
    """La risposta di Fingerbank, oppure None se non riconosce il dispositivo."""
    u = urlsplit(url)
    c = http.client.HTTPSConnection(u.hostname, u.port, timeout=20, context=ssl.create_default_context()) if u.scheme == "https" else http.client.HTTPConnection(u.hostname, u.port, timeout=20)
    try:
        c.request("POST", "/api/v2/combinations/interrogate", json.dumps(body).encode(), {"Content-Type": "application/json", "Accept": "application/json", "Authorization": "Bearer " + key, "User-Agent": "EzyOpn"})
        r = c.getresponse()
        data = r.read(1_000_000)
    except OSError as e: raise Refused(f"non raggiungibile ({e})", 1800) from None
    finally: c.close()
    if r.status == 404: return None
    if r.status in (401, 403): raise Refused("chiave non valida" if r.status == 401 else "account bloccato", 6 * 3600)
    if r.status == 429: raise Refused("troppe richieste, riprovo più tardi", 3600)
    if r.status != 200: raise Refused(f"risposta {r.status}", 1800)
    try: x = json.loads(data)
    except ValueError: x = None
    if not isinstance(x, dict): raise Refused("risposta non leggibile", 1800)
    return x


def read(x):
    """(nome, categoria, sicurezza) da una risposta."""
    d, maker = x.get("device") if isinstance(x.get("device"), dict) else {}, x.get("manufacturer") if isinstance(x.get("manufacturer"), dict) else {}
    path, name = [clean(p, 60) for p in str(x.get("device_name") or "").split("/") if p.strip()], clean(d.get("name"), 60)
    name = name or (path[-1] if path else "") or clean(maker.get("name"), 60)
    top = path[0] if len(path) > 1 else ""
    try: score = max(0, min(100, int(x.get("score") or 0)))
    except (TypeError, ValueError): score = 0
    return name, KINDS.get(top, top), score


class Fingerbank(threading.Thread):
    def __init__(self, svc, key, folder, url=URL):
        super().__init__(daemon=True, name="fingerbank")
        self.svc, self.store, self.key, self.url, self.path = svc, svc.store, key, url, os.path.join(folder, "dhcp.sock")
        self.wake, self.error, self.until, self.gap = threading.Event(), None, 0, 1

    # --- annunci in arrivo dal processo che ascolta
    def hear(self, r):
        mac, fp, vendor = str(r["mac"])[:17], str(r["fp"])[:800], clean(r["vendor"], 120)
        if not all(p.isdigit() for p in fp.split(",")): return
        self.store.set_meta("dhcp_heard", time.time())
        if self.store.one("SELECT COUNT(*) n FROM fingers")["n"] > 2000: self.store.write("DELETE FROM fingers WHERE ts<?", (time.time() - 86400,))
        self.store.write("INSERT INTO fingers VALUES(?,?,?,?) ON CONFLICT DO UPDATE SET fp=excluded.fp, vendor=excluded.vendor, ts=excluded.ts", (mac, fp, vendor, time.time()))
        self.wake.set()

    def receive(self):
        try: os.unlink(self.path)
        except FileNotFoundError: pass
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as s:
            s.bind(self.path)
            os.chmod(self.path, 0o600)
            s.settimeout(1)
            while not self.svc.stop.is_set():
                try: self.hear(json.loads(s.recv(4096)))
                except TimeoutError: pass
                except (ValueError, KeyError, TypeError): pass
                except Exception: log.exception("annuncio DHCP")

    # --- domande
    def signature(self, d):
        """Che cosa si puo' dire a Fingerbank di questo dispositivo. Di un MAC solo le prime tre coppie, che indicano il produttore."""
        f = self.store.one("SELECT fp, vendor FROM fingers WHERE mac=?", (d["mac"],))
        b = {} if d["random_mac"] else {"mac": d["mac"][:8].replace(":", "") + "000000"}
        if f: b |= {"dhcp_fingerprint": f["fp"], **({"dhcp_vendor": f["vendor"]} if f["vendor"] else {})}
        return b

    def tick(self):
        """Una passata: chiede solo cio' che non sa ancora."""
        now = time.time()
        if now < self.until: return
        for d in self.store.rows("SELECT mac, random_mac, guess, guess_kind, guess_score, guess_from FROM devices ORDER BY online DESC, last_seen DESC"):
            if self.svc.stop.is_set(): return
            body = self.signature(d)
            if not body: continue
            sig = json.dumps(body, sort_keys=True)
            k = self.store.one("SELECT * FROM kinds WHERE sig=?", (sig,))
            if not k or k["ts"] < now - (OK if k["name"] else NO):
                try: x = ask(self.key, body, self.url)
                except Refused as e:
                    if str(e) != self.error: log.warning("%s", e)
                    self.error, self.until = str(e), now + e.wait
                    return
                name, kind, score = read(x) if x else ("", "", 0)
                if score <= SURE: name = kind = ""
                k = {"name": name, "kind": kind, "score": score}
                self.store.write("INSERT INTO kinds VALUES(?,?,?,?,?) ON CONFLICT DO UPDATE SET name=excluded.name, kind=excluded.kind, score=excluded.score, ts=excluded.ts", (sig, name, kind, score, now))
                self.svc.stop.wait(self.gap)
            new = (k["name"], k["kind"], k["score"], "dhcp" if "dhcp_fingerprint" in body else "mac") if k["name"] else ("", "", 0, "")
            if new != (d["guess"], d["guess_kind"], d["guess_score"], d["guess_from"]): self.store.write("UPDATE devices SET guess=?, guess_kind=?, guess_score=?, guess_from=? WHERE mac=?", (*new, d["mac"]))
        self.error = None

    def run(self):
        threading.Thread(target=self.receive, daemon=True, name="dhcp").start()
        while not self.svc.stop.is_set():
            try: self.tick()
            except Exception: log.exception("riconoscimento")
            self.wake.wait(120)
            self.wake.clear()
            if self.svc.stop.wait(3): return  # raccoglie insieme gli annunci ravvicinati

    def view(self):
        n = self.store.one("SELECT COUNT(*) total, COALESCE(SUM(guess<>''),0) known, COALESCE(SUM(guess_from='dhcp'),0) dhcp FROM devices")
        return {**n, "error": self.error, "heard": self.store.meta("dhcp_heard")}
