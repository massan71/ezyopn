"""Controllo di un dispositivo, chiesto dalla persona: parla con il processo che esegue Nuclei e conserva i risultati."""
import json, logging, socket, threading, time
from .rules import RuleError
from .scanner import LEVELS, SOCK

log = logging.getLogger("nuclei")
WORDS = {"critical": "critico", "high": "alto", "medium": "medio", "low": "basso"}


class Nuclei:
    def __init__(self, svc, path=SOCK):
        self.svc, self.store, self.path, self.lock, self.now, self.conn = svc, svc.store, path, threading.Lock(), None, None
        self.store.write("UPDATE scans SET state='failed', error='EzyOpn si è riavviato durante il controllo' WHERE state='running'")

    def start(self, b):
        mac, w = str(b["mac"]), self.svc.world()
        d = w.devices.get(mac)
        if not d: raise RuleError("Dispositivo non conosciuto.")
        if d["ip"] == w.firewall_ip: raise RuleError("OPNsense non si controlla da qui: bloccherebbe EzyOpn per i troppi tentativi.")
        if mac == w.my_mac: raise RuleError("Questo è EzyOpn.")
        if not d["online"] or not d["ip"] or ":" in d["ip"]: raise RuleError("Il dispositivo non è collegato.")
        with self.lock:
            if self.now: raise RuleError("C'è già un controllo in corso: aspetta che finisca.")
            c = socket.socket(socket.AF_UNIX)
            c.settimeout(5)
            try:
                c.connect(self.path)
                c.sendall(json.dumps({"ip": d["ip"], "logins": b.get("logins") is True}).encode() + b"\n")
            except OSError:
                c.close()
                raise RuleError("Il servizio dei controlli non risponde. Nel container: journalctl -u ezyopn-scan") from None
            c.settimeout(None)
            i = self.store.insert("INSERT INTO scans(mac,ts,state,ports,found,logins) VALUES(?,?,'running','[]','[]',?)", (mac, time.time(), int(b.get("logins") is True)))
            self.now, self.conn = {"id": i, "mac": mac, "step": "Comincio", "ports": [], "found": []}, c
        self.svc.audit(f"Controllo di sicurezza su {w.name(mac)}", "app")
        threading.Thread(target=self.follow, args=(c, self.now), daemon=True, name="nuclei").start()
        return {"ok": True}

    def follow(self, c, n):
        state, error, t = "failed", "interrotto", time.monotonic()
        try:
            for line in c.makefile("rb"):
                x = json.loads(line)
                if "step" in x: n["step"] = str(x["step"])[:200]
                if "ports" in x: n["ports"] = [int(p) for p in x["ports"]]
                if "find" in x and x["find"].get("level") in LEVELS: n["found"].append(x["find"])
                if "error" in x: error = str(x["error"])[:300]
                if x.get("done"): state, error = "done", None
        except (OSError, ValueError, TypeError, AttributeError) as e: error = error if n.get("stopped") else str(e)
        finally: c.close()
        if n.get("stopped"): error = "annullato"
        n["found"].sort(key=lambda f: -LEVELS.index(f["level"]))
        try:
            self.store.write("UPDATE scans SET state=?, error=?, ports=?, found=?, secs=? WHERE id=?", (state, error, json.dumps(n["ports"]), json.dumps(n["found"]), int(time.monotonic() - t), n["id"]))
            self.store.write("DELETE FROM scans WHERE mac=? AND id NOT IN (SELECT id FROM scans WHERE mac=? ORDER BY id DESC LIMIT 5)", (n["mac"], n["mac"]))
            bad = [f for f in n["found"] if f["level"] in ("critical", "high")]
            if bad: self.svc.alarm("threat", n["mac"], ("Il controllo ha trovato un problema serio: " if len(bad) == 1 else f"Il controllo ha trovato {len(bad)} problemi seri, il primo: ") + bad[0]["name"], page="scan/" + n["mac"])
        finally:
            with self.lock: self.now = self.conn = None

    def stop(self, b):
        with self.lock:
            if self.now:
                self.now["stopped"] = True
                self.conn.shutdown(socket.SHUT_RDWR)
        return {"ok": True}

    def view(self, q):
        rows = self.store.rows("SELECT * FROM scans WHERE mac=? AND state<>'running' ORDER BY id DESC LIMIT 5", (str(q["mac"]),))
        n = self.now
        return {"running": {k: n[k] for k in ("mac", "step", "ports", "found")} if n else None, "scans": [{**r, "ports": json.loads(r["ports"]), "found": json.loads(r["found"])} for r in rows]}

    def open(self):
        """L'ultimo risultato utile di ogni dispositivo, se ha trovato qualcosa: per la pagina Sicurezza."""
        out = []
        for r in self.store.rows("SELECT mac, found FROM scans WHERE id IN (SELECT MAX(id) FROM scans WHERE state='done' GROUP BY mac)"):
            if f := [x for x in json.loads(r["found"]) if x["level"] in ("critical", "high", "medium")]: out.append((r["mac"], f))
        return out
