"""Cosa si puo' fare con Omada oltre a guardare: rete ospiti, riavvii, firmware, ottimizzazione dei canali. E la qualita' del Wi-Fi nel tempo."""
import logging, time
from datetime import datetime
from .rules import RuleError
from .upkeep import Upkeep

log = logging.getLogger("wifi")
VIEWER = (403, -1005, -1007)  # il ruolo non permette modifiche
WEAK, BUSY = -75, 70  # dBm sotto cui il Wi-Fi fatica; percentuale di canale occupato
KEEP, DAY = 8 * 86400, 86400
REBOOT, UPGRADE, TUNE = 600, 1800, 1800  # quanto si aspetta prima di preoccuparsi
NIGHT, REST = (3, 5), 3 * 86400  # l'ottimizzazione automatica: tra le 3 e le 5, al massimo ogni tre giorni


def quality(rssi): return max(0, min(100, 2 * (rssi + 100)))


def level(rssi): return 0 if rssi >= -60 else 1 if rssi >= -67 else 2 if rssi >= WEAK else 3


class Wifi:
    """Si appoggia a Omada: box, store, devices, where, air, lock."""
    def setup(self, said=None, tz=None):
        self.said, self.tz = said or (lambda text, push=False: None), tz
        self.upkeep, self.version = Upkeep(self.store, self.said), self.store.meta("omada_version")
        self.nets, self.firm, self.grace, self.plain, self.unread = {}, self.store.meta("omada_fw") or {}, {}, {}, []

    # --- aiuti
    def ask(self, fn, *a):
        """Una modifica in Omada, con la spiegazione giusta se il ruolo non basta."""
        try: return fn(*a)
        except Exception as e:
            if getattr(e, "code", None) in VIEWER: raise RuleError("La chiave di Omada può solo leggere. In Omada, Settings, Platform Integration, Open API, dai all'app di EzyOpn il ruolo Administrator, solo per il sito di casa.") from None
            raise

    def device(self, m, types=("ap",)):
        d = next((d for d in self.devices if d["mac"] == m and d["type"] in types), None)
        if not d: raise RuleError("Apparecchio non trovato.")
        if self.error or d["state"] != "ok": raise RuleError(f"«{d['name']}» adesso non risponde o si sta riavviando: riprova tra qualche minuto.")
        if self.grace.get(m, 0) > time.time(): raise RuleError(f"«{d['name']}» è appena stato riavviato o aggiornato: aspetta qualche minuto.")
        return d

    # --- ricollega e riavvia
    def reconnect(self, m):
        if not self.where.get(m, {}).get("wifi"): raise RuleError("Adesso non è sul Wi-Fi di Omada.")
        self.ask(self.box.reconnect, m)

    def reboot(self, m):
        with self.lock:
            d = self.device(m)
            self.grace[m] = time.time() + REBOOT
            try: self.ask(self.box.reboot, m)
            except Exception: self.grace.pop(m, None); raise
            return d["name"]

    # --- firmware
    def firmware(self, now=None):
        """Chiede a Omada, apparecchio per apparecchio, se c'e' una versione nuova."""
        now, found = now or time.time(), {}
        for d in self.devices:
            if d["type"] not in ("ap", "switch") or d["state"] != "ok" or self.stop.is_set(): continue
            try: f = self.box.firmware(d["mac"])
            except Exception as e: log.debug("firmware di %s: %s", d["mac"], e); continue
            if f["last"] and f["last"] != f["now"]: found[d["mac"]] = f
        self.firm = found
        self.store.set_meta("omada_fw", found)
        self.store.set_meta("omada_fw_at", now)
        key = sorted(f"{m}{f['last']}" for m, f in found.items())
        if set(key) - set(self.store.meta("omada_fw_told") or []):
            names = [d["name"] for d in self.devices if d["mac"] in found]
            self.said(f"C'è un aggiornamento per {names[0]}" if len(names) == 1 else f"Ci sono aggiornamenti per {len(names)} apparecchi Omada: " + ", ".join(names[:6]), True)
        self.store.set_meta("omada_fw_told", key)

    def install(self, m):
        with self.lock:
            d, run = self.device(m, ("ap", "switch")), self.store.meta("omada_fw_run") or {}
            if run: raise RuleError(f"Si sta già aggiornando «{next(iter(run.values()))['name']}»: uno alla volta, così il resto del Wi-Fi resta acceso.")
            f = self.box.firmware(m)
            if not f["last"] or f["last"] == f["now"]: raise RuleError("È già aggiornato.")
            self.store.set_meta("omada_fw_run", {m: {"name": d["name"], "from": d.get("version") or f["now"], "to": f["last"], "ts": time.time()}})
            self.grace[m] = time.time() + UPGRADE
            try: self.ask(self.box.upgrade, m)
            except Exception:
                self.grace.pop(m, None)
                self.store.set_meta("omada_fw_run", {})
                raise
            return d["name"], f["last"]

    def follow(self, now):
        run = self.store.meta("omada_fw_run") or {}
        for m, r in run.items():
            d = next((d for d in self.devices if d["mac"] == m), None)
            if d and d["state"] == "ok" and d.get("version") and d["version"] != r["from"]:
                self.store.set_meta("omada_fw_run", {})
                self.firm.pop(m, None)
                self.store.set_meta("omada_fw", self.firm)
                self.grace.pop(m, None)
                self.said(f"«{r['name']}» è aggiornato: {d['version']}", True)
            elif now - r["ts"] > UPGRADE:
                self.store.set_meta("omada_fw_run", {})
                self.said(f"«{r['name']}» non risulta aggiornato dopo mezz'ora. Controlla in Omada", True)

    # --- rete ospiti
    def networks(self):
        """{rete: [{mac, name, on, special}]} su ogni access point."""
        out, self.unread = {}, []
        for d in self.devices:
            if d["type"] != "ap": continue
            try: rows = self.box.ssids(d["mac"])
            except Exception as e: self.unread.append(d["name"]); log.debug("reti di %s: %s", d["mac"], e); continue
            special = any(r["special"] for r in rows)
            for r in rows: out.setdefault(r["name"], []).append({"mac": d["mac"], "name": d["name"], "on": r["on"], "special": special})
        self.nets = out

    def guest(self): return {"ssid": "", "until": 0, "due": False, **(self.store.meta("omada_guest") or {})}

    def _switch(self, ssid, on):
        """Accende o spegne una rete su tutti gli access point. Restituisce quelli non riusciti."""
        bad, why, done = list(self.unread), "Omada non dice com'è impostato " + ", ".join(self.unread), 0
        for a in self.nets.get(ssid, []):
            if a["on"] == on: done += 1; continue
            try:
                self.ask(self.box.set_ssid, a["mac"], ssid, on)
                a["on"], done = on, done + 1
            except RuleError: raise
            except Exception as e: bad.append(a["name"]); why = str(e)
        if bad and not done: raise RuleError(why[:1].upper() + why[1:])
        return bad

    def guest_save(self, b):
        with self.lock:
            g = self.guest()
            if self.error: raise RuleError("Omada adesso non risponde.")
            self.networks()
            if "pick" in b:
                if b["pick"] and b["pick"] not in self.nets: raise RuleError("Questa rete non c'è più in Omada.")
                self.store.set_meta("omada_guest", {"ssid": b["pick"] or "", "until": 0, "due": False})
                return "Rete ospiti: " + (b["pick"] or "nessuna")
            if g["ssid"] not in self.nets: raise RuleError("Scegli prima qual è la rete degli ospiti.")
            on = b.get("on") is True
            hours = b.get("hours", 0)
            if hours not in (0, 2, 4, 8, 24): raise RuleError("Durata non valida.")
            # prima si scrive la scadenza: se qualcosa si interrompe, la rete non resta aperta
            self.store.set_meta("omada_guest", {**g, "until": time.time() + hours * 3600 if on and hours else 0, "due": not on})
            try: bad = self._switch(g["ssid"], on)
            except Exception:
                if on and not any(a["on"] for a in self.nets[g["ssid"]]): self.store.set_meta("omada_guest", {**g, "until": 0, "due": False})
                raise
            if not on and not bad: self.store.set_meta("omada_guest", {**g, "until": 0, "due": False})
            if bad: raise RuleError(f"Non {'accesa' if on else 'spenta'} su: {', '.join(bad)}." + ("" if on else " Riprovo da solo ogni minuto."))
            return f"Rete ospiti «{g['ssid']}» " + (f"accesa per {hours} ore" if on and hours else "accesa" if on else "spenta")

    def curfew(self, now):
        """Spegne la rete ospiti alla scadenza, e insiste finche' non ci riesce."""
        g = self.guest()
        if not (g["due"] or g["until"] and now >= g["until"]): return
        with self.lock:
            self.networks()
            if g["ssid"] not in self.nets: return
            self.store.set_meta("omada_guest", {**g, "due": True})
            if not self._switch(g["ssid"], False):
                self.store.set_meta("omada_guest", {**g, "until": 0, "due": False})
                self.said(f"Rete ospiti «{g['ssid']}» spenta")

    # --- canali
    def tune(self, auto=False):
        with self.lock:
            t = self.store.meta("omada_tune") or {}
            if t.get("run"): raise RuleError("C'è già un'ottimizzazione in corso.")
            if self.store.meta("omada_fw_run"): raise RuleError("Si sta aggiornando un access point: riprova quando ha finito.")
            aps = [d["mac"] for d in self.devices if d["type"] == "ap" and d["state"] == "ok"]
            if self.error or not aps: raise RuleError("Nessun access point collegato.")
            now = time.time()
            self.ask(self.box.tune)
            self.store.set_meta("omada_tune", {"run": True, "ts": now, "auto": auto, "seen": False})
            self.grace.update({m: max(self.grace.get(m, 0), now + TUNE) for m in aps})

    def tuned(self, now):
        t = self.store.meta("omada_tune") or {}
        if not t.get("run"): return
        try: r = self.box.tuned()
        except Exception as e: log.debug("ottimizzazione: %s", e); r = {}
        if r.get("status") == 2:
            if not t["seen"]: self.store.set_meta("omada_tune", {**t, "seen": True})
            if now - t["ts"] < TUNE: return
        done = r.get("status") == 0 and (t["seen"] or now - t["ts"] > 180)  # appena partita puo' ancora mostrare il risultato di prima
        if not done and now - t["ts"] < TUNE: return
        self.store.set_meta("omada_tune", {"run": False, "ts": t["ts"], "auto": t["auto"], "ok": done, "before": r.get("before"), "after": r.get("after")})
        for m in list(self.grace): self.grace.pop(m, None)
        gain = f": da {r['before']} a {r['after']} su 100" if done and r.get("before") is not None and r.get("after") is not None else ""
        self.said(f"Canali Wi-Fi ottimizzati{gain}" if done else "L'ottimizzazione dei canali non è finita. Controlla in Omada", not done)

    def crowded(self, now):
        """Gli access point con un canale affollato per almeno un quarto dell'ultima giornata."""
        return [r["ap"] for r in self.store.rows("SELECT ap, AVG(busy>=?) x, COUNT(*) n FROM air WHERE ts>? AND busy IS NOT NULL GROUP BY ap, band", (BUSY, now - DAY)) if r["n"] >= 36 and r["x"] >= .25]

    def nightly(self, now):
        t = self.store.meta("omada_tune") or {}
        if not self.store.meta("omada_auto") or t.get("run") or now - t.get("ts", 0) < REST or now - (self.store.meta("omada_auto_try") or 0) < DAY / 2: return
        if not NIGHT[0] <= datetime.fromtimestamp(now, self.tz).hour < NIGHT[1] or not self.crowded(now): return
        self.store.set_meta("omada_auto_try", now)
        try: self.tune(True)
        except Exception as e:
            log.warning("ottimizzazione automatica: %s", e)
            self.said(f"Ottimizzazione automatica del Wi-Fi non partita: {e}", True)

    # --- qualita' nel tempo
    def record(self, now):
        ts, by = int(now), {}
        for w in self.where.values():
            if w["wifi"] and w.get("rssi"): by.setdefault(w["node"], []).append(w["rssi"])
        for m, x in by.items(): self.store.write("INSERT OR REPLACE INTO signal VALUES(?,?,?,?,?)", (ts, m, round(sum(map(quality, x)) / len(x)), sum(r < WEAK for r in x), len(x)))
        for m, rows in self.air.items():
            for r in rows: self.store.write("INSERT OR REPLACE INTO air VALUES(?,?,?,?,?)", (ts, m, r["band"], r["channel"], r["busy"]))
        self.store.write("DELETE FROM signal WHERE ts<?", (ts - KEEP,))
        self.store.write("DELETE FROM air WHERE ts<?", (ts - KEEP,))

    def verdict(self, now):
        """Com'e' il Wi-Fi adesso, in una parola, e perche'."""
        x = [w["rssi"] for w in self.where.values() if w["wifi"] and w.get("rssi")]
        parts, why = [sum(level(r) == k for r in x) for k in range(4)], []
        names = {d["mac"]: d["name"] for d in self.devices}
        gone = [d["name"] for d in self.devices if d["type"] == "ap" and d["state"] == "bad" and self.grace.get(d["mac"], 0) < now]
        full = [(names[m], r["band"]) for m, rows in self.air.items() if m in names for r in rows if r["busy"] is not None and r["busy"] >= BUSY]
        share = parts[3] / len(x) if x else 0
        if gone: why.append(("Non è raggiungibile " if len(gone) == 1 else "Non sono raggiungibili ") + ", ".join(gone))
        if parts[3]: why.append("Un dispositivo prende male" if parts[3] == 1 else f"{parts[3]} dispositivi prendono male")
        why += [f"Canale affollato a {b} su " + ", ".join(n for n, x in full if x == b) for b in dict.fromkeys(b for _, b in full)]
        same = {}
        for m, rows in self.air.items():
            for r in rows:
                if m in names: same.setdefault((r["band"], r["channel"]), []).append(names[m])
        twins = [{"band": b, "channel": c, "aps": sorted(n)} for (b, c), n in same.items() if len(n) > 1]
        word = "wait" if self.error or self.partial or not self.at else "none" if not x and not gone else "bad" if gone or share > .25 or full and share > .1 else "fair" if share > .1 or full else "best" if x and not parts[3] and sum(map(quality, x)) / len(x) >= 75 else "good"
        return {"word": word, "why": why, "parts": parts, "n": len(x), "score": round(sum(map(quality, x)) / len(x)) if x else None, "twins": twins}

    def brief(self):
        v = self.verdict(time.time())
        return {"word": v["word"], "why": v["why"][:2], "n": v["n"], "error": bool(self.error)}

    def charts(self, now):
        """Un giorno, per access point: qualita' del segnale e occupazione dei canali."""
        names = {d["mac"]: d["name"] for d in self.devices if d["type"] == "ap"}
        def lines(rows, value):
            xs, by = sorted({r["ts"] for r in rows}), {}
            for r in rows: by.setdefault(r["ap"], {})[r["ts"]] = r[value]
            return {"xs": xs, "aps": [{"mac": m, "name": names[m], "values": [by[m].get(t) for t in xs]} for m in names if m in by]}
        out, a = {}, self.store.rows("SELECT ts/900*900 ts, ap, band, CAST(ROUND(AVG(busy)) AS INTEGER) busy FROM air WHERE ts>? AND busy IS NOT NULL GROUP BY 1, 2, 3 ORDER BY 1", (now - DAY,))
        for band in dict.fromkeys(sorted((r["band"] for r in a), key=lambda b: ("2" not in b[:1], b))): out[band] = lines([r for r in a if r["band"] == band], "busy")
        return {"signal": lines(self.store.rows("SELECT ts/900*900 ts, ap, CAST(ROUND(AVG(q)) AS INTEGER) q FROM signal WHERE ts>? GROUP BY 1, 2 ORDER BY 1", (now - DAY,)), "q"), "air": out}

    def extras(self):
        now, g, t = time.time(), self.guest(), self.store.meta("omada_tune") or {}
        at = self.nets.get(g["ssid"], [])
        return {"controller": self.upkeep.view(self.version), "verdict": self.verdict(now), "charts": self.charts(now), "firmware": {"found": self.firm, "at": self.store.meta("omada_fw_at"), "run": self.store.meta("omada_fw_run") or {}}, "tune": t, "auto": bool(self.store.meta("omada_auto")), "crowded_now": bool(self.crowded(now)),
                "guest": {**g, "found": bool(at), "on": sum(a["on"] for a in at), "total": len(at), "special": [a["name"] for a in at if a["special"]], "nets": sorted(self.nets), "isolated": self.plain.get(g["ssid"])}}

    def extra_step(self, now, slow):
        """slow: una lettura ogni cinque. Un guasto in una parte non ferma le altre."""
        def quiet(fn, *a):
            try: fn(*a)
            except Exception as e: log.warning("%s: %s", fn.__name__, e)
        quiet(self.follow, now)
        quiet(self.tuned, now)
        quiet(self.curfew, now)
        if not slow: return
        quiet(self.record, now)
        quiet(self.networks)
        if self.nets and not self.plain: quiet(self._flags)
        if now - (self.store.meta("omada_fw_at") or 0) > DAY: quiet(self.firmware, now)
        quiet(self.mind, now)
        quiet(self.nightly, now)

    def mind(self, now):
        """La versione del controller, e una volta al giorno se ce n'e' una nuova."""
        v = self.box.info()["version"]
        if v and v != self.version: self.version = v; self.store.set_meta("omada_version", v)
        if now - (self.store.meta("omada_new_at") or 0) > DAY: self.store.set_meta("omada_new_at", now); self.upkeep.look(v, now)
        else: self.upkeep.tell(v, now)

    def _flags(self): self.plain = self.box.guests() or {"": None}
