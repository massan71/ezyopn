"""Persone, modalita' e impostazioni: chi deve essere in pausa adesso, e perche'."""
import json, time
from datetime import datetime, timedelta
from .inventory import clean
from .rules import TIME, RuleError, in_window

KINDS = ("new_device", "blocks", "upload", "line", "firewall", "brief", "proposal", "threat", "strange", "offline", "plan", "port", "trap", "site", "vpn", "health", "phone", "wifi", "splunk", "sentry")
# gli stessi codici accettati da OPNsense
COUNTRIES = (
    "AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS BT BV BW BY BZ CA CC CD "
    "CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ DE DJ DK DM DO DZ EC EE EG EH ER ES ET FI FJ FK FM FO FR GA GB GD GE GF "
    "GG GH GI GL GM GN GP GQ GR GS GT GU GW GY HK HM HN HR HT HU ID IE IL IM IN IO IQ IR IS IT JE JM JO JP KE KG KH KI KM KN "
    "KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR MS MT MU MV MW MX MY MZ NA "
    "NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF PG PH PK PL PM PN PR PS PT PW PY QA RE RO RS RU RW SA SB SC SD SE SG SH SI "
    "SJ SK SL SM SN SO SR SS ST SV SX SY SZ TC TD TF TG TH TJ TK TL TM TN TO TR TT TV TW TZ UA UG UM US UY UZ VA VC VE VG VI "
    "VN VU WF WS YE YT ZA ZM ZW XK "
).split()
HOME = "IT"  # mai bloccabile
MODES = {"night": {"name": "Notte", "groups": [], "rules": [], "newcomers": "usual", "when": None},
         "guests": {"name": "Ospiti", "groups": [], "rules": [], "newcomers": "allow", "when": None},
         "away": {"name": "Vacanza", "groups": [], "rules": [], "newcomers": "quarantine", "when": None}}
# «gateway» puo' essere uno creato a mano in OPNsense, oppure quello del plugin: solo per il plugin valgono on, all, free e dns
VPN = {"gateway": "", "macs": [], "on": False, "all": False, "free": [], "dns": False, "every": 0, "places": []}
DEFAULTS = {"quarantine": False, "brief": "", "notify": list(KINDS), "vpn": VPN, "filters": {}, "lists": [], "census": {}, "cipher": {}, "fluid": {}, "watch": {}, "claude": {}, "sentry": {}, "sites": {}, "apps": {}, "domains": {"allow": [], "block": []}, "geo": {"on": [], "free": []}, "geo_trial": None, "protect": {}, "habits": {}, "mute": [], "modes": MODES,
            "mode": None, "mode_until": None, "mode_skip": None}


def window(when):
    """Controlla giorni e orari, come nelle regole."""
    if not when: return None
    days = sorted({int(d) for d in when["days"]})
    if not days or not set(days) <= set(range(7)): raise RuleError("Scegli almeno un giorno.")
    if not TIME.fullmatch(when["from"]) or not TIME.fullmatch(when["to"]) or when["from"] == when["to"]: raise RuleError("Orario non valido.")
    return {"days": days, "from": when["from"], "to": when["to"]}


class Household:
    def __init__(self, store, tz):
        self.store, self.tz = store, tz

    # --- impostazioni
    def settings(self):
        s = {**DEFAULTS, **self.store.meta("settings", {})}
        s["notify"] = s["notify"] + [k for k in KINDS if k not in s["notify"] and k not in s.get("known", KINDS[:7])]  # i tipi nuovi partono accesi
        s["modes"] = {k: {**v, **s["modes"].get(k, {})} for k, v in MODES.items()}
        return s

    def change(self, **kw):
        s = self.store.meta("settings", {})
        s.update(kw)
        self.store.set_meta("settings", s)

    def save_settings(self, b):
        out = {}
        if "quarantine" in b: out["quarantine"] = b["quarantine"] is True
        if "brief" in b:
            if b["brief"] and not TIME.fullmatch(b["brief"]): raise RuleError("Orario non valido.")
            out["brief"] = b["brief"] or ""
        if "notify" in b: out |= {"notify": [k for k in KINDS if k in b["notify"]], "known": list(KINDS)}
        self.change(**out)
        return self.settings()

    # --- modalita'
    def mode(self, now=None, s=None):
        """(chiave, fino a) della modalita' attiva: quella scelta a mano, altrimenti quella a orario."""
        now, s = now or time.time(), s or self.settings()
        if s["mode"] and (not s["mode_until"] or s["mode_until"] > now): return s["mode"], s["mode_until"]
        local = datetime.fromtimestamp(now, self.tz)
        for k, m in s["modes"].items():
            if m["when"] and in_window(m["when"], local) and not (s["mode_skip"] or {}).get(k, 0) > now: return k, None
        return None, None

    def set_mode(self, key, on, minutes=None):
        if key not in MODES or (minutes is not None and not 1 <= minutes <= 60 * 24 * 60): raise RuleError("Modalità non valida.")
        s, now = self.settings(), time.time()
        if on: self.change(mode=key, mode_until=now + minutes * 60 if minutes else None, mode_skip=None)
        else:  # se e' dentro il suo orario, resta spenta fino al giorno dopo
            skip = {key: now + 12 * 3600} if s["modes"][key]["when"] and in_window(s["modes"][key]["when"], datetime.fromtimestamp(now, self.tz)) else None
            self.change(mode=None, mode_until=None, mode_skip=skip)
        return f"Modalità {MODES[key]['name']} {'accesa' if on else 'spenta'}"

    def save_mode(self, key, b):
        if key not in MODES or b.get("newcomers") not in ("usual", "allow", "quarantine"): raise RuleError("Modalità non valida.")
        gids, rids = ({r["id"] for r in self.store.rows(f"SELECT id FROM {t}")} for t in ("groups", "rules"))
        s = self.settings()["modes"]
        s[key] = {"name": MODES[key]["name"], "groups": [int(g) for g in b.get("groups", []) if int(g) in gids], "rules": [int(r) for r in b.get("rules", []) if int(r) in rids],
                  "newcomers": b["newcomers"], "when": window(b.get("when"))}
        self.change(modes=s)

    def quarantine(self):
        """I dispositivi nuovi vanno isolati, in questo momento?"""
        s = self.settings()
        k, _ = self.mode(s=s)
        return {"allow": False, "quarantine": True}.get(s["modes"][k]["newcomers"] if k else "usual", s["quarantine"])

    # --- persone e gruppi
    def save_group(self, b, known):
        name = clean(b.get("name"), 40)
        daily = int(b["daily"]) if b.get("daily") else None
        if not name: raise RuleError("Scrivi un nome.")
        if daily is not None and not 5 <= daily <= 1440: raise RuleError("Il tempo al giorno va da 5 minuti a 24 ore.")
        macs = {str(m).lower() for m in b.get("macs", [])}
        if not macs <= set(known): raise RuleError("Uno dei dispositivi non è conosciuto.")
        when, gid = window(b.get("when")), b.get("id")
        if self.store.one("SELECT 1 FROM groups WHERE name=? AND id<>?", (name, int(gid or 0))): raise RuleError("C'è già un gruppo con questo nome.")
        with self.store.lock:
            if gid:
                if not self.store.write("UPDATE groups SET name=?, daily=?, sched=?, soft=? WHERE id=?", (name, daily, json.dumps(when), int(b.get("soft") is True), int(gid))): raise RuleError("Gruppo non trovato.")
            else: gid = self.store.insert("INSERT INTO groups(name,daily,sched,soft) VALUES(?,?,?,?)", (name, daily, json.dumps(when), int(b.get("soft") is True)))
            self.store.write("DELETE FROM members WHERE gid=?", (int(gid),))
            for m in macs: self.store.write("INSERT INTO members VALUES(?,?)", (int(gid), m))
        return int(gid)

    def delete_group(self, gid):
        s = self.settings()["modes"]
        for m in s.values(): m["groups"] = [g for g in m["groups"] if g != gid]
        self.change(modes=s)
        self.store.write("DELETE FROM members WHERE gid=?", (gid,))
        self.store.write("DELETE FROM active WHERE who=?", (f"g{gid}",))
        self.store.write("DELETE FROM apps WHERE who=?", (f"g{gid}",))
        return self.store.write("DELETE FROM groups WHERE id=?", (gid,))

    def group(self, gid):
        return next((g for g in self.groups() if g["id"] == gid), None) or self._missing()

    @staticmethod
    def _missing(): raise RuleError("Gruppo non trovato.")

    def pause(self, gid, minutes):
        """minutes: 0 = senza scadenza, None = togli la pausa."""
        g = self.group(gid)
        if minutes is not None and not 0 <= minutes <= 10080: raise RuleError("Durata non valida.")
        until = None if minutes is None else time.time() + minutes * 60 if minutes else 0
        self.store.write("UPDATE groups SET pause_until=?, extra_until=NULL WHERE id=?", (until, gid))
        return f"{g['name']} di nuovo libero" if minutes is None else f"Internet in pausa per {g['name']}" + (f", {minutes} minuti" if minutes else "")

    def extra(self, gid, minutes):
        """Tempo concesso in piu': vale contro orari, limite e modalita'."""
        g = self.group(gid)
        if not 5 <= minutes <= 1440: raise RuleError("Durata non valida.")
        self.store.write("UPDATE groups SET pause_until=NULL, extra_until=? WHERE id=?", (time.time() + minutes * 60, gid))
        return f"{minutes} minuti in più per {g['name']}"

    def groups(self, now=None):
        now = now or time.time()
        s, local = self.settings(), datetime.fromtimestamp(now, self.tz)
        k, _ = self.mode(now, s)
        used = {r["who"]: r["secs"] // 60 for r in self.store.rows("SELECT who, secs FROM active WHERE day=?", (local.strftime("%Y-%m-%d"),))}
        macs, out = {}, []
        for r in self.store.rows("SELECT * FROM members"): macs.setdefault(r["gid"], []).append(r["mac"])
        for g in self.store.rows("SELECT * FROM groups ORDER BY name"):
            when, gone, why, until = json.loads(g["sched"] or "null"), used.get(f"g{g['id']}", 0), None, None
            extra = g["extra_until"] if (g["extra_until"] or 0) > now else None
            if g["pause_until"] is not None and (g["pause_until"] == 0 or g["pause_until"] > now): why, until = "a mano", g["pause_until"] or None
            elif extra: pass
            elif k and g["id"] in s["modes"][k]["groups"]: why = f"modalità {MODES[k]['name']}"
            elif when and in_window(when, local): why = "orario"
            elif g["daily"] and gone >= g["daily"]:
                why, until = "tempo finito", (local.replace(hour=0, minute=0, second=0, microsecond=0) + timedelta(days=1)).timestamp()
            out.append({"id": g["id"], "name": g["name"], "macs": sorted(macs.get(g["id"], [])), "daily": g["daily"], "when": when, "used": gone, "soft": bool(g["soft"]), "slowed": bool(g["soft"] and why and why != "a mano"),  # una pausa a mano toglie sempre Internet
                        "paused": why, "until": until, "extra_until": extra})
        return out

    def count(self, busy, secs):
        """busy: MAC che stanno usando Internet. Aggiorna il tempo del giorno di dispositivi e gruppi."""
        day = datetime.now(self.tz).strftime("%Y-%m-%d")
        gids = {f"g{r['gid']}" for r in self.store.rows("SELECT gid, mac FROM members") if r["mac"] in busy}
        for who in busy | gids:
            self.store.write("INSERT INTO active VALUES(?,?,?) ON CONFLICT DO UPDATE SET secs=secs+excluded.secs", (day, who, secs))
        self.store.write("DELETE FROM active WHERE day<?", ((datetime.now(self.tz) - timedelta(days=30)).strftime("%Y-%m-%d"),))
