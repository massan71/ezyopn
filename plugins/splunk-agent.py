#!/usr/bin/python3
"""Plugin di EzyOpn: sta accanto a Splunk, gli passa gli eventi e cerca per conto dell'app, con poche richieste fisse.

Le ricerche le scrive questo programma: da fuori arrivano solo parole, date e un tipo di evento.
  agent.py                 risponde a EzyOpn
  agent.py --app           scrive in Splunk indice, ricezione e cruscotto
  agent.py --account       crea l'utenza che legge soltanto; la password di admin arriva da stdin
  agent.py --claude        prepara l'app «Splunk MCP Server» e il ruolo per Claude; dopo serve un riavvio
  agent.py --claude-user   crea l'utente claude; la password di admin arriva da stdin. Stampa l'impronta del certificato
  agent.py --import        copia in Splunk gli eventi di VictoriaLogs, da stdin; stampa i byte inviati
"""
import base64, configparser, contextlib, hashlib, hmac, http.client, ipaddress, json, os, re, secrets, shutil, socket, ssl, subprocess, sys, threading, time, uuid
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlencode

PROTO, PORT, HERE = 1, 3002, "/etc/ezyopn-plugin"
HEC, API = ("127.0.0.1", 8088), ("127.0.0.1", 8089)
SPLUNK, UNIT, INDEX, USER = "/opt/splunk", "splunk", "ezyopn", "ezyopn"
SETS = {"opnsense.firewall": "blocks", "ezyopn.alarm": "alarms", "ezyopn.audit": "changes", "ezyopn.trap": "trap", "opnsense.audit": "console"}
KINDS = {"blocks": "opnsense.firewall", "passes": "opnsense.firewall", "alarms": "ezyopn.alarm", "changes": "ezyopn.audit"}
FIELDS = ("message", "source.ip", "destination.ip", "source.domain", "destination.domain")
DAYS, MOST, TRIAL = (30, 90, 180, 365), 20_000_000, 60 * 86400
work = threading.Lock()


def sh(*a, wait=600): return subprocess.run(a, capture_output=True, text=True, timeout=wait, env={**os.environ, "LC_ALL": "C"})


def read(name, default=""):
    try:
        with open(f"{HERE}/{name}") as f: return f.read().strip()
    except OSError: return default


def ask(where, method, path, body=None, auth=None, wait=55):
    """Splunk e' in questo stesso container, e il suo certificato lo ha fatto lui: qui non c'e' una rete da cui difendersi."""
    c = http.client.HTTPSConnection(*where, timeout=wait, context=ssl._create_unverified_context())
    try:
        c.request(method, path, body, {**({"Authorization": auth} if auth else {}), **({"Content-Type": "application/x-www-form-urlencoded"} if isinstance(body, str) else {})})
        r = c.getresponse()
        return r.status, r.read(MOST)
    finally: c.close()


def basic(user, password): return "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()


def why(data):
    """Il motivo, dalla risposta di Splunk."""
    try: x = json.loads(data)
    except ValueError: return data[:150].decode("utf-8", "replace").strip()
    m = x.get("messages") or []
    return str(m[0].get("text") if m and isinstance(m[0], dict) else x.get("text", ""))[:150]


def api(method, path, body=None):
    s, data = ask(API, method, path, body, basic(USER, read("reader")))
    if s == 401: s, data = ask(API, method, path, body)  # con la licenza Free Splunk non ha piu' utenze
    if s not in (200, 201): raise ValueError(f"Splunk ha risposto {s}: {why(data)}")
    return json.loads(data)


# --- eventi in arrivo

def epoch(t):
    head, _, rest = str(t).rstrip("Z").partition(".")
    return round(datetime.fromisoformat(head + "+00:00").timestamp() + float("0." + (rest[:6] or "0")), 3)


def pack(e):
    """Tipo e dispositivi vanno nell'indice: cosi' i conteggi su mesi di eventi restano immediati."""
    x, macs = e.get("event") or {}, []
    kind = SETS.get(x.get("dataset"), "other")
    if kind == "blocks" and x.get("action") == "pass": kind = "passes"
    for side in ("source", "destination"):
        m = (e.get(side) or {}).get("mac")
        if m and m not in macs: macs.append(m)
    return json.dumps({"time": epoch(e["@timestamp"]), "host": "ezyopn", "source": "ezyopn", "sourcetype": "ezyopn:event", "index": INDEX, "event": e, "fields": {"kind": kind, **({"mac": macs} if macs else {})}}, ensure_ascii=False)


def insert(events):
    if not isinstance(events, list) or not all(isinstance(e, dict) for e in events): raise ValueError("eventi non validi")
    if not events: return {"ok": True, "bytes": 0}
    data = "\n".join(map(pack, events)).encode()
    s, r = ask(HEC, "POST", "/services/collector/event", data, "Splunk " + read("hec"), 30)
    if s != 200: raise ValueError(f"Splunk ha risposto {s}: {why(r)}")
    return {"ok": True, "bytes": sum(len(json.dumps(e, ensure_ascii=False).encode()) for e in events)}


def unfold(row):
    """VictoriaLogs appiattisce i campi in testo: qui tornano annidati come in origine."""
    e = {"@timestamp": row["_time"], "message": row.get("_msg", "")}
    for k, v in row.items():
        if k.startswith("_"): continue
        *path, last = k.split(".")
        d = e
        for p in path: d = d.setdefault(p, {})
        if last == "port" and str(v).isdigit(): v = int(v)
        elif str(v).startswith("["):
            try: v = json.loads(v)
            except ValueError: pass
        d[last] = v
    return e


def copy(lines):
    batch, sent = [], 0
    def go():
        for i in range(30):  # subito dopo l'avvio, o sotto carico, Splunk chiede di aspettare
            try: return insert(batch)["bytes"]
            except (ValueError, OSError, http.client.HTTPException):
                if i == 29: raise
                time.sleep(2)
    for l in lines:
        if not l.strip(): continue
        batch.append(unfold(json.loads(l)))
        if len(batch) == 500: sent += go(); batch = []
    return sent + (go() if batch else 0)


# --- ricerche

def pattern(w):
    """Una parola come espressione regolare fatta solo di lettere, cifre e classi fisse: niente di cio' che arriva puo' diventare un comando di Splunk."""
    word = lambda c: c.isascii() and (c.isalnum() or c == "_")
    out = "".join(c if word(c) else f"[{c}]" if c in "-.:/@" else "." if c.isascii() else "[^ ]{1,4}" for c in w)
    return "(?i)" + ("(?<![A-Za-z0-9_])" if word(w[0]) else "") + out + ("(?![0-9A-Za-z])" if w[-1].isdigit() else "")  # 192.168.1.5 non deve trovare anche 192.168.1.50


def terms(w):
    """Le stesse parole per l'indice, che scarta subito quasi tutto. Con accenti e simboli si rinuncia: decide solo l'espressione."""
    if not re.fullmatch(r"[A-Za-z0-9.:/@-]+", w): return []
    x = re.findall(r"[A-Za-z0-9]+", w)
    return [f'"{t}"' if i < len(x) - 1 or w[-1].isdigit() or not w[-1].isalnum() else f'"{t}*"' for i, t in enumerate(x)]


def query(b):
    """(filtro sull'indice, filtro sui testi). Le parole si cercano tutte, maiuscole o no, nel testo, negli indirizzi e nei nomi."""
    at, words, regex = [], [], []
    if b.get("kind"):
        if b["kind"] not in KINDS: raise ValueError("tipo di evento non valido")
        at.append(f"kind::{b['kind']}")
    else: at.append("NOT kind::trap NOT kind::console")  # il registro dell'app non li mostra: hanno gia' la loro pagina
    if b.get("mac"):
        m = str(b["mac"]).upper().replace(":", "-")
        if not re.fullmatch(r"([0-9A-F]{2}-){5}[0-9A-F]{2}", m): raise ValueError("dispositivo non valido")
        at.append(f"mac::{m}")
    for w in str(b.get("text") or "")[:200].replace("*", " ").split()[:8]:
        words += terms(w)
        regex.append(pattern(w))
    text = ""
    if regex:
        text = "| eval t=" + ".\" \".".join(f'coalesce(json_extract(_raw,"{f}"),"")' for f in FIELDS) + "".join(f' | regex t="{r}"' for r in regex)
    return at, words, text


def run(spl, start, end):
    x = api("POST", "/services/search/jobs", urlencode({"search": spl, "exec_mode": "oneshot", "output_mode": "json", "count": 0, "earliest_time": start, "latest_time": end, "max_time": 45}))
    for m in x.get("messages") or []:
        if str(m.get("type", "")).upper() in ("ERROR", "FATAL"): raise ValueError("Splunk: " + str(m.get("text"))[:150])
    return x.get("results") or []


def flat(x, p=""): return {k: v for a, b in x.items() for k, v in (flat(b, p + a + ".") if isinstance(b, dict) else {p + a: b}).items()}


def search(b):
    (at, words, text), start, end = query(b), int(b["start"]), int(b["end"])
    limit, skip = min(200, max(1, int(b.get("limit", 100)))), min(10_000, max(0, int(b.get("skip", 0))))
    step = int(b.get("step", 3600))
    if step not in (300, 3600) or not 0 < end - start <= 400 * 86400: raise ValueError("periodo non valido")
    base = " ".join(["search", f"index={INDEX}", *at, *words, text]).strip()
    keep, rows = ("message", "event.dataset", "event.action", "source.mac", "source.ip", "destination.mac", "destination.ip"), []
    for r in run(f"{base} | head {skip + limit} | streamstats count as n | where n>{skip} | fields _raw | fields - _time", start, end):
        try: e = flat(json.loads(r["_raw"]))
        except (ValueError, KeyError): continue
        rows.append({"_time": e["@timestamp"], "_msg": e.get("message", ""), **{k: e[k] for k in keep[1:] if e.get(k)}})
    out = {"rows": sorted(rows, key=lambda r: epoch(r["_time"]), reverse=True)}
    if b.get("count"):
        if text: found = run(f"{base} | bin _time span={step}s | eval s=floor(_time) | stats count as c by s kind | fields s kind c", start, end)
        else:  # solo dall'indice, senza leggere gli eventi
            found = run(f"| tstats count as c where index={INDEX} {' '.join(x.replace('::', '=') for x in at)} by _time span={step}s kind | eval s=floor(_time) | fields s kind c | fields - _time", start, end)
        hits = {}
        for r in found:
            if r.get("kind") in KINDS: hits.setdefault(KINDS[r["kind"]], []).append([time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(int(float(r["s"])))), int(r["c"])])
        out["hits"] = hits
    return out


# --- stato e conservazione

def days():
    try: return int(read("days", "90"))
    except ValueError: return 90


def running():
    try: return ask(HEC, "GET", "/services/collector/health", wait=8)[0] == 200
    except (OSError, http.client.HTTPException): return False


def licence():
    """(tipo, fine della prova). Finita la prova Splunk smette di cercare finche' non si cambia licenza."""
    try: x = api("GET", "/services/server/info?output_mode=json")["entry"][0]["content"]
    except (OSError, ValueError, KeyError, IndexError, http.client.HTTPException): return "", None
    kind = "Free" if x.get("isFree") in (True, 1, "1") else "Trial" if x.get("isTrial") in (True, 1, "1") else str(x.get("activeLicenseGroup") or "")[:20]
    return kind, int(read("installed", "0") or 0) + TRIAL if kind == "Trial" and read("installed") else None


def size():
    n = 0
    for d, _, files in os.walk(f"{SPLUNK}/var/lib/splunk/{INDEX}"):
        for f in files:
            try: n += os.lstat(os.path.join(d, f)).st_size
            except OSError: pass
    return n


def rules_file(): return f"{SPLUNK}/etc/apps/ezyopn/lookups/ezyopn_rules.csv"


def read_rules():
    try:
        with open(rules_file(), encoding="utf-8", newline="") as f: return f.read()
    except OSError: return ""


def rules(rows):
    """I nomi delle regole di OPNsense, da EzyOpn. Splunk rilegge la tabella a ogni ricerca: non serve riavviarlo."""
    if not isinstance(rows, list) or len(rows) > 3000: raise ValueError("elenco non valido")
    q = lambda t: '"' + re.sub(r"[\x00-\x1f\x7f]", " ", str(t))[:200].replace('"', '""') + '"'
    text = "rule_id,rule_name\n" + "".join(f"{q(i)},{q(n)}\n" for i, n in rows)
    os.makedirs(os.path.dirname(rules_file()), mode=0o750, exist_ok=True)
    save(rules_file(), text, 0o640)
    sh("chown", "-R", "splunk:splunk", os.path.dirname(rules_file()))
    return {"ok": True, "rules": hashlib.sha256(text.encode()).hexdigest()[:16]}



def threats_file(): return f"{SPLUNK}/etc/apps/ezyopn/lookups/ezyopn_threats.csv"


def threats(part, last, rows):
    """Gli indirizzi segnalati da MISP, a pezzi. La tabella cambia solo quando e' arrivato l'ultimo."""
    if not isinstance(rows, list) or len(rows) > 20_000 or not isinstance(part, int) or not 0 <= part < 20: raise ValueError("elenco non valido")
    q, tmp = lambda t: '"' + re.sub(r"[\x00-\x1f\x7f]", " ", str(t))[:300].replace('"', '""') + '"', HERE + "/threats.csv"
    lines = [f"{ipaddress.ip_address(ip)},{q(n)}\n" for ip, n in rows]
    if part and not os.path.exists(tmp): raise ValueError("elenco non valido")
    with open(os.open(tmp, os.O_WRONLY | os.O_CREAT | (os.O_APPEND if part else os.O_TRUNC), 0o600), "a", encoding="utf-8") as f:
        if not part: f.write("ip,threat\n")
        f.writelines(lines)
    if last:
        with open(tmp, encoding="utf-8") as f: text = f.read()
        os.makedirs(os.path.dirname(threats_file()), mode=0o750, exist_ok=True)
        save(threats_file(), text, 0o640)
        sh("chown", "-R", "splunk:splunk", os.path.dirname(threats_file()))
        os.unlink(tmp)
    return {"ok": True}


def status():
    mem = sh("systemctl", "show", "-p", "MemoryCurrent", "--value", UNIT).stdout.strip()
    try:
        with open(SPLUNK + "/etc/splunk.version") as f: version = re.search(r"^VERSION=([\w.]+)", f.read(), re.M)[1][:20]
    except (OSError, TypeError): version = ""
    on = running()
    kind, until = licence() if on else ("", None)
    d = shutil.disk_usage("/")
    return {"proto": PROTO, "on": on, "busy": work.locked(), "version": version, "days": days(), "size": size(), "memory": int(mem) // 1_000_000 if mem.isdigit() else 0, "disk": round(100 * d.used / d.total), "licence": kind, "until": until, "feed": 4, "rules": hashlib.sha256(read_rules().encode()).hexdigest()[:16]}


def restart(wipe=False):
    """Splunk ci mette minuti a ripartire: si risponde subito, e il lavoro continua dietro."""
    if not work.acquire(blocking=False): raise ValueError("Splunk si sta già riavviando: riprova tra un paio di minuti")
    def go():
        try:
            if wipe:
                sh("systemctl", "stop", UNIT)
                r = sh("runuser", "-u", "splunk", "--", SPLUNK + "/bin/splunk", "clean", "eventdata", "-index", INDEX, "-f")
                if r.returncode: print("cancellazione non riuscita:", (r.stderr or r.stdout).strip()[-200:], flush=True)
            sh("systemctl", "restart", UNIT)
        except (OSError, subprocess.SubprocessError) as e: print("riavvio non riuscito:", e, flush=True)
        finally: work.release()
    threading.Thread(target=go, daemon=True).start()
    return {"ok": True}


def keep(n):
    if n not in DAYS: raise ValueError("durata non valida")
    if work.locked(): raise ValueError("Splunk si sta già riavviando: riprova tra un paio di minuti")
    save(HERE + "/days", f"{n}\n")
    app()
    return restart()


# --- cio' che EzyOpn aggiunge a Splunk

def save(path, text, mode=0o600):
    with open(os.open(path + ".nuovo", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode), "w") as f: f.write(text)
    os.chmod(path + ".nuovo", mode)
    os.replace(path + ".nuovo", path)


def app():
    """Un'app di Splunk tutta di EzyOpn: indice, ricezione, utenza che legge soltanto, cruscotto."""
    if not re.fullmatch(r"[0-9a-f-]{36}", read("hec")): save(HERE + "/hec", str(uuid.uuid4()))
    root = f"{SPLUNK}/etc/apps/ezyopn"
    files = {
        "default/app.conf": "[install]\nis_configured = 1\n\n[ui]\nis_visible = 1\nlabel = EzyOpn\n\n[launcher]\nauthor = EzyOpn\ndescription = Firewall blocks, alarms and changes of your home network\nversion = 1.4.0\n",
        # un secchio al giorno, altrimenti Splunk cancella solo a blocchi di mesi; i registri interni di Splunk restano piccoli
        "default/indexes.conf": f"[{INDEX}]\nhomePath = $SPLUNK_DB/{INDEX}/db\ncoldPath = $SPLUNK_DB/{INDEX}/colddb\nthawedPath = $SPLUNK_DB/{INDEX}/thaweddb\nmaxHotSpanSecs = 86400\nfrozenTimePeriodInSecs = {days() * 86400}\nmaxTotalDataSizeMB = 10240\n\n"
                                + "".join(f"[{i}]\nfrozenTimePeriodInSecs = {7 * 86400}\nmaxTotalDataSizeMB = 2048\n\n" for i in ("_internal", "_introspection", "_metrics")),
        "default/inputs.conf": f"[http]\ndisabled = 0\nport = {HEC[1]}\nenableSSL = 1\n\n[http://ezyopn]\ndisabled = 0\ntoken = {read('hec')}\nindex = {INDEX}\nindexes = {INDEX}\nsourcetype = ezyopn:event\n",
        "default/props.conf": PROPS,
        "default/transforms.conf": "[ezyopn_rules]\nfilename = ezyopn_rules.csv\n\n[ezyopn_threats]\nfilename = ezyopn_threats.csv\n",
        "default/macros.conf": "[ezyopn_expected]\ndefinition = (src_host=\"\")\n",
        "default/eventtypes.conf": "".join(f"[{k}]\nsearch = index={INDEX} {v}\n\n" for k, (v, _) in TYPES.items()),
        "default/tags.conf": "".join(f"[eventtype={k}]\n" + "".join(f"{t} = enabled\n" for t in v) + "\n" for k, (_, v) in TYPES.items()),
        "default/savedsearches.conf": searches(),
        "default/alert_actions.conf": "[ezyopn]\nis_custom = 1\nlabel = Phone (EzyOpn)\ndescription = Sends the alert to your phone through EzyOpn\npayload_format = json\npython.version = python3\nparam.message =\n",
        "default/data/ui/alerts/ezyopn.html": FORM,
        "README/alert_actions.conf.spec": "[ezyopn]\nparam.message = <string>\n",
        "README/savedsearches.conf.spec": "action.ezyopn = [0|1]\naction.ezyopn.param.message = <string>\n",
        "bin/ezyopn.py": RING,
        "default/fields.conf": "[kind]\nINDEXED = true\n\n[mac]\nINDEXED = true\n",
        "default/authorize.conf": f"[role_ezyopn_reader]\nsearch = enabled\nrest_properties_get = enabled\nsrchIndexesAllowed = {INDEX}\nsrchIndexesDefault = {INDEX}\nsrchJobsQuota = 6\nsrchDiskQuota = 200\n"
                                  + (f"\n[role_ezyopn_claude]\nsearch = enabled\nrest_properties_get = enabled\nmcp_tool_execute = enabled\nsrchIndexesAllowed = {INDEX}\nsrchIndexesDefault = {INDEX}\nsrchJobsQuota = 4\nsrchDiskQuota = 200\n" if read("claude") else ""),
        "default/web.conf": "[settings]\nenableSplunkWebSSL = 1\n",
        "default/data/ui/nav/default.xml": '<nav search_view="search">\n  <view name="ezyopn" default="true"/>\n  <view name="ezyopn_map"/>\n  <view name="ezyopn_attacker"/>\n  <view name="ezyopn_device"/>\n  <view name="ezyopn_trap"/>\n  <view name="ezyopn_news"/>\n  <view name="ezyopn_misp"/>\n  <view name="ezyopn_console"/>\n  <view name="search"/>\n  <view name="reports"/>\n  <view name="alerts"/>\n  <view name="dashboards"/>\n</nav>\n',
        **{f"default/data/ui/views/{k}.xml": v for k, v in boards().items()},
        "metadata/default.meta": "[]\naccess = read : [ * ], write : [ admin ]\nexport = system\n"}
    for name, text in files.items():
        os.makedirs(os.path.dirname(f"{root}/{name}"), mode=0o750, exist_ok=True)
        save(f"{root}/{name}", text, 0o640)
    if not os.path.exists(rules_file()): rules([])
    if not os.path.exists(threats_file()): threats(0, True, [])
    sh("chown", "-R", "splunk:splunk", root)


# I nomi standard di Splunk (CIM) accanto a quelli degli eventi: valgono anche per cio' che e' gia' raccolto
ALIAS = {"src": "source.ip", "src_port": "source.port", "src_mac": "source.mac", "src_host": "source.domain", "dest": "destination.ip", "dest_port": "destination.port", "dest_mac": "destination.mac", "dest_host": "destination.domain",
         "transport": "network.transport", "rule_id": "rule.id", "dvc": "observer.name", "verdict": "trap.verdict", "visit": "trap.visit", "ja4": "trap.ja4", "hassh": "trap.hassh", "user": "user.name", "via": "labels.via", "path": "url.path"}
EVALS = {"action": """case('event.action'="block" OR 'event.action'="reject","blocked",'event.action'="pass","allowed",'event.action'="login","success",'event.action'="login_failed","failure",true(),'event.action')""", "vendor_product": '"Deciso OPNsense"',
         "src_zone": """case(isnotnull('source.mac'),"home",match('source.ip',"^(10\\.|192\\.168\\.|172\\.(1[6-9]|2[0-9]|3[01])\\.|169\\.254\\.|f[cd]|fe80:)"),"home",isnotnull('source.ip'),"internet")"""}
PROPS = "[ezyopn:event]\nKV_MODE = json\nSHOULD_LINEMERGE = false\nTRUNCATE = 100000\n" + "".join(f"FIELDALIAS-{k} = {v} AS {k}\n" for k, v in ALIAS.items()) + "".join(f"EVAL-{k} = {v}\n" for k, v in EVALS.items()) + "LOOKUP-rule = ezyopn_rules rule_id OUTPUT rule_name\n"
TYPES = {"ezyopn_firewall": ("(kind=blocks OR kind=passes)", ("network", "communicate")), "ezyopn_alarm": ("kind=alarms", ("alert",)), "ezyopn_trap": ("kind=trap", ("ids", "attack")), "ezyopn_change": ("(kind=changes OR (kind=console action=config_change))", ("change",)), "ezyopn_login": ("kind=console (action=success OR action=failure)", ("authentication",))}
OUT = f"index={INDEX} kind=blocks src_zone=internet"

# Porte in crescita: gli indirizzi diversi di oggi contro la media dei giorni prima. Contatti regolari: i tentativi ravvicinati contano per uno, poi si guarda quanto e' costante l'attesa
RISE = f"{OUT} | eval d=floor((now()-_time)/86400) | stats dc(src) as n by dest_port d | eventstats max(d) as days | stats sum(eval(if(d=0,n,0))) as today, sum(eval(if(d>0,n,0))) as before, max(days) as days by dest_port | where days>=2 | eval usual=round(before/days,1) | where today>=8 AND today>=2*usual+3 | sort - today | table dest_port today usual"
CLOCK = "| sort 0 src_host dest dest_port _time | streamstats current=f last(_time) as prev by src_host dest dest_port | where isnull(prev) OR _time-prev>30 | streamstats current=f last(_time) as start by src_host dest dest_port | eval gap=_time-start | stats count(gap) as times, avg(gap) as every, stdev(gap) as spread, median(gap) as middle, latest(rule_name) as rule by src_host dest dest_port" \
        " | where times>=12 AND spread/every<=0.35 | eval minutes=round(middle/60,1), regular=round(100*(1-spread/every)).\"%\" | sort - regular, - times | table src_host dest dest_port minutes times regular rule"
PATH = f"index={INDEX} (kind=blocks OR kind=trap) src_zone=internet | stats min(eval(if(kind=\"blocks\",_time,null()))) as scanned, min(eval(if(kind=\"trap\",_time,null()))) as entered, dc(dest_port) as ports, dc(visit) as visits, values(verdict) as verdict by src | where scanned<entered AND ports>=3" \
       " | eval hours=round((entered-scanned)/3600,1) | sort - ports | head 50 | iplocation src | table src Country ports scanned entered hours visits verdict | convert ctime(scanned) ctime(entered)"
# Indirizzi segnalati da MISP: chi di casa ne cerca uno, e chi da fuori bussa ed e' gia' noto
SEEN = f'index={INDEX} (kind=blocks OR kind=passes) src_zone=home | eval src_host=coalesce(src_host,src) | stats count, max(_time) as last, values(action) as action by src_host src dest dest_port | lookup ezyopn_threats ip AS dest OUTPUT threat | where isnotnull(threat) | sort - last'
NOTED = f"index={INDEX} (kind=blocks OR kind=trap) src_zone=internet | stats count, dc(dest_port) as ports, sum(eval(if(kind=\"trap\",1,0))) as trap, max(_time) as last by src | lookup ezyopn_threats ip AS src OUTPUT threat | where isnotnull(threat)"
PERIOD = {"src_host,dest_port,dest": "24h", "net": "7d", "src_host,dest": "7d", "user": "1h"}  # quanto tace un avviso dopo essere scattato; gli altri un giorno

# (nome, a cosa serve, ricerca, periodo, ogni quanto, da ripetere per). Gli avvisi nascono spenti: li accende la persona
ALERTS = (
    ("Port scan", "One outside address tries 100 or more ports in an hour", f"{OUT} | stats dc(dest_port) as ports, count by src | where ports>=100 | iplocation src | table src Country ports count | sort - ports", "-1h", "7 * * * *", "src"),
    ("Shared scan", "In a day, five or more neighbouring addresses split 100 or more ports among them. Once a week for each network", f'{OUT} | rex field=src "^(?<net>\\d+\\.\\d+\\.\\d+)\\." | stats dc(src) as addresses, dc(dest_port) as ports, count by net | where addresses>=5 AND ports>=100 | sort - ports', "-24h", "13 6 * * *", "net"),
    ("Device out of its average", "In the last hour a device was blocked much more than usual, compared with its week", f"index={INDEX} kind=blocks src_host=* | bin _time span=1h | stats count by _time src_host | eventstats avg(count) as average, stdev(count) as deviation by src_host | where _time>=relative_time(now(),\"-1h@h\") AND _time<relative_time(now(),\"@h\") AND count>average+3*deviation AND count>20 | eval average=round(average) | table src_host count average", "-7d@h", "19 * * * *", "src_host"),
    ("Sudden peak", "Blocks in the last hour far above the week", f"| tstats count where index={INDEX} kind=blocks by _time span=1h | eventstats avg(count) as average, stdev(count) as deviation | where _time>=relative_time(now(),\"-1h@h\") AND _time<relative_time(now(),\"@h\") AND count>average+4*deviation AND count>500 | eval average=round(average) | table _time count average", "-7d@h", "23 * * * *", ""),
    ("Trap: AI agent or someone inside", "An AI agent reached the trap, or a device at home touched it", f"index={INDEX} kind=trap (verdict=ai OR trap.inside=true) | dedup visit | table _time src src_host verdict trap.attempts", "-70m", "*/30 * * * *", "src"),
    ("Ports on the rise", "Many more outside addresses than usual try the same port: often the first sign of a new attack going around", RISE, "-8d", "37 */6 * * *", "dest_port"),
    ("Regular contacts", "A device tries the same address at regular intervals, as malware does. Harmless ones go in the macro ezyopn_expected", f"index={INDEX} kind=blocks src_host=* NOT `ezyopn_expected` {CLOCK}", "-24h", "41 */6 * * *", "src_host,dest"),
    ("OPNsense changed outside EzyOpn", "Someone changed the configuration of OPNsense by hand", f"index={INDEX} kind=console action=config_change src=* | stats count, values(path) as pages by user src src_host | table user src src_host count pages", "-16m", "*/15 * * * *", "user"),
    ("Reported address", "A device at home looks for an address reported by MISP", f"{SEEN} | table src_host src dest dest_port threat count", "-70m", "19 * * * *", "src_host,dest_port,dest"),
    ("No events", "Nothing has arrived for half an hour: EzyOpn, OPNsense or the plugin may be down", f"| tstats count where index={INDEX} | where count=0", "-30m", "*/30 * * * *", ""))
REPORTS = (
    ("From the scan to the trap", "Who tried several ports first, and then entered the trap", PATH, "-7d"),
    ("Who got into OPNsense", "Logins of the last 30 days, successful and refused", f"index={INDEX} kind=console (action=success OR action=failure) | stats count, min(_time) as first, max(_time) as last by user src src_host via action | sort - last | convert ctime(first) ctime(last)", "-30d"),
    ("Addresses that come back every day", "Outside addresses seen on 5 or more days", f"{OUT} | bin _time span=1d as day | stats dc(day) as days, dc(dest_port) as ports, count by src | where days>=5 | iplocation src | table src Country days ports count | sort - days, - count", "-14d@d"),
    ("Networks that share the work", "Neighbouring addresses that try different ports", f'{OUT} | rex field=src "^(?<net>\\d+\\.\\d+\\.\\d+)\\." | stats dc(src) as addresses, dc(dest_port) as ports, count by net | where addresses>=5 | sort - ports | head 50', "-24h"),
    ("Why it was blocked", "Blocks for each rule of OPNsense", f"index={INDEX} kind=blocks | fillnull value=\"unknown rule\" rule_name | stats count, dc(src) as sources by rule_name | sort - count", "-24h"))


# --- avvisi sul telefono: Splunk esegue questo programma quando un avviso scatta, e l'agente consegna a EzyOpn quello che trova qui
SLIP = re.compile(r"[0-9]{13}-[0-9a-f]{8}\.json")
RING = '''"""Leaves the alert where EzyOpn's plugin picks it up. It sends nothing by itself."""
import json, os, sys, time, uuid
folder = os.path.join(os.environ.get("SPLUNK_HOME", "/opt/splunk"), "var", "ezyopn")
if "--execute" in sys.argv:
    p = json.loads(sys.stdin.read())
    os.makedirs(folder, mode=0o700, exist_ok=True)
    if len(os.listdir(folder)) >= 200: sys.exit("too many alerts are waiting: is EzyOpn running?")
    row = [[k[:60], (" ".join(map(str, v)) if isinstance(v, list) else str(v))[:200]] for k, v in (p.get("result") or {}).items() if not k.startswith("_") and v not in ("", None, [])]
    x = {"ts": time.time(), "name": str(p.get("search_name") or "")[:200], "message": str((p.get("configuration") or {}).get("message") or "")[:300], "row": row[:12]}
    path = os.path.join(folder, "%013d-%s.json" % (time.time() * 1000, uuid.uuid4().hex[:8]))
    with open(path + ".new", "w") as f: json.dump(x, f)
    os.rename(path + ".new", path)
'''
FORM = """<form class="form-horizontal form-complex">
  <div class="control-group">
    <label class="control-label" for="ezyopn_message">Message</label>
    <div class="controls"><input type="text" name="action.ezyopn.param.message" id="ezyopn_message" placeholder="Optional"/>
      <span class="help-block">It arrives on your phone through EzyOpn. Leave it empty to receive the first line of the results, or write your own, such as: $result.src$ tried $result.ports$ ports</span></div>
  </div>
</form>
"""


def fired(done=()):
    """Gli avvisi scattati, dal piu' vecchio. Si cancellano solo quando EzyOpn dice di averli presi. La cartella e' di Splunk: niente collegamenti, niente file grandi."""
    for i in done:
        if not SLIP.fullmatch(str(i)): raise ValueError("elenco non valido")
        with contextlib.suppress(OSError): os.unlink(f"{SPLUNK}/var/ezyopn/{i}")
    out = []
    try: names = sorted(n for n in os.listdir(f"{SPLUNK}/var/ezyopn") if SLIP.fullmatch(n))[:50]
    except OSError: names = []
    for n in names:
        try:
            with open(os.open(f"{SPLUNK}/var/ezyopn/{n}", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), encoding="utf-8") as f: x = json.loads(f.read(20_000))
            out.append({"id": n, "ts": float(x["ts"]), "name": str(x["name"]), "message": str(x["message"]), "row": [[str(k), str(v)] for k, v in x["row"]]})
        except (OSError, ValueError, KeyError, TypeError):
            with contextlib.suppress(OSError): os.unlink(f"{SPLUNK}/var/ezyopn/{n}")
    return {"rows": out}


def searches():
    out = "# Written by EzyOpn. To change one, save it with a new name\n"
    for name, about, spl, start, cron, by in ALERTS:
        out += f"[EzyOpn - {name}]\ndescription = {about}\nsearch = {spl}\ndispatch.earliest_time = {start}\ndispatch.latest_time = now\ncron_schedule = {cron}\nenableSched = 1\ndisabled = 1\ncounttype = number of events\nrelation = greater than\nquantity = 0\nalert.track = 1\nalert.severity = 3\n" \
            + f"alert.suppress = 1\nalert.suppress.period = {PERIOD.get(by, '24h')}\n" + (f"alert.suppress.fields = {by}\nalert.digest_mode = 0\n" if by else "") + ("" if name.startswith("Trap") else "action.ezyopn = 1\n") + "\n"  # la trappola avvisa gia' da se', e prima
    for name, about, spl, start in REPORTS: out += f"[EzyOpn - {name}]\ndescription = {about}\nsearch = {spl}\ndispatch.earliest_time = {start}\ndispatch.latest_time = now\n\n"
    return out


# --- cruscotti
def esc(t): return t.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")


def panel(title, spl, kind="table", go=None, **opt):
    """go: (pagina, campo della pagina, valore): toccando una riga si apre la scheda."""
    link = f'<drilldown><link target="_self">/app/ezyopn/{go[0]}?form.{go[1]}={go[2]}</link></drilldown>' if go else ""
    return f"<panel><title>{esc(title)}</title><{kind}><search><query>{esc(spl)}</query><earliest>$when.earliest$</earliest><latest>$when.latest$</latest></search>" \
        + "".join(f'<option name="{k.replace("__", ".")}">{esc(str(v))}</option>' for k, v in ({"drilldown": "row" if kind == "table" else "all"} if go else {"drilldown": "none"} | opt if kind == "single" else opt).items()) + (("".join(f'<option name="{k.replace("__", ".")}">{esc(str(v))}</option>' for k, v in opt.items())) if go else "") + link + f"</{kind}></panel>\n"


def board(label, about, rows, inputs="", since="-24h@h"):
    return f'<form version="1.1">\n<label>{esc(label)}</label>\n<description>{esc(about)}</description>\n<fieldset submitButton="false">{inputs}<input type="time" token="when"><label>Period</label><default><earliest>{since}</earliest><latest>now</latest></default></input></fieldset>\n' \
        + "".join(f"<row>{''.join(r)}</row>\n" for r in rows) + "</form>\n"


def boards():
    ip, dev = ("ezyopn_attacker", "ip", "$row.src|u$"), ("ezyopn_device", "dev", "$row.src_host|u$")
    bars, stack, mine = {"charting__chart": "bar", "charting__legend__placement": "none"}, {"charting__chart": "column", "charting__chart__stackMode": "stacked"}, f"index={INDEX} kind=blocks src_host=$dev|s$"
    him, trap = f"index={INDEX} src=$ip|s$", f"index={INDEX} kind=trap | dedup visit"
    one = lambda title, spl: panel(title, spl, "single")
    return {
        "ezyopn": board("Home network", "What EzyOpn collects. Touch an address or a device to open its card; the magnifying glass shows how a panel is written.", (
            (one("Blocks", f"| tstats count where index={INDEX} kind=blocks"), one("Outside addresses", f"{OUT} | stats dc(src)"), one("Visits to the trap", f"{trap} | stats count"), one("Alarms", f"| tstats count where index={INDEX} kind=alarms")),
            (panel("Events over time", f"| tstats count where index={INDEX} by _time span=1h kind | timechart span=1h sum(count) by kind", "chart", **stack),),
            (panel("Outside addresses that insist the most", f"{OUT} | stats count, dc(dest_port) as ports, min(_time) as first, max(_time) as last by src | sort - count | head 20 | iplocation src | table src Country count ports first last | convert ctime(first) ctime(last)", go=ip),
             panel("Devices blocked the most", f"index={INDEX} kind=blocks src_host=* | stats count, dc(dest) as destinations by src_host | sort - count | head 20", go=dev)),
            (panel("Why it was blocked", f'index={INDEX} kind=blocks | fillnull value="unknown rule" rule_name | stats count by rule_name | sort - count', "chart", **bars), panel("Ports knocked on from outside", f"{OUT} | top limit=15 showperc=f dest_port", "chart", **bars)),
            (panel("Latest alarms", f"index={INDEX} kind=alarms | table _time message src | sort - _time | head 20"),))),
        "ezyopn_map": board("Attack map", "Where the blocked attempts come from. The country is that of the address: whoever is behind it may be elsewhere.", (
            (panel("Attempts from outside", f"{OUT} | iplocation src | where isnotnull(lat) | geostats latfield=lat longfield=lon count", "map", mapping__type="marker", mapping__map__center="(30,10)", mapping__map__zoom="2", height="520"),),
            (panel("Countries", f'{OUT} | iplocation src | where Country!="" | stats count, dc(src) as addresses, dc(dest_port) as ports by Country | sort - count | head 25'),
             panel("The first eight, over time", f'{OUT} | iplocation src | where Country!="" | timechart limit=8 count by Country', "chart", **stack)))),
        "ezyopn_attacker": board("Card of an attacker", "Everything the log knows about an outside address.", (
            (one("Attempts", f"{him} kind=blocks | stats count"), one("Ports", f"{him} kind=blocks | stats dc(dest_port)"), one("Country", f'{him} | head 1 | iplocation src | eval Country=if(Country="" OR isnull(Country),"unknown",Country) | table Country'), one("Visits to the trap", f"{him} kind=trap | stats dc(visit)")),
            ('<panel><html><a href="https://www.virustotal.com/gui/ip-address/$ip|u$" target="_blank" rel="noreferrer">VirusTotal</a> &#160; <a href="https://www.shodan.io/host/$ip|u$" target="_blank" rel="noreferrer">Shodan</a> &#160; They open outside Splunk, and receive the address.</html></panel>\n',),
            (panel("Over time", f"{him} | timechart count by kind", "chart", **stack),),
            (panel("Ports tried", f"{him} kind=blocks | stats count, min(_time) as first, max(_time) as last by dest_port transport | sort - count | head 50 | convert ctime(first) ctime(last)"),
             panel("Its neighbours, in the same network", f'{OUT} | rex field=src "^(?<net>\\d+\\.\\d+\\.\\d+)\\." | where net=replace($ip|s$,"\\.\\d+\\z","") | stats count, dc(dest_port) as ports by src | sort - count | head 50', go=ip)),
            (panel("In the trap", f'{him} kind=trap | dedup visit | rename "trap.services{{}}" as services, "trap.flaws{{}}" as flaws, "trap.opened{{}}" as opened, trap.attempts as attempts, trap.logins as logins, trap.stage as stage | table _time verdict attempts logins services flaws opened stage ja4 hassh'),)),
            '<input type="text" token="ip" searchWhenChanged="true"><label>Address</label></input>', "-7d@h"),
        "ezyopn_device": board("Card of a device", "What was blocked to a device at home, and why.", (
            (one("Blocks", f"{mine} | stats count"), one("Destinations", f"{mine} | stats dc(dest)"), one("Alarms", f"index={INDEX} kind=alarms src_host=$dev|s$ | stats count")),
            (panel("Over time, by reason", f'{mine} | fillnull value="unknown rule" rule_name | timechart count by rule_name', "chart", **stack),),
            (panel("Where it wanted to go", f'{mine} | fillnull value="unknown rule" rule_name | stats count, max(_time) as last by dest dest_port rule_name | sort - count | head 50 | iplocation dest | table dest Country dest_port rule_name count last | convert ctime(last)'),
             panel("At what time of day", f'{mine} | eval hour=strftime(_time,"%H") | stats count by hour | sort hour', "chart", charting__chart="column", charting__legend__placement="none")),
            (panel("Its alarms", f"index={INDEX} kind=alarms src_host=$dev|s$ | table _time message | sort - _time"),)),
            f'<input type="dropdown" token="dev" searchWhenChanged="true"><label>Device</label><fieldForLabel>src_host</fieldForLabel><fieldForValue>src_host</fieldForValue><search><query>index={INDEX} src_host=* | stats count by src_host | sort src_host</query><earliest>-30d@d</earliest><latest>now</latest></search></input>', "-7d@h"),
        "ezyopn_misp": board("Reported by MISP", "Addresses that your MISP already knows, compared with the log. The ones that come from your own trap are not counted. The list is renewed every hour.", (
            (one("Reported addresses in the list", "| inputlookup ezyopn_threats | stats count"), one("Looked for from home", f"{SEEN} | stats dc(dest)"), one("Knocking from outside", f"{NOTED} | stats count"), one("Of these, in the trap", f"{NOTED} | where trap>0 | stats count")),
            (panel("Devices at home that looked for a reported address", f"{SEEN} | table src_host src dest dest_port action count threat last | convert ctime(last)"),),
            (panel("Already known, from outside", f"{NOTED} | sort - trap, - count | head 50 | iplocation src | table src Country ports count trap threat last | convert ctime(last)", go=ip),),
            (panel("Who reported them", f"{NOTED} | makemv delim=\"; \" threat | mvexpand threat | stats count as addresses, sum(count) as attempts by threat | sort - addresses"),)), since="-7d@d"),
        "ezyopn_news": board("What is new", "What changed compared with the days before, and what repeats itself. It needs a few days of events.", (
            (panel("Ports on the rise: addresses in the last 24 hours, and on a usual day", RISE),),
            (panel("From the scan to the trap", PATH, go=ip),),
            (panel("Devices that try the same address at regular intervals", f"index={INDEX} kind=blocks src_host=* earliest=-24h {CLOCK}", go=dev),)), since="-8d"),
        "ezyopn_console": board("Access to OPNsense", "Who gets into the firewall, and what is changed without EzyOpn.", (
            (one("Logins", f"index={INDEX} kind=console action=success | stats count"), one("Refused", f"index={INDEX} kind=console action=failure | stats count"), one("Changes by hand", f"index={INDEX} kind=console action=config_change src=* | stats count")),
            (panel("Over time", f"index={INDEX} kind=console | timechart count by action", "chart", **stack),),
            (panel("Who gets in, and from where", f"index={INDEX} kind=console (action=success OR action=failure) | stats count, max(_time) as last by user src src_host via action | sort - last | convert ctime(last)"), panel("What is changed", f"index={INDEX} kind=console action=config_change | fillnull value=\"OPNsense itself\" src | stats count, max(_time) as last by user src path | sort - last | head 50 | convert ctime(last)")),
            (panel("Latest events", f"index={INDEX} kind=console | table _time message | sort - _time | head 30"),)), since="-30d@d"),
        "ezyopn_trap": board("Trap", "Who fell into the trap. What the attackers wrote and the passwords they tried stay out of here.", (
            (one("Visits", f"{trap} | stats count"), one("AI agents", f'{trap} | search verdict=ai | stats count'), one("Probable AI agents", f'{trap} | search verdict=maybe | stats count'), one("Logins tried", f"{trap} | stats sum(trap.logins) as n | fillnull n"), one("From inside the home", f'{trap} | search trap.inside=true | stats count')),
            (panel("Visits over time", f"{trap} | timechart count by verdict", "chart", **stack),),
            (panel("Latest visits", f'{trap} | search verdict!=touch | iplocation src | rename "trap.services{{}}" as services, "trap.tools{{}}" as tools, trap.attempts as attempts, trap.logins as logins, trap.stage as stage | table _time src src_host Country verdict tools services attempts logins stage | head 50', go=ip),),
            (panel("Flaws they tried", f'{trap} | rename "trap.flaws{{}}" as cve | mvexpand cve | stats dc(src) as addresses, count as visits by cve | sort - addresses'), panel("Services touched", f'{trap} | rename "trap.services{{}}" as service | mvexpand service | stats dc(src) as addresses by service | sort - addresses', "chart", **bars)),
            (panel("Baits opened and used", f'{trap} | rename "trap.opened{{}}" as bait | mvexpand bait | rename "trap.used{{}}" as used | eval used=if(isnotnull(mvfind(used,"^".bait."\\z")),1,0) | stats count as opened, sum(used) as used by bait | sort - opened'),
             panel("The same tool from several addresses", f'{trap} | eval print=coalesce(ja4,hassh), type=if(isnotnull(ja4),"JA4","HASSH") | where isnotnull(print) | stats dc(src) as addresses, count as visits, values(verdict) as verdicts by type print | where addresses>1 | sort - addresses | head 30'))), since="-7d@h")}


def account(password):
    """L'utenza di EzyOpn legge solo il suo indice. La password di admin serve adesso e non si conserva."""
    me, new = basic("admin", password), secrets.token_urlsafe(32)
    s, data = ask(API, "POST", "/services/authentication/users?output_mode=json", urlencode({"name": USER, "password": new, "roles": "ezyopn_reader"}), me)
    if s in (400, 409): s, data = ask(API, "POST", f"/services/authentication/users/{USER}?output_mode=json", urlencode({"password": new}), me)  # c'era gia'
    if s not in (200, 201): raise ValueError(f"Splunk ha risposto {s}: {why(data)}")
    save(HERE + "/reader", new)


def claude():
    """Il server MCP di Splunk e' una sua app, che installa la persona. Qui si prepara a girare in casa, e nasce un ruolo che legge soltanto gli eventi di EzyOpn."""
    root = f"{SPLUNK}/etc/apps/Splunk_MCP_Server"
    if not os.path.isdir(root): raise ValueError("Prima installa l'app «Splunk MCP Server» in Splunk: Apps, Find More Apps")
    c = configparser.ConfigParser(interpolation=None, strict=False)
    c.optionxform = str
    c.read(f"{root}/local/mcp.conf", encoding="utf-8")
    # l'app richiama Splunk da dentro questo stesso container, dove il certificato e' fatto in casa: non c'e' una rete da cui difendersi
    for part, k, v in (("server", "base_url", f"https://{API[0]}:{API[1]}/"), ("mcp", "ssl_verify", "false")):
        if not c.has_section(part): c.add_section(part)
        if not c.has_option(part, k): c.set(part, k, v)
    os.makedirs(f"{root}/local", mode=0o750, exist_ok=True)
    text = "\n".join(f"[{s}]\n" + "".join(f"{k} = {v}\n" for k, v in c.items(s, raw=True)) for s in c.sections())
    save(f"{root}/local/mcp.conf", text, 0o640)
    sh("chown", "-R", "splunk:splunk", f"{root}/local")
    save(HERE + "/claude", "1\n")
    app()


def claude_user(password):
    """L'utente claude non accede mai con una password: usa solo il token che la persona crea nell'app. Quella di admin serve adesso e non si conserva."""
    me = basic("admin", password)
    def do(path, **b):
        s, data = ask(API, "POST", path + "?output_mode=json", urlencode(b), me)
        return s, why(data) if s not in (200, 201) else ""
    s, e = do("/services/authentication/users", name="claude", password=secrets.token_urlsafe(32), roles="ezyopn_claude")
    if s in (400, 409): s, e = do("/services/authentication/users/claude", roles="ezyopn_claude")  # c'era gia'
    if s not in (200, 201): raise ValueError(f"Splunk ha risposto {s}: {e}")
    s, e = do("/services/admin/token-auth/tokens_auth", disabled="false")
    if s not in (200, 201): raise ValueError(f"I token di Splunk non si accendono ({s}: {e}). Accendili da Settings, Tokens")
    ctx = ssl._create_unverified_context()
    with socket.create_connection(API, 10) as c, ctx.wrap_socket(c) as t: return hashlib.sha256(t.getpeercert(binary_form=True)).hexdigest()


def handler(token):
    class H(BaseHTTPRequestHandler):
        protocol_version, timeout = "HTTP/1.1", 90
        def out(self, code, x):
            b = json.dumps(x, ensure_ascii=False).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(b)))
            self.end_headers()
            self.wfile.write(b)

        def do_POST(self):
            try: n = int(self.headers.get("Content-Length", ""))
            except ValueError: n = -1
            if not hmac.compare_digest(self.headers.get("Authorization", "").encode(), b"Bearer " + token.encode()) or not 0 <= n <= 4_000_000:
                self.close_connection = True
                return self.out(401, {"error": "non autorizzato"})
            try:
                b = json.loads(self.rfile.read(n) or b"{}")
                if self.path == "/status": return self.out(200, status())
                if self.path == "/insert": return self.out(200, insert(b["events"]))
                if self.path == "/search": return self.out(200, search(b))
                if self.path == "/rules": return self.out(200, rules(b["rows"]))
                if self.path == "/threats": return self.out(200, threats(b["part"], b["last"] is True, b["rows"]))
                if self.path == "/fired": return self.out(200, fired(b.get("done") or ()))
                if self.path == "/days": return self.out(200, keep(b["days"]))
                if self.path == "/wipe": return self.out(200, restart(True))
                self.out(404, {"error": "richiesta sconosciuta"})
            except (ValueError, KeyError, TypeError, AttributeError) as e: self.out(422, {"error": str(e)[:200]})
            except (OSError, http.client.HTTPException, subprocess.SubprocessError) as e: self.out(503, {"error": "Splunk si sta riavviando: ci vogliono un paio di minuti" if work.locked() else f"Splunk non risponde ({e})"[:200]})

        def do_GET(self):
            self.close_connection = True
            self.out(404, {"error": "questo è un plugin: si usa dall'app di EzyOpn"})

        def log_message(self, *a): pass
    return H


def server(bind=("0.0.0.0", PORT), folder=None):
    folder = folder or HERE
    with open(folder + "/token") as f: token = f.read().strip()
    if len(token) < 32: sys.exit("token troppo corto")
    ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    ctx.load_cert_chain(folder + "/cert.pem", folder + "/key.pem")
    s = ThreadingHTTPServer(bind, handler(token))
    s.daemon_threads = True
    s.socket = ctx.wrap_socket(s.socket, server_side=True, do_handshake_on_connect=False)
    s.handle_error = lambda *a: None
    return s


if __name__ == "__main__":
    do = sys.argv[1] if len(sys.argv) > 1 else ""
    try:
        if do == "--app": app()
        elif do == "--account": account(sys.stdin.readline().rstrip("\n"))
        elif do == "--claude": claude()
        elif do == "--claude-user": print(claude_user(sys.stdin.readline().rstrip("\n")))
        elif do == "--import": print(copy(sys.stdin))
        else:
            print("plugin pronto", flush=True)
            server().serve_forever()
    except (ValueError, OSError, http.client.HTTPException) as e: sys.exit(str(e))
