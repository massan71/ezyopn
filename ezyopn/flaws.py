"""Le falle del momento, per la trappola: Red Pill dice quali sono le piu' sfruttate, i modelli pubblici di Nuclei dicono come si riconosce chi le prova e che cosa si aspetta di leggere.

Qui non si costruisce nessun attacco: dai modelli si prendono solo i pezzi di indirizzo da riconoscere e le parole da rispondere, trattati come testo.
"""
import json, logging, re, time
from urllib.parse import unquote
from .inventory import clean, plain

log = logging.getLogger("falle")
REDPILL = "https://massan71.github.io/breach-monitor/api/%s.json"
MODEL = "https://raw.githubusercontent.com/projectdiscovery/nuclei-templates/main/http/cves/%s/%s.yaml"  # MIT
CVE, DAY, MOST, TOP = re.compile(r"CVE-(20\d\d)-\d{4,7}"), 86400, 30, 5
BUILT = {"CVE-2026-142748": "on", "CVE-2026-105519": "seen"}  # la trappola le conosce gia': colpiscono proprio IIS
PLAIN = {"/", "/index", "/index.php", "/index.html", "/login", "/login.php", "/login.aspx", "/admin", "/admin/", "/api", "/api/v1", "/graphql", "/robots.txt", "/register", "/upload", "/wp-login.php", "/wp-admin/admin-ajax.php", "/wp-admin/", "/wp-json/", "/api/login", "/user/login", "/xmlrpc.php"}

# indirizzi che esistono ovunque, o che la trappola usa gia' per altro: non dicono quale falla si cerca
COMMON = re.compile(r"/((api|rest|v\d|auth|user|users|account|admin|web|app)/)*(login|logout|version|health\w*|status|connect|register|info|config|settings|auto_login|services?|sign-?in(/email)?|token|session|search|ping|tags|chat|generate|models|mcp|sse|upload|users?)?/?$|/(mcp|sse|v1|backup)\b|/\.(env|git)")


def marks(target):
    """I pezzi fissi di un indirizzo, quelli che ogni tentativo deve contenere. Vuoto se l'indirizzo e' troppo comune."""
    t = re.sub(r"^\{\{\s*(BaseURL|RootURL)\s*\}\}", "", target.strip().strip("\"'"))
    if not t.startswith("/") or not t.isprintable(): return []
    path = t.split("?")[0].split("{{")[0]
    if unquote(path).lower().rstrip("/") in {p.rstrip("/") for p in PLAIN} or COMMON.match(unquote(path).lower()): return []
    out = [unquote(x).lower() for x in re.split(r"\{\{.*?\}\}|§.*?§", t)]
    out = [x for x in out if len(x) >= 5 and x.isprintable()][:5]
    return out if sum(map(len, out)) >= 9 and len(unquote(path)) >= 6 else []


STRING = r"""(?:"((?:[^"\\\\]|\\\\.)*)"|'((?:[^'\\\\]|\\\\.)*)')"""


def wants(m):
    """Che cosa vuole leggere un controllo del modello: (stato, tipo, parole). None se la trappola non puo' accontentarlo."""
    kind, part, items = m["kind"], m["part"], m["items"]
    if m["negative"]: return 0, "", []  # parole che non devono esserci: le nostre risposte sono corte
    if kind == "status": return int(items[0]) if items and items[0].isdigit() else 0, "", []
    if kind == "word":
        if any("{{" in w or "\\" in w for w in items) or not items or "interactsh" in part: return None
        if part in ("header", "all_headers", "content_type"):
            t = next((w for w in items if re.fullmatch(r"(application|text)/[\w.+-]+", w)), "")
            return (0, t, []) if t else None
        return 0, "", items if m["all"] else items[:1]
    if kind == "regex": return (0, "", ["root:x:0:0:root:/root:/bin/bash"]) if any(re.match(r"root:.*0:0", w) for w in items) else None
    if kind != "dsl": return None
    code, ctype, words = 0, "", []
    for e in (x.split("||")[0].strip() for w in items for x in w.split("&&")):
        if x := re.fullmatch(r"status_code(?:_\d+)?\s*==\s*(\d{3})", e): code = int(x[1])
        elif x := re.fullmatch(r"contains(_all|_any)?\((?:tolower\()?(body|header|all_headers|content_type)(?:_\d+)?\)?\s*,\s*(.+)\)", e):
            found = [z for y in re.findall(STRING, x[3]) if (z := "".join(y).strip())]
            if not found or any("\\" in w or "{{" in w for w in found): return None
            if x[1] == "_any": found = found[:1]
            if x[2] == "body": words += found
            elif re.fullmatch(r"(application|text)/[\w.+-]+", found[0]): ctype = found[0]
            else: return None
        else: return None
    return code, ctype, words


def read(text):
    """Un modello di Nuclei, letto riga per riga. Solo il poco che serve, senza interpretare YAML e senza eseguire le sue formule."""
    lines, asks, checks, cur, inside = text.splitlines(), [], [], None, ""
    at = next((i for i, l in enumerate(lines) if re.match(r"(http|requests):\s*$", l)), None)
    if at is None: return None
    for l in lines[at + 1:]:
        if re.match(r"\S", l) and not l.startswith(("#", "-")): break
        s = l.strip()
        if re.match(r"(?:- )?(path|raw|words|status|matchers|extractors|payloads|headers|regex|dsl|binary|attack|variables):", s): inside = s.lstrip("- ").split(":")[0]
        if inside == "matchers": where = "matchers"
        elif inside == "extractors": where = "extractors"
        if inside in ("path", "raw"): where = ""
        if m := re.match(r"- type:\s*(\w+)", s):
            cur = {"kind": m[1], "part": "body", "items": [], "negative": False, "all": False}
            if where == "matchers": checks.append(cur)
        elif cur and (m := re.match(r"part:\s*(\w+)", s)): cur["part"] = m[1]
        elif cur and re.match(r"negative:\s*true", s): cur["negative"] = True
        elif cur and re.match(r"condition:\s*and", s): cur["all"] = True
        elif inside == "path" and (m := re.match(r"-\s*(.+)$", s)): asks.append(m[1])
        elif inside == "raw" and (m := re.match(r"(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(\S+)", s)): asks.append(m[1])
        elif cur and inside == {"word": "words"}.get(cur["kind"], cur["kind"]) and (m := re.match(r"-\s*(.+)$", s)):
            w = m[1]
            if len(w) > 1 and w[0] == w[-1] and w[0] in "\"'": w = w[1:-1].replace("''", "'") if w[0] == "'" else w[1:-1].replace('\\"', '"')
            cur["items"].append(w)
    out = []
    for a in asks:
        if (k := marks(a)) and k not in out: out.append(k)
    if not out: return None
    got = [wants(c) for c in checks]
    words = list(dict.fromkeys(w for g in got if g for w in g[2]))
    sure = bool(words) and None not in got and all(w.isprintable() and len(w) <= 200 for w in words) and len(words) <= 20
    return {"marks": out[:8], "status": next((g[0] for g in got if g and g[0]), 200) if sure else 0, "type": next((g[1] for g in got if g and g[1]), "text/html") if sure else "", "words": words if sure else []}


class Flaws:
    """Una volta al giorno. Se una fonte non risponde, restano le falle di prima."""
    def __init__(self, store, fetch): self.store, self.fetch, self.error = store, fetch, None

    def get(self, name): return json.loads("".join(self.fetch(REDPILL % name)))["data"]

    def list(self):
        rows, seen = [], set()
        hot = [(x, True) for x in self.get("trending")]
        try: hot += [(x, False) for x in sorted(self.get("kev"), key=lambda x: str(x.get("date") or ""), reverse=True)]
        except Exception as e: log.warning("elenco delle falle sfruttate: %s", e)  # basta la classifica
        for x, top in hot:
            c = str(x.get("cve") or x.get("id") or "")
            if not CVE.fullmatch(c) or c in seen or len(rows) >= MOST: continue
            seen.add(c)
            nick = next((clean(n, 40) for n in x.get("nicknames") or [] if n), "")
            rows.append({"cve": c, "name": nick, "what": clean(" ".join(filter(None, (str(x.get("vendor") or ""), str(x.get("product") or "")))) or x.get("title"), 80), "top": top and len(rows) < TOP, "sources": int(x.get("source_count") or 0), "ransom": bool(x.get("kev_ransomware") or x.get("ransomware"))})
        if not rows: raise ValueError("la classifica delle falle è vuota")
        return rows

    def renew(self, force=False):
        s = self.store.meta("trap_flaws") or {}
        if not force and time.time() - max(s.get("ts", 0), s.get("tried", 0) + 3600 - DAY) < DAY: return s
        try:
            rows, old = self.list(), {x["cve"]: x for x in s.get("items") or []}
            for x in rows:
                x["state"], x["lure"] = BUILT.get(x["cve"], "no"), None
                if x["cve"] in BUILT: continue
                try: x["lure"] = read("".join(self.fetch(MODEL % (CVE.fullmatch(x["cve"])[1], x["cve"]))))
                except Exception as e:  # quasi sempre 404: nessuno ha pubblicato come riconoscerla
                    if getattr(e, "code", None) != 404: x["lure"] = (old.get(x["cve"]) or {}).get("lure")
                if x["lure"]: x["state"] = "on" if x["lure"]["words"] else "seen"
            s, self.error = {"ts": time.time(), "items": rows}, None
        except Exception as e:
            self.error = plain(e)[:200]
            log.warning("falle: %s", e)
            s = {**s, "tried": time.time()}
        self.store.set_meta("trap_flaws", s)
        return s

    @staticmethod
    def pack(s): return [{"cve": x["cve"], "name": x["name"] or x["what"], **x["lure"]} for x in s.get("items") or [] if x.get("lure")]
