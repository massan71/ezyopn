"""The language of everything people read. English by default, Italian as an option.

The code keeps its texts in Italian and web/en.json holds the English for each of them. They are translated at the edge: the app does it in the page (web/lang.js, same rules),
this module does it for notifications, MCP, SIEM, logs and the command line. So logic, database and objects in OPNsense never depend on the language.
"""
import builtins, contextlib, functools, getpass, json, logging, os, re, sqlite3, tomllib

LANGS = ("en", "it")
FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "web", "en.json")
DEFAULT = "en"
current, keep = DEFAULT, set()  # keep: names chosen by people, never translated
EDGE = " .,:;"
MIXED = re.compile(r"(?<![\w'’-])(il|lo|gli|di|del|della|dei|delle|che|non|con|una|sono|dal|dalla|alla|nel|nella|più|questo|questa|anche|ogni|è|cui|chi|ha)(?![\w-])", re.I)
DECIMAL = re.compile(r"(?<![\d.,])(\d+),(\d+)(?= ?(?:[kMGT]?B|%|ms|Mbit|secondi|seconds)\b)")
SEPS = (" · ", "\n", ". ", "; ", ": ", ", ", " (", ")", "«", "»")


@functools.lru_cache(1)
def _book():
    with open(FILE, encoding="utf-8") as f: d = json.load(f)
    d = {**{k.strip(EDGE): v.strip(EDGE) for k, v in d.items() if k[0] in EDGE and "{" in k and sum(map(str.isalpha, k)) > 7}, **d}  # a sentence that continues another is also met alone
    exact, shapes = {k: v for k, v in d.items() if "{" not in k}, []
    for k, v in d.items():
        if "{" not in k: continue
        parts = k.split("{}")
        shapes.append((sum(c.isalpha() for x in parts for c in x), max(parts, key=len), re.compile("".join(("" if not i else r"([a-zà-ù]{0,4}|[ ,.:;(].*?)" if parts[i - 1][-1:].isalpha() else "(.+?)") + re.escape(p) for i, p in enumerate(parts)), re.S), v))
    for k in list(exact):  # a text often meets the rest of its sentence: the same words without the punctuation at the ends
        if (a := k.strip(EDGE)) and a not in exact: exact[a] = exact[k].strip(EDGE)
    shapes.sort(key=lambda x: -x[0])
    return exact, shapes


def _fill(v, got):
    n = iter(range(len(got)))
    def one(m):
        if m[0] == "{}": return got[next(n)]
        return ("" if got[int(m[1])].strip() == "1" else m[2]) if m[2] else got[int(m[1])]
    return re.sub(r"\{(?:(\d+)(?::(\w+))?)?\}", one, v)


@functools.lru_cache(20_000)
def _en(s, deep=0):
    t = s.strip()
    if not re.search(r"[a-zà-ù]{2}|[eoè]\b", t) or deep > 12 or t in keep: return s
    exact, shapes = _book()
    pad = lambda x: s[:len(s) - len(s.lstrip())] + x + s[len(s.rstrip()):]
    if t in exact: return pad(exact[t])
    def shaped(most, least):
        for n, bit, rx, v in shapes:
            if n < least: return None
            if n < most and bit in t and (m := rx.fullmatch(t)) and (n > 3 or re.search(r"\d", t)): return pad(_fill(v, [_en(g, deep + 1) for g in m.groups()]))
        return None
    if r := shaped(10**6, 8): return r
    core = t.strip(EDGE)
    if core != t and (r := _en(core, deep + 1)) != core: return pad(t.replace(core, r, 1))
    words = t.split(" ")
    for i in range(len(words) - 1, 2, -1):  # a whole known sentence at the beginning, then the rest
        a = " ".join(words[:i])
        if (b := a.strip(EDGE)) in exact: return pad(a.replace(b, exact[b], 1) + " " + _en(" ".join(words[i:]), deep + 1))
    for sep in SEPS:
        if sep in t:
            old = t.split(sep)
            new = [_en(x, deep + 1) for x in old]
            if new != old: return pad(sep.join(new))
    if r := shaped(8, 2): return r
    if len(words) > 1:
        for i in range(len(words) - 1, 0, -1):  # the longest known beginning, then the rest
            if (a := " ".join(words[:i])) in exact and a not in keep: return pad(exact[a] + " " + _en(" ".join(words[i:]), deep + 1))
        for i in range(1, len(words)):  # the longest known ending
            if (b := " ".join(words[i:])) in exact and b not in keep: return pad(_en(" ".join(words[:i]), deep + 1) + " " + exact[b])
    return s


@functools.lru_cache(5000)
def _whole(s):
    r = _en(s)
    if r != s and len(MIXED.findall(r)) > 1: return s  # better a text left as it was than half of it translated
    return DECIMAL.sub(r"\1.\2", r)


def tr(s, lang=None): return _whole(s) if isinstance(s, str) and (lang or current) == "en" else s


def use(lang, names=None):
    global current, keep
    if names is not None and set(names) != keep: keep = {n for n in names if n}; _en.cache_clear(); _whole.cache_clear()
    if lang in LANGS: current = lang


def deep(x, skip=()):
    """A whole answer translated, except the fields that hold names."""
    if isinstance(x, dict): return {k: v if k in skip else deep(v, skip) for k, v in x.items()}
    return [deep(v, skip) for v in x] if isinstance(x, (list, tuple)) else tr(x)


def _ask(q): return tr(q).replace("(s/n)", "(y/n)") if current == "en" else q
def say(*a, **k): PRINT(*(tr(x) for x in a), **k)


PRINT, INPUT, GETPASS = print, input, getpass.getpass


def cli(config, want=None):
    """Language of the command line: the one chosen in the app, or the one asked for now, which becomes the app's too."""
    try:
        with open(config, "rb") as f: path = tomllib.load(f).get("database", "/var/lib/ezyopn/ezyopn.db")
        with contextlib.closing(sqlite3.connect(f"file:{path}?mode={'rw' if want in LANGS else 'ro'}", uri=True, timeout=10)) as db:
            if want in LANGS:
                db.execute("INSERT INTO meta(k, v) VALUES('lang', ?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (json.dumps(want),))
                db.commit()
            r = db.execute("SELECT v FROM meta WHERE k='lang'").fetchone()
        use(json.loads(r[0]) if r else os.environ.get("EZYOPN_LANG") or DEFAULT)
    except (OSError, sqlite3.Error, ValueError): use(want or os.environ.get("EZYOPN_LANG"))
    builtins.print, builtins.input, getpass.getpass = say, lambda q="": INPUT(_ask(q)), lambda q="": GETPASS(tr(q))


class Logs(logging.Formatter):
    def format(self, r):
        r = logging.makeLogRecord(r.__dict__)
        r.msg, r.args = tr(r.getMessage()), ()
        return super().format(r)
