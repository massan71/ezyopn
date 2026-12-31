#!/usr/bin/env python3
"""Connects Claude to the MCP server of a home Splunk. It goes on the computer where you use Claude; it only needs Python 3.

  python3 splunk-mcp.py --setup https://ADDRESS:8089 FINGERPRINT     asks for the token, tries it, and adds Splunk to Claude

The token stays in ~/.splunk-mcp.json, readable only by you. Splunk's home-made certificate is recognised by its
SHA-256 fingerprint, before the token is sent: the check is never turned off.
"""
import errno, getpass, hashlib, http.client, json, os, shutil, ssl, subprocess, sys, threading, time
from urllib.parse import urlsplit

SAVED = os.environ.get("SPLUNK_MCP_FILE") or os.path.expanduser("~/.splunk-mcp.json")
PATH, KNOWN, EVERY = "/services/mcp", ("2025-11-25", "2025-06-18", "2025-03-26"), float(os.environ.get("SPLUNK_MCP_RETRY", "15"))
IT = (os.environ.get("LC_ALL") or os.environ.get("LANG") or "").lower().startswith("it")
lock, waiting, state = threading.Lock(), threading.Event(), {"session": None, "version": None, "hello": None}


class Refused(Exception): """Trying again is useless: the person has to change something."""


def t(en, it): return it if IT else en


def answers(r, want):
    """The JSON-RPC messages of an answer, plain or as a stream of events. It stops at the one that was asked for."""
    if "text/event-stream" not in (r.getheader("Content-Type") or ""):
        data = r.read(50_000_000)
        x = json.loads(data) if data.strip() else []
        return x if isinstance(x, list) else [x]
    out, lines = [], []
    while True:
        l = r.readline(50_000_000)
        if l.startswith(b"data:"): lines.append(l[5:].strip())
        elif not l.strip() and lines:
            out.append(json.loads(b"\n".join(lines)))
            lines = []
            if want is not None and out[-1].get("id") == want and "method" not in out[-1]: return out
        if not l: return out


def send(c, m):
    """Sends a message and returns the answers. The certificate comes first, the token after."""
    u = urlsplit(c["url"])
    ctx = ssl.create_default_context()
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE  # what counts is the fingerprint, right below
    h = http.client.HTTPSConnection(u.hostname, u.port or 8089, timeout=120, context=ctx)
    try:
        h.connect()
        if hashlib.sha256(h.sock.getpeercert(binary_form=True)).hexdigest() != c["fingerprint"]: raise Refused("the certificate is not the expected one. If you reinstalled Splunk, repeat the setup")
        head = {"Authorization": "Bearer " + c["token"], "Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
        if state["session"]: head["Mcp-Session-Id"] = state["session"]
        if state["version"] and m.get("method") != "initialize": head["MCP-Protocol-Version"] = state["version"]
        h.request("POST", PATH, json.dumps(m).encode(), head)
        r = h.getresponse()
        if r.status in (401, 403): raise Refused(f"Splunk refuses the token ({r.status}). Create a new one in the Splunk MCP Server app, for the user «claude», and repeat the setup")
        if r.status == 404 and state["session"]: state["session"] = None; raise ConnectionError("session ended")
        if r.status == 404: raise Refused("the Splunk MCP Server app is not there or is turned off")
        if r.status >= 400:
            data = r.read(2000).decode("utf-8", "replace").strip()
            try:  # an error of the protocol is an answer like any other
                x = json.loads(data)
                if isinstance(x, dict) and "error" in x and "jsonrpc" in x: return [x]
            except ValueError: pass
            raise OSError(f"Splunk answered {r.status}: {data[:300]}")
        if m.get("method") == "initialize": state["session"] = r.getheader("Mcp-Session-Id")
        out = answers(r, m.get("id"))
        if m.get("method") == "initialize":
            for x in out:
                if x.get("id") == m.get("id") and "result" in x: state["version"] = x["result"].get("protocolVersion")
        return out
    finally: h.close()


def talk(c, m):
    """Like send, but if Splunk restarted and forgot the session it introduces itself again, once."""
    try: return send(c, m)
    except ConnectionError as e:
        if str(e) != "session ended" or not state["hello"] or m.get("method") == "initialize": raise
        send(c, state["hello"])
        send(c, {"jsonrpc": "2.0", "method": "notifications/initialized"})
        return send(c, m)


def say(x):
    with lock:
        sys.stdout.buffer.write(json.dumps(x).encode() + b"\n")
        sys.stdout.flush()


def why(e):
    hint = " On a Mac check System Settings, Privacy & Security, Local Network: Claude must be on." if sys.platform == "darwin" and getattr(e, "errno", None) == errno.EHOSTUNREACH else ""
    return f"Splunk unreachable: {e}.{hint}"


def again(c):
    """Away from home, or while Splunk restarts, it keeps trying; then it tells Claude to read the tools again."""
    while True:
        waiting.wait()
        time.sleep(EVERY)
        try:
            state["session"] = None
            if state["hello"]:
                send(c, state["hello"])
                send(c, {"jsonrpc": "2.0", "method": "notifications/initialized"})
            if not any("result" in x for x in send(c, {"jsonrpc": "2.0", "id": 0, "method": "tools/list"})): continue
        except Exception: continue
        waiting.clear()
        say({"jsonrpc": "2.0", "method": "notifications/tools/list_changed"})


def alone(m, e):
    """The answer when Splunk is not there: enough for Claude not to give up the connection."""
    method, ok = m.get("method"), lambda r: {"jsonrpc": "2.0", "id": m["id"], "result": r}
    if method == "initialize":
        v = (m.get("params") or {}).get("protocolVersion")
        return ok({"protocolVersion": v if v in KNOWN else KNOWN[0], "capabilities": {"tools": {"listChanged": True}}, "serverInfo": {"name": "splunk", "version": "0"}})
    if method == "ping": return ok({})
    if method == "tools/list": return ok({"tools": []})
    if method == "tools/call": return ok({"content": [{"type": "text", "text": why(e)}], "isError": True})
    return {"jsonrpc": "2.0", "id": m["id"], "error": {"code": -32000, "message": why(e)}}


def bridge(c):
    threading.Thread(target=again, args=(c,), daemon=True).start()
    for line in sys.stdin.buffer:
        try: m = json.loads(line)
        except ValueError: continue
        if not isinstance(m, dict): continue
        if m.get("method") == "initialize": state["hello"], state["session"] = m, None
        try:
            for x in talk(c, m):
                if m.get("method") == "initialize" and "result" in x: x["result"].setdefault("capabilities", {}).setdefault("tools", {})["listChanged"] = True
                if "id" in m or "method" in x: say(x)
        except Exception as e:
            if not isinstance(e, Refused): waiting.set()
            if "id" in m: say(alone(m, e))


# --- setup
def config():
    if sys.platform == "darwin": return os.path.expanduser("~/Library/Application Support/Claude/claude_desktop_config.json")
    if os.name == "nt": return os.path.join(os.environ.get("APPDATA", ""), "Claude", "claude_desktop_config.json")
    return os.path.expanduser("~/.config/Claude/claude_desktop_config.json")


def private(path, text):
    """Written aside and then swapped: never half a file, never readable by others."""
    tmp = path + ".new"
    with open(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w", encoding="utf-8") as f: f.write(text)
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)


def clipboard():
    for a in (["pbpaste"], ["wl-paste", "-n"], ["xclip", "-o", "-selection", "clipboard"], ["powershell", "-NoProfile", "-Command", "Get-Clipboard -Raw"]):
        if shutil.which(a[0]):
            try: return subprocess.run(a, capture_output=True, timeout=15).stdout.decode("utf-8", "replace")
            except (OSError, subprocess.SubprocessError): pass
    return ""


def secret(q):
    """A line without showing it. Terminals cut lines at 1024 characters on a Mac, and Splunk's tokens are longer: so it reads one character at a time."""
    try:
        import termios
        fd = os.open("/dev/tty", os.O_RDWR | os.O_NOCTTY)
    except (ImportError, OSError): return getpass.getpass(q)
    old, out = termios.tcgetattr(fd), b""
    new = termios.tcgetattr(fd)
    new[3] &= ~(termios.ICANON | termios.ECHO)
    new[6][termios.VMIN], new[6][termios.VTIME] = 1, 0
    try:
        os.write(fd, q.encode())
        termios.tcsetattr(fd, termios.TCSAFLUSH, new)
        while True:
            b = os.read(fd, 4096)
            if not b or b"\x04" in b: break
            out += b
            if b.endswith((b"\n", b"\r")): break
    finally:
        termios.tcsetattr(fd, termios.TCSADRAIN, old)
        os.write(fd, b"\n")
        os.close(fd)
    return out.replace(b"\x1b[200~", b"").replace(b"\x1b[201~", b"").decode("utf-8", "replace")


def clean(token): return "".join(token.split()).strip("\"'").removeprefix("Authorization:").removeprefix("Bearer")


def setup(url, fingerprint, target=None):
    u, fp = urlsplit(url), fingerprint.replace(":", "").lower()
    if u.scheme != "https" or not u.hostname or len(fp) != 64 or set(fp) - set("0123456789abcdef"): sys.exit(t("Copy the whole command that Proxmox printed: address and fingerprint.", "Copia per intero il comando stampato da Proxmox: indirizzo e impronta."))
    token = clean(secret(t("Copy the token in Splunk, then come back here and just press Enter: I read it from the clipboard. ", "Copia il token in Splunk, poi torna qui e premi solo Invio: lo leggo dagli appunti. "))) or clean(clipboard())
    if len(token) < 40 or not token.isascii() or not token.isprintable() or "://" in token: sys.exit(t(f"What was copied does not look like a token ({len(token)} characters). Copy only the token and try again: nothing changed.", f"Ciò che hai copiato non sembra un token ({len(token)} caratteri). Copia solo il token e riprova: non è cambiato niente."))
    print(t(f"Token read: {len(token)} characters. Trying it...", f"Token letto: {len(token)} caratteri. Lo provo..."))
    c = {"url": f"https://{u.netloc}", "fingerprint": fp, "token": token}
    hello = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "splunk-mcp-setup", "version": "1"}}}
    try:
        if err := next((x["error"] for x in send(c, hello) if "error" in x), None): raise OSError(err.get("message"))
        send(c, {"jsonrpc": "2.0", "method": "notifications/initialized"})
        tools = [y["name"] for x in send(c, {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}) for y in (x.get("result") or {}).get("tools", [])]
    except Exception as e: sys.exit(t("It does not work, nothing changed: ", "Non funziona, non è cambiato niente: ") + str(e))
    print(t(f"Splunk answers, with {len(tools)} tools.", f"Splunk risponde, con {len(tools)} strumenti."))
    private(SAVED, json.dumps(c, indent=1) + "\n")
    entry, target = {"command": sys.executable, "args": [os.path.abspath(__file__)]}, target or config()
    try:
        try:
            with open(target, encoding="utf-8") as f: old = json.load(f)
        except FileNotFoundError: old = {}
        if not isinstance(old, dict) or not isinstance(old.setdefault("mcpServers", {}), dict): raise ValueError("unexpected content")
        if not os.path.isdir(os.path.dirname(target)): raise ValueError(t("Claude's folder was not found", "non trovo la cartella di Claude"))
        if os.path.exists(target): shutil.copy2(target, target + ".before-splunk")
        old["mcpServers"]["splunk"] = entry
        private(target, json.dumps(old, indent=2, ensure_ascii=False) + "\n")
    except (OSError, ValueError) as e:
        sys.exit(t(f"Claude's settings were not changed ({e}). Add this by hand inside «mcpServers»:", f"Le impostazioni di Claude non sono state cambiate ({e}). Aggiungi a mano dentro «mcpServers»:") + '\n"splunk": ' + json.dumps(entry, indent=2))
    print(t("Added to Claude. Quit Claude completely and open it again.", "Aggiunto a Claude. Chiudi del tutto Claude e riaprilo."))


def main():
    if sys.argv[1:2] == ["--setup"] and len(sys.argv) == 4: return setup(*sys.argv[2:])
    if len(sys.argv) > 1: sys.exit(__doc__)
    try:
        with open(SAVED, encoding="utf-8") as f: c = json.load(f)
        c["url"], c["fingerprint"], c["token"]
    except (OSError, ValueError, KeyError): sys.exit("Not set up yet: python3 splunk-mcp.py --setup https://ADDRESS:8089 FINGERPRINT")
    bridge(c)


if __name__ == "__main__": main()
