#!/usr/bin/env python3
"""Connects Claude to EzyOpn. It goes on the computer where you use Claude; it only needs Python 3.

It reads MCP messages from standard input and forwards them to EzyOpn. It recognises the self-signed
certificate by its SHA-256 fingerprint, before sending the token.

If EzyOpn does not respond, for example when you are away from home, the bridge stays on and reconnects by itself.
"""
import base64, errno, hashlib, http.client, json, os, ssl, sys, threading, time
from urllib.parse import urlsplit

URL, TOKEN = urlsplit(os.environ["EZYOPN_URL"]), os.environ["EZYOPN_TOKEN"]
PRINT = os.environ.get("EZYOPN_FINGERPRINT", "").replace(":", "").lower()


def send(m):
    ctx = ssl.create_default_context()
    if PRINT: ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    tls = URL.scheme == "https"
    c = http.client.HTTPSConnection(URL.hostname, URL.port, timeout=60, context=ctx) if tls else http.client.HTTPConnection(URL.hostname, URL.port, timeout=60)
    try:
        c.connect()
        if PRINT and (not tls or hashlib.sha256(c.sock.getpeercert(binary_form=True)).hexdigest() != PRINT): raise OSError("EzyOpn's certificate is not the expected one")
        h = {"Authorization": "Bearer " + TOKEN, "Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
        p = m.get("params") if isinstance(m.get("params"), dict) else {}
        if v := (p.get("_meta") or {}).get("io.modelcontextprotocol/protocolVersion"):
            h |= {"MCP-Protocol-Version": str(v), "Mcp-Method": str(m.get("method"))}
            if n := p.get("name"): h["Mcp-Name"] = n if n.isascii() and n.isprintable() and n == n.strip() else "=?base64?" + base64.b64encode(n.encode()).decode() + "?="
        c.request("POST", "/mcp", json.dumps(m).encode(), h)
        r = c.getresponse()
        data = r.read()
        if r.status == 401: raise OSError("EzyOpn refuses the token")
        if data: json.loads(data)
        return data.decode()
    finally: c.close()


KNOWN, EVERY = ("2025-11-25", "2025-06-18", "2025-03-26"), float(os.environ.get("EZYOPN_RETRY", "15"))
lock, waiting = threading.Lock(), threading.Event()


def say(text):
    with lock:
        sys.stdout.buffer.write(text.encode() + b"\n")
        sys.stdout.flush()


def why(e):
    hint = " On a Mac check System Settings, Privacy & Security, Local Network: Claude must be on." if sys.platform == "darwin" and getattr(e, "errno", None) == errno.EHOSTUNREACH else ""
    return f"EzyOpn unreachable: {e}.{hint}"


def again():
    """Retries until EzyOpn responds, then tells Claude to read the tools again."""
    while True:
        waiting.wait()
        time.sleep(EVERY)
        try: found = "result" in json.loads(send({"jsonrpc": "2.0", "id": 0, "method": "tools/list"}))
        except Exception: found = False
        if found:
            waiting.clear()
            say(json.dumps({"jsonrpc": "2.0", "method": "notifications/tools/list_changed"}))


def alone(m, e):
    """The answer when EzyOpn is not there: enough for Claude not to give up the connection."""
    method, p = m.get("method"), m.get("params") if isinstance(m.get("params"), dict) else {}
    ok = lambda r: {"jsonrpc": "2.0", "id": m["id"], "result": r}
    if "_meta" not in p or not (p["_meta"] or {}).get("io.modelcontextprotocol/protocolVersion"):
        if method == "initialize":
            v = p.get("protocolVersion")
            return ok({"protocolVersion": v if v in KNOWN else KNOWN[0], "capabilities": {"tools": {"listChanged": True}}, "serverInfo": {"name": "ezyopn", "title": "EzyOpn", "version": "0"}})
        if method == "ping": return ok({})
        if method == "tools/list": return ok({"tools": []})
        if method == "tools/call": return ok({"content": [{"type": "text", "text": why(e)}], "isError": True})
    return {"jsonrpc": "2.0", "id": m["id"], "error": {"code": -32000, "message": why(e)}}


def main():
    threading.Thread(target=again, daemon=True).start()
    for line in sys.stdin.buffer:
        if not line.strip(): continue
        try: m = json.loads(line)
        except ValueError: continue
        if not isinstance(m, dict): continue
        try:
            out = send(m)
            if m.get("method") == "initialize":  # la lista puo' cambiare: se EzyOpn si perde e poi torna, lo si dice
                x = json.loads(out)
                x["result"]["capabilities"]["tools"]["listChanged"] = True
                out = json.dumps(x)
        except Exception as e:
            if isinstance(e, OSError) and "token" not in str(e) and "certificate" not in str(e) or isinstance(e, http.client.HTTPException):
                waiting.set()
                out = json.dumps(alone(m, e)) if "id" in m else ""
            else: out = json.dumps({"jsonrpc": "2.0", "id": m["id"], "error": {"code": -32000, "message": why(e)}}) if "id" in m else ""
        if out and "id" in m: say(out)


if __name__ == "__main__": main()
