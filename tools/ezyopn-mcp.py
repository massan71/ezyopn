#!/usr/bin/env python3
"""Collega Claude a EzyOpn. Va sul computer dove usi Claude; serve solo Python 3.

Legge i messaggi MCP da standard input e li inoltra a EzyOpn. Riconosce il certificato
autofirmato dalla sua impronta SHA-256, prima di inviare il token.

Se EzyOpn non risponde, per esempio quando sei fuori casa, il ponte resta acceso e si ricollega da solo.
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
        if PRINT and (not tls or hashlib.sha256(c.sock.getpeercert(binary_form=True)).hexdigest() != PRINT): raise OSError("il certificato di EzyOpn non è quello atteso")
        h = {"Authorization": "Bearer " + TOKEN, "Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
        p = m.get("params") if isinstance(m.get("params"), dict) else {}
        if v := (p.get("_meta") or {}).get("io.modelcontextprotocol/protocolVersion"):
            h |= {"MCP-Protocol-Version": str(v), "Mcp-Method": str(m.get("method"))}
            if n := p.get("name"): h["Mcp-Name"] = n if n.isascii() and n.isprintable() and n == n.strip() else "=?base64?" + base64.b64encode(n.encode()).decode() + "?="
        c.request("POST", "/mcp", json.dumps(m).encode(), h)
        r = c.getresponse()
        data = r.read()
        if r.status == 401: raise OSError("EzyOpn rifiuta il token")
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
    hint = " Sul Mac controlla Impostazioni di Sistema, Privacy e sicurezza, Rete locale: Claude deve essere acceso." if sys.platform == "darwin" and getattr(e, "errno", None) == errno.EHOSTUNREACH else ""
    return f"EzyOpn non raggiungibile: {e}.{hint}"


def again():
    """Riprova finche' EzyOpn risponde, poi dice a Claude di rileggere gli strumenti."""
    while True:
        waiting.wait()
        time.sleep(EVERY)
        try: found = "result" in json.loads(send({"jsonrpc": "2.0", "id": 0, "method": "tools/list"}))
        except Exception: found = False
        if found:
            waiting.clear()
            say(json.dumps({"jsonrpc": "2.0", "method": "notifications/tools/list_changed"}))


def alone(m, e):
    """La risposta quando EzyOpn non c'e': quanto basta perche' Claude non abbandoni il collegamento."""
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
            if isinstance(e, OSError) and "token" not in str(e) and "certificato" not in str(e) or isinstance(e, http.client.HTTPException):
                waiting.set()
                out = json.dumps(alone(m, e)) if "id" in m else ""
            else: out = json.dumps({"jsonrpc": "2.0", "id": m["id"], "error": {"code": -32000, "message": why(e)}}) if "id" in m else ""
        if out and "id" in m: say(out)


if __name__ == "__main__": main()
