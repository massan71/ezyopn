#!/usr/bin/env python3
"""Collega Claude a EzyOpn. Va sul computer dove usi Claude; serve solo Python 3.

Legge i messaggi MCP da standard input e li inoltra a EzyOpn. Riconosce il certificato
autofirmato dalla sua impronta SHA-256, prima di inviare il token.
"""
import base64, hashlib, http.client, json, os, ssl, sys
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


for line in sys.stdin.buffer:
    if not line.strip(): continue
    m = {}
    try:
        m = json.loads(line)
        out = send(m)
    except Exception as e:
        out = json.dumps({"jsonrpc": "2.0", "id": m.get("id"), "error": {"code": -32000, "message": f"EzyOpn non raggiungibile: {e}"}}) if isinstance(m, dict) and "id" in m else ""
    if out and "id" in m:
        sys.stdout.buffer.write(out.encode() + b"\n")
        sys.stdout.flush()
