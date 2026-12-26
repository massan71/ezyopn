#!/usr/bin/python3
"""Cambia l'indirizzo IP del container, su richiesta dell'app. Lo avvia systemd come root.

Dalla richiesta si legge solo un indirizzo, che deve essere libero e nella stessa rete di quello attuale. Prima si aggiunge
accanto al vecchio; diventa definitivo solo con la conferma. Se poi il gateway non risponde, torna tutto come prima.
"""
import ipaddress, json, os, re, shutil, socket, struct, subprocess, sys, tempfile, time

DIR, STATE, FILE, NIC = "/var/lib/ezyopn", "/run/ezyopn-net/state.json", "/etc/network/interfaces", "eth0"
TRIAL = 300


def say(step, text="", **more):
    os.makedirs(os.path.dirname(STATE), mode=0o755, exist_ok=True)
    with open(STATE + ".tmp", "w") as f: json.dump({"step": step, "text": text, "ts": time.time(), **more}, f)
    os.chmod(STATE + ".tmp", 0o644)
    os.replace(STATE + ".tmp", STATE)
    print(step, text, flush=True)


def sh(*a, wait=60):
    """Esegue un comando. Un servizio che resta acceso (dhclient) non deve tenerci in attesa: l'uscita va in un file."""
    with tempfile.TemporaryFile("w+") as f:
        code = subprocess.run(a, stdin=subprocess.DEVNULL, stdout=f, stderr=subprocess.DEVNULL, timeout=wait).returncode
        f.seek(0)
        return code, f.read()


def take(name):
    """Contenuto di una richiesta, che poi si toglie. La cartella e' dell'app: niente collegamenti simbolici."""
    p = os.path.join(DIR, name)
    try: fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError: return None
    except OSError:
        os.unlink(p)
        return ""
    with os.fdopen(fd, "rb") as f: data = f.read(64)
    os.unlink(p)
    return data.decode("ascii", "replace").strip()


def now():
    """Indirizzo con rete e gateway attuali."""
    a = json.loads(sh("ip", "-j", "-4", "addr", "show", "dev", NIC, "scope", "global")[1] or "[]")
    mine = [i for x in a for i in x.get("addr_info", []) if not i.get("secondary")]
    if not mine: raise ValueError("non trovo l'indirizzo attuale")
    r = json.loads(sh("ip", "-j", "-4", "route", "show", "default")[1] or "[]")
    gw = next((x["gateway"] for x in r if x.get("dev") == NIC and x.get("gateway")), None)
    if not gw: raise ValueError("non trovo il gateway")
    return ipaddress.ip_interface(f"{mine[0]['local']}/{mine[0]['prefixlen']}"), ipaddress.ip_address(gw)


def wanted(text, me, gw):
    try: ip = ipaddress.IPv4Address(text)
    except ValueError: raise ValueError("indirizzo non valido") from None
    net = me.network
    if ip not in net or ip in (net.network_address, net.broadcast_address): raise ValueError(f"deve essere nella rete {net}")
    if ip == gw: raise ValueError("è l'indirizzo del gateway")
    if ip == me.ip: raise ValueError("è già l'indirizzo attuale")
    return ip


def asks(ip, tries=3):
    """Chiede in rete di chi e' un indirizzo (ARP). Vero se qualcuno risponde."""
    with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0806)) as s:
        s.bind((NIC, 0))
        mac = s.getsockname()[4]
        q = b"\xff" * 6 + mac + struct.pack("!HHHBBH", 0x0806, 1, 0x0800, 6, 4, 1) + mac + bytes(4) + bytes(6) + ip.packed
        for _ in range(tries):
            s.send(q)
            end = time.monotonic() + .7
            while (left := end - time.monotonic()) > 0:
                s.settimeout(left)
                try: r = s.recv(1500)
                except TimeoutError: break
                if len(r) >= 42 and r[12:14] == b"\x08\x06" and r[28:32] == ip.packed and r[22:28] != mac: return True
    return False


def rewrite(text, addr, gw):
    """La sezione IPv4 di eth0 con l'indirizzo fisso; il resto del file non cambia."""
    out, inside, done = [], False, False
    for line in text.splitlines():
        w = line.split()
        if w and w[0] in ("iface", "auto", "mapping", "source", "source-directory") or w and w[0].startswith("allow-"):
            inside = w[:3] == ["iface", NIC, "inet"]
            if inside:
                if done: raise ValueError("la configurazione di rete ha più sezioni per eth0")
                done = True
                out += [f"iface {NIC} inet static", f"\taddress {addr}", f"\tgateway {gw}"]
                continue
        if inside and w and w[0] in ("address", "netmask", "gateway", "broadcast", "network"): continue
        out.append(line)
    if not done or "BEGIN PVE" in text: raise ValueError("questa configurazione di rete non è quella di Proxmox: cambia l'indirizzo dalle impostazioni del container")
    return "\n".join(out) + "\n"


def alive(ip, gw):
    for _ in range(8):
        a = json.loads(sh("ip", "-j", "-4", "addr", "show", "dev", NIC)[1] or "[]")
        if any(i.get("local") == str(ip) for x in a for i in x.get("addr_info", [])) and asks(gw, 1): return True
        time.sleep(1)
    return False


def put(path, text):
    with open(path + ".ezyopn", "w") as f:
        f.write(text)
        f.flush()
        os.fsync(f.fileno())
    os.chmod(path + ".ezyopn", 0o644)
    os.replace(path + ".ezyopn", path)


def change(text):
    """Applica una configurazione; il DNS resta quello di adesso, anche se fermando il DHCP verrebbe tolto."""
    with open("/etc/resolv.conf") as f: dns = f.read()
    try: sh("ifdown", "--force", NIC)
    except subprocess.SubprocessError: pass  # si va avanti comunque: l'indirizzo vecchio si toglie qui sotto
    sh("ip", "-4", "addr", "flush", "dev", NIC, "scope", "global")
    put(FILE, text)
    try: sh("ifup", NIC, wait=180)  # il DHCP puo' metterci piu' di un minuto
    except subprocess.SubprocessError: pass  # se la rete non c'e' lo dice il controllo dopo
    with open("/etc/resolv.conf") as f: same = f.read() == dns
    if not same and "nameserver" in dns:
        with open("/etc/resolv.conf", "w") as f: f.write(dns)


def main():
    ask = take("address-request")
    if ask is None: return
    for n in ("address-confirm", "address-cancel"): take(n)
    try:
        say("check", "Controllo che l'indirizzo sia libero", ip=ask[:15] if re.fullmatch(r"[\d.]+", ask) else "")
        if not shutil.which("ifup"): raise ValueError("questo container non usa la rete di Debian: cambia l'indirizzo dalle impostazioni di Proxmox")
        me, gw = now()
        ip = wanted(ask, me, gw)
        with open(FILE) as f: old = f.read()
        new = rewrite(old, f"{ip}/{me.network.prefixlen}", gw)
        if asks(ip): raise ValueError("lo sta già usando un altro dispositivo")
        if sh("ip", "addr", "add", f"{ip}/{me.network.prefixlen}", "dev", NIC)[0]: raise ValueError("il container non accetta l'indirizzo")
    except (ValueError, OSError, KeyError, subprocess.SubprocessError) as e: return say("failed", f"Niente è cambiato: {e}")
    say("trial", "In prova", ip=str(ip), old=str(me.ip), until=time.time() + TRIAL)
    end, ok = time.monotonic() + TRIAL, False
    while time.monotonic() < end and not ok:
        if take("address-cancel") is not None: break
        ok = take("address-confirm") is not None
        if not ok: time.sleep(1)
    if not ok:
        sh("ip", "addr", "del", f"{ip}/{me.network.prefixlen}", "dev", NIC)
        return say("failed", f"Indirizzo non confermato: resta {me.ip}")
    say("apply", "Rendo definitivo il nuovo indirizzo", ip=str(ip), old=str(me.ip))
    mark = os.path.join(os.path.dirname(FILE), ".pve-ignore." + os.path.basename(FILE))  # Proxmox non riscrive il file a ogni avvio
    had = os.path.exists(mark)
    try:
        change(new)
        if not alive(ip, gw): raise RuntimeError("il gateway non risponde dal nuovo indirizzo")
        open(mark, "a").close()
        say("done", "Indirizzo cambiato", ip=str(ip), old=str(me.ip))
    except Exception as e:
        change(old)
        if not had and os.path.exists(mark): os.unlink(mark)
        say("failed", f"È tornato l'indirizzo di prima: {e}")


if __name__ == "__main__":
    if os.geteuid(): sys.exit("Serve root")
    main()
