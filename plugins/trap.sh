#!/usr/bin/env bash
# Plugin facoltativo di EzyOpn: la trappola. Un finto Windows Server con IIS che nessuno in casa ha motivo di toccare: chi ci prova si scopre da solo.
# Riconosce anche gli agenti AI. Si puo' aprire verso Internet, dall'app: per questo sta in un recinto messo QUI, sul nodo Proxmox.
# Anche se qualcuno la conquistasse, dal container non potrebbe aprire nessun collegamento, ne' verso la casa ne' verso fuori.
#   installa:  bash -c "$(curl -fsSL https://raw.githubusercontent.com/massan71/ezyopn/main/plugins/trap.sh)"
#   aggiorna:  aggiungi  -- update
#   toglie:    aggiungi  -- remove
set -euo pipefail

REPO=massan71/ezyopn CONF=/etc/ezyopn-trap.conf WALL=/etc/ezyopn-trap.nft UNIT=ezyopn-trap-wall
trap 'echo "Interrotto alla riga $LINENO: $BASH_COMMAND" >&2' ERR
die() { echo "Errore: $*" >&2; exit 1; }
ask() { local v; read -rp "$1 [$2]: " v; echo "${v:-$2}"; }
yes() { local v; read -rp "$1 (s/n): " v; [[ "${v,,}" =~ ^(s|si|sì|y)$ ]]; }
ezy() { pct exec "$EZY" -- /usr/local/sbin/ezyopn "$@"; }
mine() { [[ "$(pct config "$CT" 2>/dev/null | sed -n 's/^tags: //p')" == *ezyopn-trap* ]]; } # l'ID potrebbe essere stato riusato

[ "$(id -u)" = 0 ] || die "serve root"
command -v pct >/dev/null && command -v qm >/dev/null || die "esegui questo comando nella shell del nodo Proxmox"
[ -t 0 ] || die "serve un terminale interattivo"

EZY=
while read -r id; do
  if pct exec "$id" -- test -d /opt/ezyopn 2>/dev/null </dev/null; then EZY=$id; break; fi
done < <(pct list | awk 'NR>1 && $2=="running" {print $1}')

fetch() { # un file della release pubblicata, scaricato dal nodo: il container non esce mai
  if [ -r "plugins/$1" ]; then cat "plugins/$1"; else curl -fsSL "https://raw.githubusercontent.com/$REPO/$TAGV/plugins/$1"; fi
}
pieces() { # la trappola e il suo guardiano, nel container $CT
  TAGV=$(curl -fsSL -o /dev/null -w '%{url_effective}' "https://github.com/$REPO/releases/latest"); TAGV=${TAGV##*/}
  [[ "$TAGV" =~ ^v[0-9]+(\.[0-9]+)+$ ]] || die "nessuna release trovata su GitHub"
  for f in trap.py trap-agent.py; do
    fetch "$f" | pct exec "$CT" -- sh -c "cat > /tmp/$f && python3 -c 'compile(open(\"/tmp/$f\").read(), \"$f\", \"exec\")' && install -m 0644 /tmp/$f /usr/local/lib/ezyopn-plugin/$f && rm /tmp/$f"
  done
  pct exec "$CT" -- sh -c 'systemctl daemon-reload && systemctl enable ezyopn-trap ezyopn-plugin >/dev/null 2>&1 && systemctl restart ezyopn-trap ezyopn-plugin'
}
wall() { # il recinto: dal container escono solo risposte. Vale sul nodo, quindi da dentro non si puo' togliere
  local mac=$1 boss=$2
  cat > "$WALL" <<W
# Creato da EzyOpn. Dal finto server (container $CT) passano solo le risposte a chi lo contatta, ARP e la richiesta di indirizzo.
table bridge ezyopn_trap
delete table bridge ezyopn_trap
table bridge ezyopn_trap {
  chain out {
    type filter hook prerouting priority -300; policy accept;
    iifname "veth${CT}i0" jump wall
  }
  chain wall {
    ether saddr != $mac drop
    ether type arp accept
    ether type ip udp sport 68 udp dport 67 accept
    ether type ip tcp flags & (syn | ack) == syn drop
    ether type ip ip protocol tcp accept
    drop
  }
  chain in {
    type filter hook postrouting priority 300; policy accept;
    oifname "veth${CT}i0" ether type ip tcp dport 3003 ether saddr != $boss drop
  }
}
W
  cat > "/etc/systemd/system/$UNIT.service" <<W
[Unit]
Description=Recinto della trappola di EzyOpn
Before=pve-guests.service
After=network-pre.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/sbin/nft -f $WALL
ExecStop=/usr/sbin/nft delete table bridge ezyopn_trap

[Install]
WantedBy=multi-user.target
W
  nft -c -f "$WALL" || die "questo nodo non accetta il recinto: senza, la trappola non si installa"
  systemctl daemon-reload; systemctl enable "$UNIT" >/dev/null 2>&1; systemctl restart "$UNIT"
}
closed() { # prova vera, da dentro: nessun collegamento deve uscire
  pct exec "$CT" -- python3 - "$FW" <<'P'
import socket, sys
for host, port in ((sys.argv[1], 443), (sys.argv[1], 53), ("1.1.1.1", 443), ("8.8.8.8", 53)):
    try: socket.create_connection((host, port), timeout=2).close()
    except ConnectionRefusedError: pass
    except OSError: continue
    sys.exit(f"esce verso {host}:{port}")
P
}

if [ "${1:-}" = remove ] || [ "${1:-}" = update ]; then
  [ -r "$CONF" ] || die "la trappola non è installata su questo nodo"
  # shellcheck disable=SC1090
  . "$CONF"
  mine || die "il container $CT non è la trappola: non lo tocco. Se l'hai già eliminato a mano: rm $CONF"
  if [ "$1" = update ]; then pieces; systemctl restart "$UNIT"; echo "Fatto: trappola aggiornata."; exit; fi
  echo "Tolgo la trappola: container, recinto e visite raccolte. Le sue porte verso Internet si chiudono."
  yes "Procedo?" || exit 0
  [ -z "$EZY" ] || ezy --disable-trap || true
  pct stop "$CT" 2>/dev/null || true; pct destroy "$CT"
  systemctl disable --now "$UNIT" 2>/dev/null || true; rm -f "$CONF" "$WALL" "/etc/systemd/system/$UNIT.service"; systemctl daemon-reload
  echo "Fatto."; exit
fi

[ ! -e "$CONF" ] || die "la trappola è già installata. In fondo al comando aggiungi: -- update per aggiornarla, -- remove per toglierla"
[ -n "$EZY" ] || die "non trovo un container acceso con EzyOpn"
[[ "$(ezy --help)" == *enable-trap* ]] || die "aggiorna prima EzyOpn, dall'app"
command -v nft >/dev/null || die "manca nftables, che serve per il recinto. Installalo con: apt install nftables"
ARCH=$(dpkg --print-architecture); [[ "$ARCH" =~ ^(amd64|arm64)$ ]] || die "processore non supportato: $ARCH"
FW=$(pct exec "$EZY" -- python3 -c 'import socket,tomllib,urllib.parse as u; print(socket.gethostbyname(u.urlsplit(tomllib.load(open("/etc/ezyopn/ezyopn.toml","rb"))["opnsense"]["url"]).hostname))') || die "non leggo l'indirizzo di OPNsense"
LINE=$(pct config "$EZY" | sed -n 's/^net0: //p') # stessa rete di EzyOpn
BRIDGE=$(grep -o 'bridge=[^,]*' <<<"$LINE" | cut -d= -f2); TAG=$(grep -o ',tag=[0-9]*' <<<"$LINE" || true)
BOSS=$(grep -oiE 'hwaddr=[0-9a-f:]{17}' <<<"$LINE" | cut -d= -f2)
[ -n "$BRIDGE" ] && [ -n "$BOSS" ] || die "non riconosco la rete del container $EZY"

cat <<T

Plugin di EzyOpn: la trappola. È facoltativo, EzyOpn funziona anche senza.

  Cosa sembra   un Windows Server «SRV-WEB01» con IIS, WSUS, SQL Server, desktop remoto, un server MCP e un modello AI
  Cosa è        testi finti: non esegue niente di ciò che riceve
  Container     1 core, 384 MB di memoria, 4 GB di disco, sulla rete $BRIDGE
  Recinto       una regola su questo nodo Proxmox: dal container non può partire nessun collegamento
  Da Internet   parte chiusa. La apri tu dall'app, per il tempo che vuoi

T
yes "La installo?" || exit 0
CT=$(ask "ID del nuovo container" "$(pvesh get /cluster/nextid)")
[[ "$CT" =~ ^[0-9]+$ ]] || die "ID non valido"
if pct status "$CT" >/dev/null 2>&1 || qm status "$CT" >/dev/null 2>&1; then die "l'ID $CT è già in uso"; fi
IP=$(ask "Indirizzo IP, per esempio ${FW%.*}.66/24, oppure dhcp" dhcp); NET="name=eth0,bridge=$BRIDGE$TAG,ip=$IP"
if [ "$IP" != dhcp ]; then [[ "$IP" =~ ^[0-9.]+/[0-9]+$ ]] || die "indirizzo non valido"; NET+=",gw=$FW"; fi
mapfile -t STORES < <(pvesm status -content rootdir | awk 'NR>1 && $3=="active" {print $1}')
[ "${#STORES[@]}" -gt 0 ] || die "nessuno storage accetta container"
DEF=${STORES[0]}; for s in local-lvm local-zfs; do [[ " ${STORES[*]} " != *" $s "* ]] || { DEF=$s; break; }; done
STORE=$(ask "Storage per il disco (${STORES[*]})" "$DEF")
[[ " ${STORES[*]} " == *" $STORE "* ]] || die "storage non valido"
TSTORE=$(pvesm status -content vztmpl | awk 'NR>1 && $3=="active" {print $1; exit}'); [ -n "$TSTORE" ] || die "nessuno storage accetta i template"


pveam update >/dev/null || true
AVAILABLE=$(pveam available --section system | awk '{print $2}'); CREATED=
for DEB in 13 12; do
  TEMPLATE=$(grep "^debian-$DEB-standard.*_$ARCH\.tar" <<<"$AVAILABLE" | sort -V | tail -n1 || true); [ -n "$TEMPLATE" ] || continue
  [[ "$(pveam list "$TSTORE")" == *"$TEMPLATE"* ]] || pveam download "$TSTORE" "$TEMPLATE" || continue
  echo "Creo il container $CT con Debian $DEB..."
  if pct create "$CT" "$TSTORE:vztmpl/$TEMPLATE" --hostname srv-web01 --tags "ezyopn;ezyopn-trap" --description "Plugin di EzyOpn: la trappola. Un finto server IIS, chiuso in un recinto. Per toglierlo: plugins/trap.sh -- remove" --arch "$ARCH" --ostype debian --unprivileged 1 --features nesting=1 \
    --cores 1 --memory 384 --swap 256 --rootfs "$STORE:4" --net0 "$NET" --onboot 1; then CREATED=1; break; fi
  if pct status "$CT" >/dev/null 2>&1; then die "creazione interrotta: controlla il container $CT prima di riprovare"; fi
done
[ -n "$CREATED" ] || die "container non creato: il motivo è nelle righe qui sopra"
undo() { echo "Installazione non riuscita. EzyOpn non è cambiato. Per ripartire da capo: pct stop $CT; pct destroy $CT" >&2; }
trap 'echo "Interrotto alla riga $LINENO: $BASH_COMMAND" >&2; undo' ERR
pct start "$CT"
for i in $(seq 30); do
  pct exec "$CT" -- sh -c "ip -4 addr show eth0 | grep -q 'inet '" 2>/dev/null && break
  [ "$i" -lt 30 ] || { undo; die "il container non ha ricevuto un indirizzo"; }
  sleep 2
done


echo "Preparo il container..."
pct exec "$CT" -- sh -s <<'I'
set -eu
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq openssl python3 python3-paramiko >/dev/null
# i servizi veri lasciano il posto a quelli finti
systemctl disable --now ssh.service ssh.socket postfix.service >/dev/null 2>&1 || true
useradd --system --home-dir /var/lib/ezyopn-trap --shell /usr/sbin/nologin trappola
D=/etc/ezyopn-plugin; mkdir -p $D /usr/local/lib/ezyopn-plugin /etc/ezyopn-trap; chmod 700 $D
( umask 077; openssl rand -hex 32 > $D/token
  openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj /CN=SRV-WEB01 -keyout $D/key.pem -out $D/cert.pem 2>/dev/null )
cat > /etc/systemd/system/ezyopn-trap.service <<'U'
[Unit]
Description=Portal
After=network.target

[Service]
User=trappola
StateDirectory=ezyopn-trap
StateDirectoryMode=0700
ExecStart=/usr/bin/python3 -B /usr/local/lib/ezyopn-plugin/trap.py
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=yes
MemoryMax=240M
TasksMax=300
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
U
cat > /etc/systemd/system/ezyopn-plugin.service <<'U'
[Unit]
Description=Guardiano della trappola di EzyOpn
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=/usr/bin/python3 -B /usr/local/lib/ezyopn-plugin/trap-agent.py
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
U
I
pieces
printf 'CT=%s\n' "$CT" > "$CONF"

echo "Chiudo il recinto..."
MAC=$(pct exec "$CT" -- cat /sys/class/net/eth0/address)
wall "$MAC" "$BOSS"
closed || { systemctl stop "$UNIT"; pct stop "$CT"; die "il recinto non tiene, quindi ho spento la trappola. Per toglierla ripeti il comando con in fondo: -- remove"; }

echo "Collego la trappola a EzyOpn..."
link() {
pct exec "$CT" -- sh -s <<'I'
set -eu
IP=$(ip -4 -o addr show eth0 | awk '{print $4}' | cut -d/ -f1 | head -n1)
FP=$(openssl x509 -in /etc/ezyopn-plugin/cert.pem -noout -fingerprint -sha256 | cut -d= -f2 | tr -d : | tr A-F a-f)
printf '{"url":"https://%s:3003","fingerprint":"%s","mac":"%s","token":"%s"}' "$IP" "$FP" "$(cat /sys/class/net/eth0/address)" "$(cat /etc/ezyopn-plugin/token)"
I
}
sleep 4
trap 'echo "Collegamento non riuscito. Per ripartire da capo ripeti il comando con in fondo: -- remove" >&2' ERR
ezy --enable-trap <<<"$(link)"
cat <<T

Fatto. La trappola è accesa in casa: nell'app, Sicurezza, Trappola. Da lì, se vuoi, la apri verso Internet.
Per aggiornarla o toglierla, ripeti questo comando con in fondo: -- update oppure -- remove
T
