#!/usr/bin/env bash
# Plugin facoltativo di EzyOpn: quali app usa ogni dispositivo, riconosciute da ntopng.
# ntopng resta chiuso in un container al servizio di EzyOpn: niente sito, niente password, si comanda dall'app.
# Da eseguire nella shell del nodo Proxmox su cui girano EzyOpn e OPNsense.
#   installa:  bash -c "$(curl -fsSL https://raw.githubusercontent.com/massan71/ezyopn/main/plugins/ntopng.sh)"
#   toglie:    aggiungi  -- remove
set -euo pipefail

REPO=massan71/ezyopn
CONF=/etc/ezyopn-ntopng.conf UNIT=/etc/systemd/system/ezyopn-mirror.service BIN=/usr/local/sbin/ezyopn-mirror
trap 'echo "Interrotto alla riga $LINENO: $BASH_COMMAND" >&2' ERR
die() { echo "Errore: $*" >&2; exit 1; }
ask() { local v; read -rp "$1 [$2]: " v; echo "${v:-$2}"; }
yes() { local v; read -rp "$1 (s/n): " v; [[ "${v,,}" =~ ^(s|si|sì|y)$ ]]; }
ezy() { pct exec "$EZY" -- /usr/local/sbin/ezyopn "$@"; }

[ "$(id -u)" = 0 ] || die "serve root"
command -v pct >/dev/null && command -v qm >/dev/null || die "esegui questo comando nella shell del nodo Proxmox"
[ -t 0 ] || die "serve un terminale interattivo"

EZY=
while read -r id; do
  if pct exec "$id" -- test -d /opt/ezyopn 2>/dev/null </dev/null; then EZY=$id; break; fi
done < <(pct list | awk 'NR>1 && $2=="running" {print $1}')

if [ "${1:-}" = remove ]; then
  [ -r "$CONF" ] || die "il plugin non è installato su questo nodo"
  # shellcheck disable=SC1090
  . "$CONF"
  echo "Tolgo il plugin delle app usate: container, copia del traffico e dati raccolti. OPNsense, Internet ed EzyOpn restano come sono."
  yes "Procedo?" || exit 0
  systemctl disable --now ezyopn-mirror 2>/dev/null || true
  rm -f "$UNIT" "$BIN" "$CONF"; systemctl daemon-reload
  [ -z "$EZY" ] || ezy --disable-ntopng || true
  # si elimina solo se e' davvero il plugin: l'ID potrebbe essere stato riusato
  if [ "$(pct config "$CT" 2>/dev/null | awk '/^hostname/ {print $2}')" = ezyopn-ntopng ]; then pct stop "$CT" 2>/dev/null || true; pct destroy "$CT"; else echo "Il container $CT non è il plugin: non lo tocco."; fi
  echo "Fatto."; exit
fi

[ ! -e "$CONF" ] || die "il plugin è già installato. Per toglierlo aggiungi in fondo al comando: -- remove"
[ -n "$EZY" ] || die "non trovo un container acceso con EzyOpn"
[[ "$(ezy --help)" == *enable-ntopng* ]] || die "aggiorna prima EzyOpn, dall'app"
[ "$(dpkg --print-architecture)" = amd64 ] || die "ntopng è disponibile qui solo per processori x86 a 64 bit"
for c in tc ethtool ip; do command -v $c >/dev/null || die "manca il comando $c"; done

# --- dov'e' OPNsense: si riconosce dall'indirizzo hardware, senza chiedere
FW=$(pct exec "$EZY" -- python3 -c 'import socket,tomllib,urllib.parse as u; print(socket.gethostbyname(u.urlsplit(tomllib.load(open("/etc/ezyopn/ezyopn.toml","rb"))["opnsense"]["url"]).hostname))') || die "non leggo l'indirizzo di OPNsense"
ping -c1 -W2 "$FW" >/dev/null 2>&1 || true
MAC=$(ip neigh show "$FW" | grep -o 'lladdr [^ ]*' | cut -d' ' -f2 | head -n1 || true)
[ -n "$MAC" ] || die "da questo nodo non vedo OPNsense ($FW)"
HIT=$(grep -HiE "^net[0-9]+:.*$MAC" /etc/pve/qemu-server/*.conf | head -n1 || true)
[ -n "$HIT" ] || die "OPNsense non è una macchina virtuale di questo nodo, o usa una scheda fisica dedicata. In questo caso il plugin non è disponibile"
VM=$(basename "${HIT%%:*}" .conf); LINE=${HIT#*:}; NIC=${LINE%%:*}; TAP="tap${VM}i${NIC#net}"
BRIDGE=$(grep -o 'bridge=[^,]*' <<<"$LINE" | cut -d= -f2); TAG=$(grep -o ',tag=[0-9]*' <<<"$LINE" || true)
[ -e "/sys/class/net/$TAP" ] || die "la scheda $TAP non c'è: OPNsense è accesa?"
! grep -q 'rate=' <<<"$LINE" || die "la scheda di OPNsense ha un limite di velocità in Proxmox, che userebbe lo stesso meccanismo"
[[ ! "$(tc qdisc show dev "$TAP")" =~ clsact|ingress ]] || die "su $TAP c'è già un'altra copia o un filtro del traffico: non lo tocco"

FREE=$(awk '/MemAvailable/ {print int($2/1024)}' /proc/meminfo)
cat <<T

Plugin di EzyOpn: quali app usa ogni dispositivo. È facoltativo, EzyOpn funziona anche senza.

  OPNsense   macchina $VM, scheda $NIC sulla rete $BRIDGE
  Container  2 core, 2 GB di memoria, 16 GB di disco. Memoria libera adesso: $FREE MB
  Cosa vede  il traffico tra i tuoi dispositivi e Internet, in copia. Se si ferma, Internet continua
  OPNsense   non viene modificato né riavviato

T
[ "$FREE" -gt 2600 ] || die "servono almeno 2600 MB di memoria libera"
yes "Lo installo?" || exit 0
CT=$(ask "ID del nuovo container" "$(pvesh get /cluster/nextid)")
[[ "$CT" =~ ^[0-9]+$ ]] || die "ID non valido"
if pct status "$CT" >/dev/null 2>&1 || qm status "$CT" >/dev/null 2>&1; then die "l'ID $CT è già in uso"; fi
IP=$(ask "Indirizzo IP, per esempio ${FW%.*}.60/24, oppure dhcp" dhcp); NET="name=eth0,bridge=$BRIDGE$TAG,ip=$IP"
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
  TEMPLATE=$(grep "^debian-$DEB-standard.*_amd64\.tar" <<<"$AVAILABLE" | sort -V | tail -n1 || true); [ -n "$TEMPLATE" ] || continue
  [[ "$(pveam list "$TSTORE")" == *"$TEMPLATE"* ]] || pveam download "$TSTORE" "$TEMPLATE" || continue
  echo "Creo il container $CT con Debian $DEB..."
  # la seconda scheda nasce sulla rete di casa, perche' Proxmox lo richiede, e ezyopn-mirror la stacca subito
  if pct create "$CT" "$TSTORE:vztmpl/$TEMPLATE" --hostname ezyopn-ntopng --tags ezyopn --description "Plugin di EzyOpn per le app usate. Si comanda dall app; per toglierlo: plugins/ntopng.sh -- remove" --arch amd64 --ostype debian --unprivileged 1 --features nesting=1 --cores 2 --memory 2048 --swap 512 \
    --rootfs "$STORE:16" --net0 "$NET" --net1 "name=copia,bridge=$BRIDGE,ip=manual" --onboot 1; then CREATED=1; break; fi
  if pct status "$CT" >/dev/null 2>&1; then die "creazione interrotta: controlla il container $CT prima di riprovare"; fi
done
[ -n "$CREATED" ] || die "container non creato: il motivo è nelle righe qui sopra"
undo() { echo "Installazione non riuscita. OPNsense non è stato toccato. Per ripartire da capo: pct stop $CT; pct destroy $CT" >&2; }
trap 'echo "Interrotto alla riga $LINENO: $BASH_COMMAND" >&2; undo' ERR
# i pezzi del plugin vengono dall'ultima release, come l'app
TAG=$(curl -fsSL -o /dev/null -w '%{url_effective}' "https://github.com/$REPO/releases/latest"); TAG=${TAG##*/}
[[ "$TAG" =~ ^v[0-9]+(\.[0-9]+)+$ ]] || die "nessuna release trovata su GitHub"
get() { if [ -r "plugins/$1" ]; then cat "plugins/$1"; else curl -fsSL "https://raw.githubusercontent.com/$REPO/$TAG/plugins/$1"; fi; }
pct start "$CT"
for i in $(seq 30); do
  pct exec "$CT" -- sh -c "ip -4 addr show eth0 | grep -q 'inet '" 2>/dev/null && break
  [ "$i" -lt 30 ] || { undo; die "il container non ha ricevuto un indirizzo"; }
  sleep 2
done

echo "Installo ntopng dal suo archivio ufficiale: alcuni minuti..."
pct exec "$CT" -- sh -s <<'I'
set -eu
export DEBIAN_FRONTEND=noninteractive
printf 'net.ipv6.conf.copia.disable_ipv6=1\n' > /etc/sysctl.d/90-copia.conf; sysctl -q -p /etc/sysctl.d/90-copia.conf || true
apt-get update -qq
apt-get install -y -qq ca-certificates curl gnupg openssl redis-server >/dev/null
. /etc/os-release
curl -fsSL "https://packages.ntop.org/apt-stable/$VERSION_CODENAME/all/apt-ntop-stable.deb" -o /tmp/ntop.deb
apt-get install -y -qq /tmp/ntop.deb >/dev/null; rm /tmp/ntop.deb
apt-get update -qq
apt-get install -y -qq ntopng python3 >/dev/null
# spento finche' non lo accende EzyOpn; ascolta solo dentro questo container
systemctl disable -q --now ntopng redis-server 2>/dev/null || true
rm -rf /var/lib/ntopng/*
[ ! -e /etc/ntopng/ntopng.conf ] || mv /etc/ntopng/ntopng.conf /etc/ntopng/ntopng.conf.originale
cat > /etc/ntopng/ntopng.conf <<'C'
-i=copia
-m=10.0.0.0/8,172.16.0.0/12,192.168.0.0/16
-w=127.0.0.1:3000
-W=0
-l=1
-n=2
-x=20000
-X=40000
C
D=/etc/ezyopn-plugin; mkdir -p $D /usr/local/lib/ezyopn-plugin; chmod 700 $D; umask 077
openssl rand -hex 32 > $D/token
openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj /CN=ezyopn-ntopng -keyout $D/key.pem -out $D/cert.pem 2>/dev/null
cat > /etc/systemd/system/ezyopn-plugin.service <<'U'
[Unit]
Description=Plugin di EzyOpn per le app usate
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=/usr/bin/python3 -B /usr/local/lib/ezyopn-plugin/agent.py
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
U
chmod 644 /etc/systemd/system/ezyopn-plugin.service
ip link set copia down
I
get ntopng-agent.py | pct exec "$CT" -- sh -c 'cat > /usr/local/lib/ezyopn-plugin/agent.py && python3 -c "compile(open(\"/usr/local/lib/ezyopn-plugin/agent.py\").read(), \"agent\", \"exec\")" && systemctl daemon-reload && systemctl enable -q --now ezyopn-plugin'

echo "Preparo la copia del traffico..."
get ezyopn-mirror.sh > "$BIN"; chmod 0755 "$BIN"
cat > "$UNIT" <<U
[Unit]
Description=EzyOpn, copia del traffico di OPNsense per il plugin delle app
After=pve-guests.service

[Service]
ExecStart=$BIN $TAP veth${CT}i1
ExecStopPost=$BIN $TAP veth${CT}i1 stop
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target
U
printf 'CT=%s\nVM=%s\n' "$CT" "$VM" > "$CONF"
systemctl daemon-reload; systemctl enable -q --now ezyopn-mirror

echo "Collego il plugin a EzyOpn..."
link() {
pct exec "$CT" -- sh -s <<'I'
set -eu
IP=$(ip -4 -o addr show eth0 | awk '{print $4}' | cut -d/ -f1 | head -n1)
FP=$(openssl x509 -in /etc/ezyopn-plugin/cert.pem -noout -fingerprint -sha256 | cut -d= -f2 | tr -d : | tr A-F a-f)
printf '{"url":"https://%s:3001","fingerprint":"%s","mac":"%s","token":"%s"}' "$IP" "$FP" "$(cat /sys/class/net/eth0/address)" "$(cat /etc/ezyopn-plugin/token)"
I
}
sleep 3
ezy --enable-ntopng <<<"$(link)"
systemctl is-active -q ezyopn-mirror || die "la copia del traffico non è partita: journalctl -u ezyopn-mirror"
cat <<T

Fatto. Il plugin è installato e spento: accendilo nell'app, in «App usate».
Si comanda e si aggiorna da lì. Per toglierlo, ripeti questo comando con in fondo: -- remove
T
