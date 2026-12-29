#!/usr/bin/env bash
# Plugin facoltativo di EzyOpn: quali app usa ogni dispositivo, riconosciute da ntopng.
# ntopng resta chiuso in un container al servizio di EzyOpn: niente sito, niente password, si comanda dall'app.
# Da eseguire nella shell del nodo Proxmox su cui girano EzyOpn e OPNsense.
#   installa:  bash -c "$(curl -fsSL https://raw.githubusercontent.com/massan71/ezyopn/main/plugins/ntopng.sh)"
#   toglie:    aggiungi  -- remove
set -euo pipefail

REPO=massan71/ezyopn
CONF=/etc/ezyopn-ntopng.conf UNIT=/etc/systemd/system/ezyopn-mirror.service BIN=/usr/local/sbin/ezyopn-mirror
# English by default; EZYOPN_LANG=it for Italian
t() { if [ "${EZYOPN_LANG:-en}" = it ]; then printf '%s' "$2"; else printf '%s' "$1"; fi; }
say() { t "$1" "$2"; echo; }
trap 'echo "$(t "Stopped at line" "Interrotto alla riga") $LINENO: $BASH_COMMAND" >&2' ERR
die() { echo "$(t "Error" "Errore"): $(t "$1" "$2")" >&2; exit 1; }
ask() { local v q; q=$(t "$1" "$2"); read -rp "$q [$3]: " v; echo "${v:-$3}"; }
yes() { local v; read -rp "$(t "$1 (y/n)" "$2 (s/n)"): " v; [[ "${v,,}" =~ ^(s|si|sì|y|yes)$ ]]; }
ezy() { pct exec "$EZY" -- /usr/local/sbin/ezyopn "$@"; }

[ "$(id -u)" = 0 ] || die "root is required" "serve root"
command -v pct >/dev/null && command -v qm >/dev/null || die "run this command in the shell of the Proxmox node" "esegui questo comando nella shell del nodo Proxmox"
[ -t 0 ] || die "an interactive terminal is required" "serve un terminale interattivo"

EZY=
while read -r id; do
  if pct exec "$id" -- test -d /opt/ezyopn 2>/dev/null </dev/null; then EZY=$id; break; fi
done < <(pct list | awk 'NR>1 && $2=="running" {print $1}')

if [ "${1:-}" = remove ]; then
  [ -r "$CONF" ] || die "the plugin is not installed on this node" "il plugin non è installato su questo nodo"
  # shellcheck disable=SC1090
  . "$CONF"
  say "Removing the app usage plugin: container, traffic copy and collected data. OPNsense, the Internet and EzyOpn stay as they are." "Tolgo il plugin delle app usate: container, copia del traffico e dati raccolti. OPNsense, Internet ed EzyOpn restano come sono."
  yes "Go ahead?" "Procedo?" || exit 0
  systemctl disable --now ezyopn-mirror 2>/dev/null || true
  rm -f "$UNIT" "$BIN" "$CONF"; systemctl daemon-reload
  [ -z "$EZY" ] || ezy --disable-ntopng || true
  # si elimina solo se e' davvero il plugin: l'ID potrebbe essere stato riusato
  if [ "$(pct config "$CT" 2>/dev/null | awk '/^hostname/ {print $2}')" = ezyopn-ntopng ]; then pct stop "$CT" 2>/dev/null || true; pct destroy "$CT"; else say "Container $CT is not the plugin: leaving it alone." "Il container $CT non è il plugin: non lo tocco."; fi
  say "Done." "Fatto."; exit
fi

[ ! -e "$CONF" ] || die "the plugin is already installed. To remove it add at the end of the command: -- remove" "il plugin è già installato. Per toglierlo aggiungi in fondo al comando: -- remove"
[ -n "$EZY" ] || die "no running container with EzyOpn found" "non trovo un container acceso con EzyOpn"
[[ "$(ezy --help)" == *enable-ntopng* ]] || die "update EzyOpn first, from the app" "aggiorna prima EzyOpn, dall'app"
[ "$(dpkg --print-architecture)" = amd64 ] || die "ntopng is available here only for 64-bit x86 processors" "ntopng è disponibile qui solo per processori x86 a 64 bit"
for c in tc ethtool ip; do command -v $c >/dev/null || die "command $c is missing" "manca il comando $c"; done

# --- dov'e' OPNsense: si riconosce dall'indirizzo hardware, senza chiedere
FW=$(pct exec "$EZY" -- python3 -c 'import socket,tomllib,urllib.parse as u; print(socket.gethostbyname(u.urlsplit(tomllib.load(open("/etc/ezyopn/ezyopn.toml","rb"))["opnsense"]["url"]).hostname))') || die "cannot read the address of OPNsense" "non leggo l'indirizzo di OPNsense"
ping -c1 -W2 "$FW" >/dev/null 2>&1 || true
MAC=$(ip neigh show "$FW" | grep -o 'lladdr [^ ]*' | cut -d' ' -f2 | head -n1 || true)
[ -n "$MAC" ] || die "OPNsense ($FW) is not visible from this node" "da questo nodo non vedo OPNsense ($FW)"
HIT=$(grep -HiE "^net[0-9]+:.*$MAC" /etc/pve/qemu-server/*.conf | head -n1 || true)
[ -n "$HIT" ] || die "OPNsense is not a virtual machine on this node, or it uses a dedicated physical card. The plugin is not available in this case" "OPNsense non è una macchina virtuale di questo nodo, o usa una scheda fisica dedicata. In questo caso il plugin non è disponibile"
VM=$(basename "${HIT%%:*}" .conf); LINE=${HIT#*:}; NIC=${LINE%%:*}; TAP="tap${VM}i${NIC#net}"
BRIDGE=$(grep -o 'bridge=[^,]*' <<<"$LINE" | cut -d= -f2); TAG=$(grep -o ',tag=[0-9]*' <<<"$LINE" || true)
[ -e "/sys/class/net/$TAP" ] || die "card $TAP is missing: is OPNsense on?" "la scheda $TAP non c'è: OPNsense è accesa?"
! grep -q 'rate=' <<<"$LINE" || die "the OPNsense card has a rate limit in Proxmox, which would use the same mechanism" "la scheda di OPNsense ha un limite di velocità in Proxmox, che userebbe lo stesso meccanismo"
[[ ! "$(tc qdisc show dev "$TAP")" =~ clsact|ingress ]] || die "$TAP already has another copy or traffic filter: leaving it alone" "su $TAP c'è già un'altra copia o un filtro del traffico: non lo tocco"

FREE=$(awk '/MemAvailable/ {print int($2/1024)}' /proc/meminfo)
if [ "${EZYOPN_LANG:-en}" = it ]; then cat <<T

Plugin di EzyOpn: quali app usa ogni dispositivo. È facoltativo, EzyOpn funziona anche senza.

  OPNsense   macchina $VM, scheda $NIC sulla rete $BRIDGE
  Container  2 core, 2 GB di memoria, 16 GB di disco. Memoria libera adesso: $FREE MB
  Cosa vede  il traffico tra i tuoi dispositivi e Internet, in copia. Se si ferma, Internet continua
  OPNsense   non viene modificato né riavviato

T
else cat <<T

EzyOpn plugin: which apps each device uses. It is optional, EzyOpn works without it.

  OPNsense   machine $VM, card $NIC on network $BRIDGE
  Container  2 cores, 2 GB of memory, 16 GB of disk. Free memory now: $FREE MB
  Sees       a copy of the traffic between your devices and the Internet. If it stops, the Internet keeps working
  OPNsense   is neither changed nor restarted

T
fi
[ "$FREE" -gt 2600 ] || die "at least 2600 MB of free memory is required" "servono almeno 2600 MB di memoria libera"
yes "Install it?" "Lo installo?" || exit 0
CT=$(ask "ID of the new container" "ID del nuovo container" "$(pvesh get /cluster/nextid)")
[[ "$CT" =~ ^[0-9]+$ ]] || die "invalid ID" "ID non valido"
if pct status "$CT" >/dev/null 2>&1 || qm status "$CT" >/dev/null 2>&1; then die "ID $CT is already in use" "l'ID $CT è già in uso"; fi
IP=$(ask "IP address, for example ${FW%.*}.60/24, or dhcp" "Indirizzo IP, per esempio ${FW%.*}.60/24, oppure dhcp" dhcp); NET="name=eth0,bridge=$BRIDGE$TAG,ip=$IP"
if [ "$IP" != dhcp ]; then [[ "$IP" =~ ^[0-9.]+/[0-9]+$ ]] || die "invalid address" "indirizzo non valido"; NET+=",gw=$FW"; fi
mapfile -t STORES < <(pvesm status -content rootdir | awk 'NR>1 && $3=="active" {print $1}')
[ "${#STORES[@]}" -gt 0 ] || die "no storage accepts containers" "nessuno storage accetta container"
DEF=${STORES[0]}; for s in local-lvm local-zfs; do [[ " ${STORES[*]} " != *" $s "* ]] || { DEF=$s; break; }; done
STORE=$(ask "Storage for the disk (${STORES[*]})" "Storage per il disco (${STORES[*]})" "$DEF")
[[ " ${STORES[*]} " == *" $STORE "* ]] || die "invalid storage" "storage non valido"
TSTORE=$(pvesm status -content vztmpl | awk 'NR>1 && $3=="active" {print $1; exit}'); [ -n "$TSTORE" ] || die "no storage accepts templates" "nessuno storage accetta i template"

pveam update >/dev/null || true
AVAILABLE=$(pveam available --section system | awk '{print $2}'); CREATED=
for DEB in 13 12; do
  TEMPLATE=$(grep "^debian-$DEB-standard.*_amd64\.tar" <<<"$AVAILABLE" | sort -V | tail -n1 || true); [ -n "$TEMPLATE" ] || continue
  [[ "$(pveam list "$TSTORE")" == *"$TEMPLATE"* ]] || pveam download "$TSTORE" "$TEMPLATE" || continue
  say "Creating container $CT with Debian $DEB..." "Creo il container $CT con Debian $DEB..."
  # la seconda scheda nasce sulla rete di casa, perche' Proxmox lo richiede, e ezyopn-mirror la stacca subito
  if pct create "$CT" "$TSTORE:vztmpl/$TEMPLATE" --hostname ezyopn-ntopng --tags ezyopn --description "Plugin di EzyOpn per le app usate. Si comanda dall app; per toglierlo: plugins/ntopng.sh -- remove" --arch amd64 --ostype debian --unprivileged 1 --features nesting=1 --cores 2 --memory 2048 --swap 512 \
    --rootfs "$STORE:16" --net0 "$NET" --net1 "name=copia,bridge=$BRIDGE,ip=manual" --onboot 1; then CREATED=1; break; fi
  if pct status "$CT" >/dev/null 2>&1; then die "creation interrupted: check container $CT before trying again" "creazione interrotta: controlla il container $CT prima di riprovare"; fi
done
[ -n "$CREATED" ] || die "container not created: the reason is in the lines above" "container non creato: il motivo è nelle righe qui sopra"
undo() { say "Installation failed. OPNsense was not touched. To start over: pct stop $CT; pct destroy $CT" "Installazione non riuscita. OPNsense non è stato toccato. Per ripartire da capo: pct stop $CT; pct destroy $CT" >&2; }
trap 'echo "$(t "Stopped at line" "Interrotto alla riga") $LINENO: $BASH_COMMAND" >&2; undo' ERR
# i pezzi del plugin vengono dall'ultima release, come l'app
TAG=$(curl -fsSL -o /dev/null -w '%{url_effective}' "https://github.com/$REPO/releases/latest"); TAG=${TAG##*/}
[[ "$TAG" =~ ^v[0-9]+(\.[0-9]+)+$ ]] || die "no release found on GitHub" "nessuna release trovata su GitHub"
get() { if [ -r "plugins/$1" ]; then cat "plugins/$1"; else curl -fsSL "https://raw.githubusercontent.com/$REPO/$TAG/plugins/$1"; fi; }
pct start "$CT"
for i in $(seq 30); do
  pct exec "$CT" -- sh -c "ip -4 addr show eth0 | grep -q 'inet '" 2>/dev/null && break
  [ "$i" -lt 30 ] || { undo; die "the container did not get an address" "il container non ha ricevuto un indirizzo"; }
  sleep 2
done

say "Installing ntopng from its official repository: a few minutes..." "Installo ntopng dal suo archivio ufficiale: alcuni minuti..."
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

say "Preparing the traffic copy..." "Preparo la copia del traffico..."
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

say "Connecting the plugin to EzyOpn..." "Collego il plugin a EzyOpn..."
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
systemctl is-active -q ezyopn-mirror || die "the traffic copy did not start: journalctl -u ezyopn-mirror" "la copia del traffico non è partita: journalctl -u ezyopn-mirror"
if [ "${EZYOPN_LANG:-en}" = it ]; then cat <<T

Fatto. Il plugin è installato e spento: accendilo nell'app, in «App usate».
Si comanda e si aggiorna da lì. Per toglierlo, ripeti questo comando con in fondo: -- remove
T
else cat <<T

Done. The plugin is installed and off: turn it on in the app, under «App usage».
You control and update it from there. To remove it, repeat this command and add: -- remove
T
fi
