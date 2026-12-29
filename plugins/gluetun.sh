#!/usr/bin/env bash
# Plugin facoltativo di EzyOpn: fa uscire i dispositivi che scegli da una VPN, con gluetun.
# gluetun sta chiuso in un container al servizio di EzyOpn: provider, credenziali e dispositivi si scelgono dall'app.
# Da eseguire nella shell del nodo Proxmox su cui girano EzyOpn e OPNsense.
#   installa:  bash -c "$(curl -fsSL https://raw.githubusercontent.com/massan71/ezyopn/main/plugins/gluetun.sh)"
#   toglie:    aggiungi  -- remove
set -euo pipefail

REPO=massan71/ezyopn
CONF=/etc/ezyopn-gluetun.conf NETFILE=/etc/network/interfaces.d/ezyopn-vpn MODS=/etc/modules-load.d/ezyopn-gluetun.conf
BR=ezyvpn OPN_IP=172.31.77.1 CT_IP=172.31.77.2
# English by default; EZYOPN_LANG=it for Italian
t() { if [ "${EZYOPN_LANG:-en}" = it ]; then printf '%s' "$2"; else printf '%s' "$1"; fi; }
say() { t "$1" "$2"; echo; }
trap 'echo "$(t "Stopped at line" "Interrotto alla riga") $LINENO: $BASH_COMMAND" >&2' ERR
die() { echo "$(t "Error" "Errore"): $(t "$1" "$2")" >&2; exit 1; }
ask() { local v q; q=$(t "$1" "$2"); read -rp "$q [$3]: " v; echo "${v:-$3}"; }
yes() { local v; read -rp "$(t "$1 (y/n)" "$2 (s/n)"): " v; [[ "${v,,}" =~ ^(s|si|sì|y|yes)$ ]]; }
ezy() { pct exec "$EZY" -- /usr/local/sbin/ezyopn "$@"; }
nic_mac() { qm config "$1" | sed -n "s/^$2: *[a-z0-9-]*=\([0-9A-Fa-f:]\{17\}\).*/\1/p" | tr A-F a-f; }
drop_bridge() { ifdown "$BR" 2>/dev/null || true; ip link del "$BR" 2>/dev/null || true; rm -f "$NETFILE"; }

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
  say "Removing the VPN plugin: container, saved credentials, dedicated network and OPNsense card. Devices go back to the normal line." "Tolgo il plugin della VPN: container, credenziali salvate, rete dedicata e scheda di OPNsense. I dispositivi tornano alla linea normale."
  yes "Go ahead?" "Procedo?" || exit 0
  # Prima OPNsense deve smettere di usare la scheda: se la trovasse mancante, al riavvio si fermerebbe a chiedere le interfacce.
  if [ -n "$EZY" ]; then
    ezy --disable-gluetun || die "EzyOpn could not free the card in OPNsense: nothing was removed. Check that OPNsense is on and try again" "EzyOpn non è riuscito a liberare la scheda in OPNsense: non ho tolto nulla. Controlla che OPNsense sia acceso e riprova"
  else
    say "EzyOpn is not running, so the card in OPNsense cannot be freed." "Non trovo EzyOpn acceso, quindi non posso liberare la scheda in OPNsense."
    say "Do it by hand: delete the VPN rules and gateway, then the interface in Interfaces, Assignments, and press Apply." "Fallo a mano: elimina le regole e il gateway della VPN, poi l'interfaccia in Interfaces, Assignments, e premi Apply."
    yes "Have you already done it?" "L'hai già fatto?" || exit 0
  fi
  if [ "$(nic_mac "$VM" "$NIC")" = "$MAC" ]; then qm set "$VM" --delete "$NIC" >/dev/null; else say "Card $NIC of machine $VM is not the plugin's: leaving it alone." "La scheda $NIC della macchina $VM non è quella del plugin: non la tocco."; fi
  # si elimina solo se e' davvero il plugin: l'ID potrebbe essere stato riusato
  if [ "$(pct config "$CT" 2>/dev/null | awk '/^hostname/ {print $2}')" = ezyopn-gluetun ]; then pct stop "$CT" 2>/dev/null || true; pct destroy "$CT"; else say "Container $CT is not the plugin: leaving it alone." "Il container $CT non è il plugin: non lo tocco."; fi
  drop_bridge; rm -f "$CONF" "$MODS"
  say "Done." "Fatto."; exit
fi

[ ! -e "$CONF" ] || die "the plugin is already installed. To remove it add at the end of the command: -- remove" "il plugin è già installato. Per toglierlo aggiungi in fondo al comando: -- remove"
[ -n "$EZY" ] || die "no running container with EzyOpn found" "non trovo un container acceso con EzyOpn"
[[ "$(ezy --help)" == *enable-gluetun* ]] || die "update EzyOpn first, from the app" "aggiorna prima EzyOpn, dall'app"
[[ "$(pct help set 2>&1)" == *-dev* ]] || die "Proxmox 8.2 or later is required: update it and try again" "serve Proxmox 8.2 o successivo: aggiornalo e riprova"
grep -Eq '^[[:space:]]*source(-directory)?[[:space:]]+/etc/network/interfaces\.d' /etc/network/interfaces || die "/etc/network/interfaces is missing the line «source /etc/network/interfaces.d/*»: add it and try again" "in /etc/network/interfaces manca la riga «source /etc/network/interfaces.d/*»: aggiungila e riprova"
[ ! -e "/sys/class/net/$BR" ] && [ ! -e "$NETFILE" ] || die "network $BR already exists" "la rete $BR esiste già"
[[ "$(ip -4 route)" != *172.31.77.* ]] || die "network 172.31.77.0/30 is already in use on this node" "la rete 172.31.77.0/30 è già in uso su questo nodo"

# --- dov'e' OPNsense: si riconosce dall'indirizzo hardware; se usa una scheda fisica, si chiede
FW=$(pct exec "$EZY" -- python3 -c 'import socket,tomllib,urllib.parse as u; print(socket.gethostbyname(u.urlsplit(tomllib.load(open("/etc/ezyopn/ezyopn.toml","rb"))["opnsense"]["url"]).hostname))') || die "cannot read the address of OPNsense from EzyOpn" "non leggo l'indirizzo di OPNsense da EzyOpn"
ping -c1 -W2 "$FW" >/dev/null 2>&1 || true
LANMAC=$(ip neigh show "$FW" | grep -o 'lladdr [^ ]*' | cut -d' ' -f2 | head -n1 || true)
HIT=; [ -z "$LANMAC" ] || HIT=$(grep -HiE "^net[0-9]+:.*$LANMAC" /etc/pve/qemu-server/*.conf | head -n1 || true)
if [ -n "$HIT" ]; then
  VM=$(basename "${HIT%%:*}" .conf); LINE=${HIT#*:}
  LANBR=$(grep -o 'bridge=[^,]*' <<<"$LINE" | cut -d= -f2); TAG=$(grep -o ',tag=[0-9]*' <<<"$LINE" || true)
else
  say "The OPNsense machine was not recognised automatically: it may use a dedicated physical card." "Non riconosco da solo la macchina di OPNsense: forse usa una scheda fisica dedicata."
  qm list
  VM=$(ask "ID of the OPNsense machine" "ID della macchina di OPNsense" "")
  [[ "$VM" =~ ^[0-9]+$ ]] || die "invalid ID" "ID non valido"
  LINE=$(pct config "$EZY" | sed -n 's/^net0: //p')
  LANBR=$(grep -o 'bridge=[^,]*' <<<"$LINE" | cut -d= -f2); TAG=$(grep -o ',tag=[0-9]*' <<<"$LINE" || true)
fi
[[ "$(qm status "$VM" 2>/dev/null)" == *running* ]] || die "machine $VM is not running" "la macchina $VM non è accesa"
[ -n "$LANBR" ] || die "cannot tell which network the home devices are on" "non capisco su quale rete stanno i dispositivi di casa"
# La scheda nuova va dopo tutte le altre: OPNsense le numera in ordine, e metterla in mezzo scambierebbe WAN e LAN.
LAST=$(qm config "$VM" | sed -n 's/^net\([0-9]*\):.*/\1/p' | sort -n | tail -n1); N=$(( ${LAST:--1} + 1 )); NIC=net$N
[ "$N" -le 5 ] || die "the OPNsense machine already has too many network cards to add one safely" "la macchina di OPNsense ha già troppe schede di rete per aggiungerne una in sicurezza"

FREE=$(awk '/MemAvailable/ {print int($2/1024)}' /proc/meminfo)
if [ "${EZYOPN_LANG:-en}" = it ]; then cat <<T

Plugin di EzyOpn: fai uscire i dispositivi che scegli da una VPN. È facoltativo, EzyOpn funziona anche senza.

  OPNsense   macchina $VM: aggiungo una scheda di rete, $NIC. Le altre non cambiano
  Rete       $BR, solo tra OPNsense e il plugin, senza porte fisiche
  Container  2 core, 512 MB di memoria, 4 GB di disco. Memoria libera adesso: $FREE MB
  Internet   resta com'è finché non scegli i dispositivi e accendi la VPN dall'app

Prima di continuare fai una copia della macchina $VM (Datacenter, Backup): se qualcosa va storto torni indietro in pochi minuti.

T
else cat <<T

EzyOpn plugin: send the devices you choose out through a VPN. It is optional, EzyOpn works without it.

  OPNsense   machine $VM: one network card is added, $NIC. The others do not change
  Network    $BR, only between OPNsense and the plugin, with no physical ports
  Container  2 cores, 512 MB of memory, 4 GB of disk. Free memory now: $FREE MB
  Internet   stays as it is until you choose the devices and turn the VPN on from the app

Before going on, back up machine $VM (Datacenter, Backup): if something goes wrong you can go back in a few minutes.

T
fi
[ "$FREE" -gt 900 ] || die "at least 900 MB of free memory is required" "servono almeno 900 MB di memoria libera"
yes "Do you have the backup and want to install it?" "Hai la copia e vuoi installarlo?" || exit 0
CT=$(ask "ID of the new container" "ID del nuovo container" "$(pvesh get /cluster/nextid)")
[[ "$CT" =~ ^[0-9]+$ ]] || die "invalid ID" "ID non valido"
if pct status "$CT" >/dev/null 2>&1 || qm status "$CT" >/dev/null 2>&1; then die "ID $CT is already in use" "l'ID $CT è già in uso"; fi
IP=$(ask "IP address, for example ${FW%.*}.61/24, or dhcp" "Indirizzo IP, per esempio ${FW%.*}.61/24, oppure dhcp" dhcp); NET="name=eth0,bridge=$LANBR$TAG,ip=$IP"
if [ "$IP" != dhcp ]; then [[ "$IP" =~ ^[0-9.]+/[0-9]+$ ]] || die "invalid address" "indirizzo non valido"; NET+=",gw=$FW"; fi
mapfile -t STORES < <(pvesm status -content rootdir | awk 'NR>1 && $3=="active" {print $1}')
[ "${#STORES[@]}" -gt 0 ] || die "no storage accepts containers" "nessuno storage accetta container"
DEF=${STORES[0]}; for s in local-lvm local-zfs; do [[ " ${STORES[*]} " != *" $s "* ]] || { DEF=$s; break; }; done
STORE=$(ask "Storage for the disk (${STORES[*]})" "Storage per il disco (${STORES[*]})" "$DEF")
[[ " ${STORES[*]} " == *" $STORE "* ]] || die "invalid storage" "storage non valido"
TSTORE=$(pvesm status -content vztmpl | awk 'NR>1 && $3=="active" {print $1; exit}'); [ -n "$TSTORE" ] || die "no storage accepts templates" "nessuno storage accetta i template"

# --- da qui si crea qualcosa: se non si arriva in fondo, si toglie tutto
CREATED='' ADDED=''
undo() {
  trap - ERR EXIT
  say "Installation failed: removing what was created." "Installazione non riuscita: tolgo quello che ho creato." >&2
  [ -z "$ADDED" ] || qm set "$VM" --delete "$NIC" >/dev/null || say "Remove card $NIC from machine $VM by hand" "Togli a mano la scheda $NIC dalla macchina $VM" >&2
  if [ -n "$CREATED" ]; then pct stop "$CT" 2>/dev/null || true; pct destroy "$CT" || say "Remove container $CT by hand" "Togli a mano il container $CT" >&2; fi
  drop_bridge; rm -f "$CONF" "$MODS"
}
trap 'echo "$(t "Stopped at line" "Interrotto alla riga") $LINENO: $BASH_COMMAND" >&2' ERR
trap 'undo' EXIT

printf 'tun\nwireguard\n' > "$MODS"; modprobe tun; modprobe wireguard 2>/dev/null || true
printf '# rete tra OPNsense e il plugin VPN di EzyOpn, senza porte fisiche\nauto %s\niface %s inet manual\n\tbridge-ports none\n\tbridge-stp off\n\tbridge-fd 0\n' "$BR" "$BR" > "$NETFILE"
ifup "$BR" >/dev/null
[ -e "/sys/class/net/$BR" ] || die "network $BR does not come up" "la rete $BR non si accende"

pveam update >/dev/null || true
AVAILABLE=$(pveam available --section system | awk '{print $2}')
for DEB in 13 12; do
  TEMPLATE=$(grep "^debian-$DEB-standard.*_amd64\.tar" <<<"$AVAILABLE" | sort -V | tail -n1 || true); [ -n "$TEMPLATE" ] || continue
  [[ "$(pveam list "$TSTORE")" == *"$TEMPLATE"* ]] || pveam download "$TSTORE" "$TEMPLATE" || continue
  say "Creating container $CT with Debian $DEB..." "Creo il container $CT con Debian $DEB..."
  if pct create "$CT" "$TSTORE:vztmpl/$TEMPLATE" --hostname ezyopn-gluetun --tags ezyopn --description "Plugin di EzyOpn per la VPN. Si comanda dall app; per toglierlo: plugins/gluetun.sh -- remove" --arch amd64 --ostype debian --unprivileged 1 --features nesting=1 --cores 2 --memory 512 --swap 256 \
    --rootfs "$STORE:4" --net0 "$NET" --net1 "name=transito,bridge=$BR,ip=$CT_IP/30" --dev0 /dev/net/tun --onboot 1; then CREATED=1; break; fi
  if pct status "$CT" >/dev/null 2>&1; then CREATED=1; die "creation interrupted" "creazione interrotta"; fi
done
[ -n "$CREATED" ] || die "container not created: the reason is in the lines above" "container non creato: il motivo è nelle righe qui sopra"
# i pezzi del plugin vengono dall'ultima release, come l'app
TAG=$(curl -fsSL -o /dev/null -w '%{url_effective}' "https://github.com/$REPO/releases/latest"); TAG=${TAG##*/}
[[ "$TAG" =~ ^v[0-9]+(\.[0-9]+)+$ ]] || die "no release found on GitHub" "nessuna release trovata su GitHub"
get() { if [ -r "plugins/$1" ]; then cat "plugins/$1"; else curl -fsSL "https://raw.githubusercontent.com/$REPO/$TAG/plugins/$1"; fi; }
pct start "$CT"
for i in $(seq 30); do
  pct exec "$CT" -- sh -c "ip -4 addr show eth0 | grep -q 'inet '" 2>/dev/null && break
  [ "$i" -lt 30 ] || die "the container did not get an address" "il container non ha ricevuto un indirizzo"
  sleep 2
done

say "Preparing the container: a couple of minutes..." "Preparo il container: un paio di minuti..."
get gluetun-agent.py | pct exec "$CT" -- sh -c 'mkdir -p /usr/local/lib/ezyopn-plugin && cat > /usr/local/lib/ezyopn-plugin/agent.py'
pct exec "$CT" -- sh -s "$OPN_IP" <<'I'
set -eu
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq ca-certificates iproute2 nftables openssl python3 util-linux >/dev/null
python3 -c 'compile(open("/usr/local/lib/ezyopn-plugin/agent.py").read(), "agent", "exec")'
# inoltro solo in IPv4; l'origine si controlla in modo meno stretto perche' i dispositivi arrivano da OPNsense, non dalla scheda di casa
cat > /etc/sysctl.d/90-ezyopn.conf <<'C'
net.ipv4.ip_forward=1
net.ipv4.conf.all.rp_filter=2
net.ipv4.conf.default.rp_filter=2
net.ipv4.conf.transito.rp_filter=2
net.ipv4.conf.transito.accept_redirects=0
net.ipv4.conf.transito.send_redirects=0
net.ipv6.conf.transito.disable_ipv6=1
C
sysctl -q -p /etc/sysctl.d/90-ezyopn.conf
[ "$(cat /proc/sys/net/ipv4/ip_forward)" = 1 ]
[ -c /dev/net/tun ]
D=/etc/ezyopn-plugin; mkdir -p $D; chmod 700 $D; umask 077
printf '{"opnsense": "%s"}' "$1" > $D/transit.json
openssl rand -hex 32 > $D/token
openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj /CN=ezyopn-gluetun -keyout $D/key.pem -out $D/cert.pem 2>/dev/null
umask 022
cat > /etc/systemd/system/ezyopn-guard.service <<'U'
[Unit]
Description=EzyOpn, dal container si esce solo dal tunnel
DefaultDependencies=no
Before=network-pre.target
Wants=network-pre.target
After=local-fs.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/bin/python3 -B /usr/local/lib/ezyopn-plugin/agent.py guard

[Install]
WantedBy=multi-user.target
U
cat > /etc/systemd/system/ezyopn-gluetun.service <<'U'
[Unit]
Description=EzyOpn, gluetun
After=network-online.target ezyopn-guard.service
Wants=network-online.target
Requires=ezyopn-guard.service
StartLimitIntervalSec=0

[Service]
ExecStart=/usr/bin/unshare --mount --propagation private /usr/bin/python3 -B /usr/local/lib/ezyopn-plugin/agent.py run
ExecStopPost=/usr/bin/python3 -B /usr/local/lib/ezyopn-plugin/agent.py clean
Restart=always
RestartSec=5
TimeoutStopSec=20

[Install]
WantedBy=multi-user.target
U
cat > /etc/systemd/system/ezyopn-plugin.service <<'U'
[Unit]
Description=Plugin di EzyOpn per la VPN
After=network-online.target ezyopn-guard.service
Wants=network-online.target

[Service]
ExecStart=/usr/bin/python3 -B /usr/local/lib/ezyopn-plugin/agent.py
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
U
systemctl daemon-reload
systemctl disable -q --now nftables 2>/dev/null || true
systemctl enable -q --now ezyopn-guard
echo "Scarico gluetun e ne verifico le impronte..."
python3 -B /usr/local/lib/ezyopn-plugin/agent.py fetch
systemctl enable -q --now ezyopn-plugin
I

say "Adding the card to OPNsense..." "Aggiungo la scheda a OPNsense..."
ADDED=1
qm set "$VM" --"$NIC" "virtio,bridge=$BR" >/dev/null
MAC=$(nic_mac "$VM" "$NIC"); [ -n "$MAC" ] || die "card $NIC was not created" "la scheda $NIC non è stata creata"
printf 'CT=%s\nVM=%s\nNIC=%s\nMAC=%s\n' "$CT" "$VM" "$NIC" "$MAC" > "$CONF"

say "Connecting the plugin to EzyOpn..." "Collego il plugin a EzyOpn..."
link() {
pct exec "$CT" -- sh -s "$OPN_IP" "$CT_IP" "$MAC" <<'I'
set -eu
IP=$(ip -4 -o addr show eth0 | awk '{print $4}' | cut -d/ -f1 | head -n1)
FP=$(openssl x509 -in /etc/ezyopn-plugin/cert.pem -noout -fingerprint -sha256 | cut -d= -f2 | tr -d : | tr A-F a-f)
printf '{"url":"https://%s:3002","fingerprint":"%s","mac":"%s","token":"%s","transit":{"opnsense":"%s/30","gateway":"%s","mac":"%s"}}' "$IP" "$FP" "$(cat /sys/class/net/eth0/address)" "$(cat /etc/ezyopn-plugin/token)" "$1" "$2" "$3"
I
}
sleep 3
ezy --enable-gluetun <<<"$(link)"
trap - EXIT ERR

echo
say "Done. The plugin is installed and off: continue in the app, under «VPN»." "Fatto. Il plugin è installato e spento: continua nell'app, in «VPN»."
if [ ! -e "/sys/class/net/tap${VM}i$N" ] || [[ "$(qm pending "$VM" 2>/dev/null)" =~ (new|del)\ $NIC: ]]; then
  say "The new card will work after OPNsense restarts: do it when the Internet can be down for a few minutes." "La scheda nuova sarà attiva dopo un riavvio di OPNsense: fallo quando Internet può mancare per qualche minuto."
else
  say "If the app says OPNsense does not see the new card yet, restart OPNsense when the Internet can be down for a few minutes." "Se l'app dice che OPNsense non vede ancora la scheda nuova, riavvia OPNsense quando Internet può mancare per qualche minuto."
fi
say "To remove the plugin, repeat this command and add: -- remove" "Per togliere il plugin, ripeti questo comando con in fondo: -- remove"
