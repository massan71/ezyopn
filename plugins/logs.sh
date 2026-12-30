#!/usr/bin/env bash
# Plugin facoltativo di EzyOpn: un registro di blocchi, allarmi e modifiche, con ricerca, conservato in VictoriaLogs.
# VictoriaLogs resta chiuso in un container al servizio di EzyOpn: niente sito, niente password, si usa dall'app.
# Da eseguire nella shell del nodo Proxmox su cui gira EzyOpn.
#   installa:  bash -c "$(curl -fsSL https://raw.githubusercontent.com/massan71/ezyopn/main/plugins/logs.sh)"
#   aggiorna:  aggiungi  -- update
#   toglie:    aggiungi  -- remove
set -euo pipefail

REPO=massan71/ezyopn VL=v1.57.0   # la versione di VictoriaLogs provata con EzyOpn
CONF=/etc/ezyopn-logs.conf
# English by default; EZYOPN_LANG=it for Italian
t() { if [ "${EZYOPN_LANG:-en}" = it ]; then printf '%s' "$2"; else printf '%s' "$1"; fi; }
say() { t "$1" "$2"; echo; }
trap 'echo "$(t "Stopped at line" "Interrotto alla riga") $LINENO: $BASH_COMMAND" >&2' ERR
die() { echo "$(t "Error" "Errore"): $(t "$1" "$2")" >&2; exit 1; }
ask() { local v q; q=$(t "$1" "$2"); read -rp "$q [$3]: " v; echo "${v:-$3}"; }
yes() { local v; read -rp "$(t "$1 (y/n)" "$2 (s/n)"): " v; [[ "${v,,}" =~ ^(s|si|sì|y|yes)$ ]]; }
ezy() { pct exec "$EZY" -- /usr/local/sbin/ezyopn "$@"; }
mine() { [ "$(pct config "$CT" 2>/dev/null | awk '/^hostname/ {print $2}')" = ezyopn-logs ]; } # l'ID potrebbe essere stato riusato

[ "$(id -u)" = 0 ] || die "root is required" "serve root"
command -v pct >/dev/null && command -v qm >/dev/null || die "run this command in the shell of the Proxmox node" "esegui questo comando nella shell del nodo Proxmox"
[ -t 0 ] || die "an interactive terminal is required" "serve un terminale interattivo"

EZY=
while read -r id; do
  if pct exec "$id" -- test -d /opt/ezyopn 2>/dev/null </dev/null; then EZY=$id; break; fi
done < <(pct list | awk 'NR>1 && $2=="running" {print $1}')

pieces() { # VictoriaLogs e l'agente, nel container $CT
  local tag; tag=$(curl -fsSL -o /dev/null -w '%{url_effective}' "https://github.com/$REPO/releases/latest"); tag=${tag##*/}
  [[ "$tag" =~ ^v[0-9]+(\.[0-9]+)+$ ]] || die "no release found on GitHub" "nessuna release trovata su GitHub"
  say "Downloading VictoriaLogs ${VL#v}..." "Scarico VictoriaLogs ${VL#v}..."
  pct exec "$CT" -- sh -s -- "$VL" <<'I'
set -eu
A=$(dpkg --print-architecture) T=$(mktemp -d); trap 'rm -rf "$T"' EXIT; cd "$T"
N="victoria-logs-linux-$A-$1" U="https://github.com/VictoriaMetrics/VictoriaLogs/releases/download/$1"
curl -fsSL "$U/$N.tar.gz" -o "$N.tar.gz"
curl -fsSL "$U/${N}_checksums.txt" -o sums
grep -F "$N.tar.gz" sums > sum; [ -s sum ]
sha256sum -c sum >/dev/null || { echo "Il file scaricato non corrisponde alla sua impronta" >&2; exit 1; }
tar xzf "$N.tar.gz" victoria-logs-prod
install -m 0755 victoria-logs-prod /usr/local/bin/victoria-logs.nuovo; mv /usr/local/bin/victoria-logs.nuovo /usr/local/bin/victoria-logs
echo "${1#v}" > /etc/ezyopn-plugin/version
I
  { if [ -r plugins/logs-agent.py ]; then cat plugins/logs-agent.py; else curl -fsSL "https://raw.githubusercontent.com/$REPO/$tag/plugins/logs-agent.py"; fi; } |
    pct exec "$CT" -- sh -c 'cat > /tmp/agent.py && python3 -c "compile(open(\"/tmp/agent.py\").read(), \"agent\", \"exec\")" && install -m 0644 /tmp/agent.py /usr/local/lib/ezyopn-plugin/agent.py && rm /tmp/agent.py && systemctl daemon-reload && systemctl enable -q victoria-logs ezyopn-plugin && systemctl restart victoria-logs ezyopn-plugin'
}

if [ "${1:-}" = remove ] || [ "${1:-}" = update ]; then
  [ -r "$CONF" ] || die "the plugin is not installed on this node" "il plugin non è installato su questo nodo"
  # shellcheck disable=SC1090
  . "$CONF"
  mine || die "container $CT is not the plugin: leaving it alone. If you already deleted it by hand: rm $CONF" "il container $CT non è il plugin: non lo tocco. Se l'hai già eliminato a mano: rm $CONF"
  if [ "$1" = update ]; then pieces; say "Done: plugin updated, the log is kept." "Fatto: plugin aggiornato, il registro resta."; exit; fi
  say "Removing the log: container and collected events. EzyOpn and OPNsense stay as they are." "Tolgo il registro: container ed eventi raccolti. EzyOpn e OPNsense restano come sono."
  yes "Go ahead?" "Procedo?" || exit 0
  [ -z "$EZY" ] || [ -e /etc/ezyopn-splunk.conf ] || ezy --disable-logs || true # se ora il registro e' in Splunk, quello resta collegato
  pct stop "$CT" 2>/dev/null || true; pct destroy "$CT"; rm -f "$CONF"
  say "Done." "Fatto."; exit
fi

[ ! -e "$CONF" ] || die "the plugin is already installed. Add at the end of the command: -- update to update it, -- remove to remove it" "il plugin è già installato. In fondo al comando aggiungi: -- update per aggiornarlo, -- remove per toglierlo"
[ ! -e /etc/ezyopn-splunk.conf ] || die "the log is already in Splunk, and EzyOpn uses only one. To go back to VictoriaLogs remove Splunk first" "il registro è già in Splunk, ed EzyOpn ne usa uno solo. Per tornare a VictoriaLogs togli prima Splunk"
[ -n "$EZY" ] || die "no running container with EzyOpn found" "non trovo un container acceso con EzyOpn"
[[ "$(ezy --help)" == *enable-logs* ]] || die "update EzyOpn first, from the app" "aggiorna prima EzyOpn, dall'app"
ARCH=$(dpkg --print-architecture); [[ "$ARCH" =~ ^(amd64|arm64)$ ]] || die "unsupported processor: $ARCH" "processore non supportato: $ARCH"
if [ "$(pct exec "$EZY" -- python3 -c 'import tomllib; print(tomllib.load(open("/etc/ezyopn/ezyopn.toml","rb"))["siem"].get("enabled", False))')" = True ]; then
  die "EzyOpn already sends events to a SIEM, and it can only use one. To switch to the plugin set enabled = false in the [siem] section of /etc/ezyopn/ezyopn.toml, in container $EZY" "EzyOpn invia già gli eventi a un SIEM, e può usarne uno solo. Per passare al plugin metti enabled = false nella sezione [siem] di /etc/ezyopn/ezyopn.toml, nel container $EZY"
fi
FW=$(pct exec "$EZY" -- python3 -c 'import socket,tomllib,urllib.parse as u; print(socket.gethostbyname(u.urlsplit(tomllib.load(open("/etc/ezyopn/ezyopn.toml","rb"))["opnsense"]["url"]).hostname))') || die "cannot read the address of OPNsense" "non leggo l'indirizzo di OPNsense"
LINE=$(pct config "$EZY" | sed -n 's/^net0: //p') # stessa rete di EzyOpn
BRIDGE=$(grep -o 'bridge=[^,]*' <<<"$LINE" | cut -d= -f2); TAG=$(grep -o ',tag=[0-9]*' <<<"$LINE" || true)
[ -n "$BRIDGE" ] || die "cannot recognise the network of container $EZY" "non riconosco la rete del container $EZY"

FREE=$(awk '/MemAvailable/ {print int($2/1024)}' /proc/meminfo)
if [ "${EZYOPN_LANG:-en}" = it ]; then cat <<T

Plugin di EzyOpn: registro degli eventi, con ricerca. È facoltativo, EzyOpn funziona anche senza.

  Container   1 core, 512 MB di memoria, 8 GB di disco, sulla rete $BRIDGE. Memoria libera adesso: $FREE MB
  Cosa tiene  blocchi, allarmi e modifiche per 90 giorni, al massimo 4 GB. Si cambia dall'app
  Cosa no     i siti visitati e gli avvisi sui siti

T
else cat <<T

EzyOpn plugin: event log, with search. It is optional, EzyOpn works without it.

  Container   1 core, 512 MB of memory, 8 GB of disk, on network $BRIDGE. Free memory now: $FREE MB
  Keeps       blocks, alarms and changes for 90 days, 4 GB at most. You can change it from the app
  Does not    visited sites and site alerts

T
fi
[ "$FREE" -gt 700 ] || die "at least 700 MB of free memory is required" "servono almeno 700 MB di memoria libera"
yes "Install it?" "Lo installo?" || exit 0
CT=$(ask "ID of the new container" "ID del nuovo container" "$(pvesh get /cluster/nextid)")
[[ "$CT" =~ ^[0-9]+$ ]] || die "invalid ID" "ID non valido"
if pct status "$CT" >/dev/null 2>&1 || qm status "$CT" >/dev/null 2>&1; then die "ID $CT is already in use" "l'ID $CT è già in uso"; fi
IP=$(ask "IP address, for example ${FW%.*}.61/24, or dhcp" "Indirizzo IP, per esempio ${FW%.*}.61/24, oppure dhcp" dhcp); NET="name=eth0,bridge=$BRIDGE$TAG,ip=$IP"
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
  TEMPLATE=$(grep "^debian-$DEB-standard.*_$ARCH\.tar" <<<"$AVAILABLE" | sort -V | tail -n1 || true); [ -n "$TEMPLATE" ] || continue
  [[ "$(pveam list "$TSTORE")" == *"$TEMPLATE"* ]] || pveam download "$TSTORE" "$TEMPLATE" || continue
  say "Creating container $CT with Debian $DEB..." "Creo il container $CT con Debian $DEB..."
  if pct create "$CT" "$TSTORE:vztmpl/$TEMPLATE" --hostname ezyopn-logs --tags ezyopn --description "Plugin di EzyOpn per il registro degli eventi. Si usa dall app; per toglierlo: plugins/logs.sh -- remove" --arch "$ARCH" --ostype debian --unprivileged 1 --features nesting=1 \
    --cores 1 --memory 512 --swap 256 --rootfs "$STORE:8" --net0 "$NET" --onboot 1; then CREATED=1; break; fi
  if pct status "$CT" >/dev/null 2>&1; then die "creation interrupted: check container $CT before trying again" "creazione interrotta: controlla il container $CT prima di riprovare"; fi
done
[ -n "$CREATED" ] || die "container not created: the reason is in the lines above" "container non creato: il motivo è nelle righe qui sopra"
undo() { say "Installation failed. EzyOpn has not changed. To start over: pct stop $CT; pct destroy $CT" "Installazione non riuscita. EzyOpn non è cambiato. Per ripartire da capo: pct stop $CT; pct destroy $CT" >&2; }
trap 'echo "$(t "Stopped at line" "Interrotto alla riga") $LINENO: $BASH_COMMAND" >&2; undo' ERR
pct start "$CT"
for i in $(seq 30); do
  pct exec "$CT" -- sh -c "ip -4 addr show eth0 | grep -q 'inet '" 2>/dev/null && break
  [ "$i" -lt 30 ] || { undo; die "the container did not get an address" "il container non ha ricevuto un indirizzo"; }
  sleep 2
done

say "Preparing the container..." "Preparo il container..."
pct exec "$CT" -- sh -s <<'I'
set -eu
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq ca-certificates curl openssl python3 >/dev/null
useradd --system --home-dir /var/lib/victoria-logs --shell /usr/sbin/nologin vlogs
D=/etc/ezyopn-plugin; mkdir -p $D /usr/local/lib/ezyopn-plugin; chmod 700 $D; umask 077
echo DAYS=90 > $D/days
openssl rand -hex 32 > $D/token
openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj /CN=ezyopn-logs -keyout $D/key.pem -out $D/cert.pem 2>/dev/null
cat > /etc/systemd/system/victoria-logs.service <<'U'
[Unit]
Description=VictoriaLogs, registro degli eventi di EzyOpn
After=network.target

[Service]
User=vlogs
StateDirectory=victoria-logs
StateDirectoryMode=0700
EnvironmentFile=/etc/ezyopn-plugin/days
# risponde solo dentro questo container
ExecStart=/usr/local/bin/victoria-logs -storageDataPath=/var/lib/victoria-logs -httpListenAddr=127.0.0.1:9428 -retentionPeriod=${DAYS}d -retention.maxDiskSpaceUsageBytes=4GiB -memory.allowedBytes=128MiB -loggerLevel=WARN
Restart=always
RestartSec=5
NoNewPrivileges=yes

[Install]
WantedBy=multi-user.target
U
cat > /etc/systemd/system/ezyopn-plugin.service <<'U'
[Unit]
Description=Plugin di EzyOpn per il registro degli eventi
After=network-online.target victoria-logs.service
Wants=network-online.target

[Service]
ExecStart=/usr/bin/python3 -B /usr/local/lib/ezyopn-plugin/agent.py
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
U
chmod 644 /etc/systemd/system/victoria-logs.service /etc/systemd/system/ezyopn-plugin.service
I
pieces
printf 'CT=%s\n' "$CT" > "$CONF"

say "Connecting the plugin to EzyOpn..." "Collego il plugin a EzyOpn..."
link() {
pct exec "$CT" -- sh -s <<'I'
set -eu
IP=$(ip -4 -o addr show eth0 | awk '{print $4}' | cut -d/ -f1 | head -n1)
FP=$(openssl x509 -in /etc/ezyopn-plugin/cert.pem -noout -fingerprint -sha256 | cut -d= -f2 | tr -d : | tr A-F a-f)
printf '{"url":"https://%s:3002","fingerprint":"%s","mac":"%s","token":"%s"}' "$IP" "$FP" "$(cat /sys/class/net/eth0/address)" "$(cat /etc/ezyopn-plugin/token)"
I
}
sleep 4
trap 'say "Connection failed. To start over repeat the command and add: -- remove" "Collegamento non riuscito. Per ripartire da capo ripeti il comando con in fondo: -- remove" >&2' ERR
ezy --enable-logs <<<"$(link)"
if [ "${EZYOPN_LANG:-en}" = it ]; then cat <<T

Fatto. Il registro è attivo: nell'app trovi la voce «Registro». I primi eventi arrivano in pochi secondi.
Raccoglie da adesso in poi. Per aggiornarlo o toglierlo, ripeti questo comando con in fondo: -- update oppure -- remove
T
else cat <<T

Done. The log is active: in the app you will find «Log». The first events arrive in a few seconds.
It collects from now on. To update or remove it, repeat this command and add: -- update or -- remove
T
fi
