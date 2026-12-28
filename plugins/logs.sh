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
trap 'echo "Interrotto alla riga $LINENO: $BASH_COMMAND" >&2' ERR
die() { echo "Errore: $*" >&2; exit 1; }
ask() { local v; read -rp "$1 [$2]: " v; echo "${v:-$2}"; }
yes() { local v; read -rp "$1 (s/n): " v; [[ "${v,,}" =~ ^(s|si|sì|y)$ ]]; }
ezy() { pct exec "$EZY" -- /usr/local/sbin/ezyopn "$@"; }
mine() { [ "$(pct config "$CT" 2>/dev/null | awk '/^hostname/ {print $2}')" = ezyopn-logs ]; } # l'ID potrebbe essere stato riusato

[ "$(id -u)" = 0 ] || die "serve root"
command -v pct >/dev/null && command -v qm >/dev/null || die "esegui questo comando nella shell del nodo Proxmox"
[ -t 0 ] || die "serve un terminale interattivo"

EZY=
while read -r id; do
  if pct exec "$id" -- test -d /opt/ezyopn 2>/dev/null </dev/null; then EZY=$id; break; fi
done < <(pct list | awk 'NR>1 && $2=="running" {print $1}')

pieces() { # VictoriaLogs e l'agente, nel container $CT
  local tag; tag=$(curl -fsSL -o /dev/null -w '%{url_effective}' "https://github.com/$REPO/releases/latest"); tag=${tag##*/}
  [[ "$tag" =~ ^v[0-9]+(\.[0-9]+)+$ ]] || die "nessuna release trovata su GitHub"
  echo "Scarico VictoriaLogs ${VL#v}..."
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
  [ -r "$CONF" ] || die "il plugin non è installato su questo nodo"
  # shellcheck disable=SC1090
  . "$CONF"
  mine || die "il container $CT non è il plugin: non lo tocco. Se l'hai già eliminato a mano: rm $CONF"
  if [ "$1" = update ]; then pieces; echo "Fatto: plugin aggiornato, il registro resta."; exit; fi
  echo "Tolgo il registro: container ed eventi raccolti. EzyOpn e OPNsense restano come sono."
  yes "Procedo?" || exit 0
  [ -z "$EZY" ] || ezy --disable-logs || true
  pct stop "$CT" 2>/dev/null || true; pct destroy "$CT"; rm -f "$CONF"
  echo "Fatto."; exit
fi

[ ! -e "$CONF" ] || die "il plugin è già installato. In fondo al comando aggiungi: -- update per aggiornarlo, -- remove per toglierlo"
[ -n "$EZY" ] || die "non trovo un container acceso con EzyOpn"
[[ "$(ezy --help)" == *enable-logs* ]] || die "aggiorna prima EzyOpn, dall'app"
ARCH=$(dpkg --print-architecture); [[ "$ARCH" =~ ^(amd64|arm64)$ ]] || die "processore non supportato: $ARCH"
if [ "$(pct exec "$EZY" -- python3 -c 'import tomllib; print(tomllib.load(open("/etc/ezyopn/ezyopn.toml","rb"))["siem"].get("enabled", False))')" = True ]; then
  die "EzyOpn invia già gli eventi a un SIEM, e può usarne uno solo. Per passare al plugin metti enabled = false nella sezione [siem] di /etc/ezyopn/ezyopn.toml, nel container $EZY"
fi
FW=$(pct exec "$EZY" -- python3 -c 'import socket,tomllib,urllib.parse as u; print(socket.gethostbyname(u.urlsplit(tomllib.load(open("/etc/ezyopn/ezyopn.toml","rb"))["opnsense"]["url"]).hostname))') || die "non leggo l'indirizzo di OPNsense"
LINE=$(pct config "$EZY" | sed -n 's/^net0: //p') # stessa rete di EzyOpn
BRIDGE=$(grep -o 'bridge=[^,]*' <<<"$LINE" | cut -d= -f2); TAG=$(grep -o ',tag=[0-9]*' <<<"$LINE" || true)
[ -n "$BRIDGE" ] || die "non riconosco la rete del container $EZY"

FREE=$(awk '/MemAvailable/ {print int($2/1024)}' /proc/meminfo)
cat <<T

Plugin di EzyOpn: registro degli eventi, con ricerca. È facoltativo, EzyOpn funziona anche senza.

  Container   1 core, 512 MB di memoria, 8 GB di disco, sulla rete $BRIDGE. Memoria libera adesso: $FREE MB
  Cosa tiene  blocchi, allarmi e modifiche per 90 giorni, al massimo 4 GB. Si cambia dall'app
  Cosa no     i siti visitati e gli avvisi sui siti

T
[ "$FREE" -gt 700 ] || die "servono almeno 700 MB di memoria libera"
yes "Lo installo?" || exit 0
CT=$(ask "ID del nuovo container" "$(pvesh get /cluster/nextid)")
[[ "$CT" =~ ^[0-9]+$ ]] || die "ID non valido"
if pct status "$CT" >/dev/null 2>&1 || qm status "$CT" >/dev/null 2>&1; then die "l'ID $CT è già in uso"; fi
IP=$(ask "Indirizzo IP, per esempio ${FW%.*}.61/24, oppure dhcp" dhcp); NET="name=eth0,bridge=$BRIDGE$TAG,ip=$IP"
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
  if pct create "$CT" "$TSTORE:vztmpl/$TEMPLATE" --hostname ezyopn-logs --tags ezyopn --description "Plugin di EzyOpn per il registro degli eventi. Si usa dall app; per toglierlo: plugins/logs.sh -- remove" --arch "$ARCH" --ostype debian --unprivileged 1 --features nesting=1 \
    --cores 1 --memory 512 --swap 256 --rootfs "$STORE:8" --net0 "$NET" --onboot 1; then CREATED=1; break; fi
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

echo "Collego il plugin a EzyOpn..."
link() {
pct exec "$CT" -- sh -s <<'I'
set -eu
IP=$(ip -4 -o addr show eth0 | awk '{print $4}' | cut -d/ -f1 | head -n1)
FP=$(openssl x509 -in /etc/ezyopn-plugin/cert.pem -noout -fingerprint -sha256 | cut -d= -f2 | tr -d : | tr A-F a-f)
printf '{"url":"https://%s:3002","fingerprint":"%s","mac":"%s","token":"%s"}' "$IP" "$FP" "$(cat /sys/class/net/eth0/address)" "$(cat /etc/ezyopn-plugin/token)"
I
}
sleep 4
trap 'echo "Collegamento non riuscito. Per ripartire da capo ripeti il comando con in fondo: -- remove" >&2' ERR
ezy --enable-logs <<<"$(link)"
cat <<T

Fatto. Il registro è attivo: nell'app trovi la voce «Registro». I primi eventi arrivano in pochi secondi.
Raccoglie da adesso in poi. Per aggiornarlo o toglierlo, ripeti questo comando con in fondo: -- update oppure -- remove
T
