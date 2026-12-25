#!/usr/bin/env bash
# Crea un LXC Debian con EzyOpn. Da eseguire nella shell del nodo Proxmox.
#   installa:  bash -c "$(curl -fsSL https://raw.githubusercontent.com/massan71/ezyopn/main/proxmox.sh)"
#   aggiorna:  bash -c "$(curl -fsSL https://raw.githubusercontent.com/massan71/ezyopn/main/proxmox.sh)" -- update ID
set -euo pipefail

REPO=massan71/ezyopn
VERSION=v0.3.0
die() { echo "Errore: $*" >&2; exit 1; }
ask() { local v; read -rp "$1 [$2]: " v; echo "${v:-$2}"; }

deploy() { # scarica la versione indicata e la installa nel container $1
  local tmp; tmp=$(mktemp -d)
  # shellcheck disable=SC2064
  trap "rm -rf '$tmp'" EXIT
  echo "Scarico EzyOpn $VERSION..."
  curl -fsSL "https://github.com/$REPO/archive/refs/tags/$VERSION.tar.gz" -o "$tmp/e.tar.gz" || die "download non riuscito"
  pct exec "$1" -- sh -c 'rm -rf /root/ezyopn-src && mkdir -p /root/ezyopn-src'
  pct push "$1" "$tmp/e.tar.gz" /root/ezyopn-src/e.tar.gz
  pct exec "$1" -- sh -c 'cd /root/ezyopn-src && tar xzf e.tar.gz --strip-components=1 && ./install.sh && cd / && rm -rf /root/ezyopn-src'
}

[ "$(id -u)" = 0 ] || die "serve root"
command -v pct >/dev/null && command -v pveam >/dev/null || die "esegui questo comando nella shell del nodo Proxmox"

if [ "${1:-}" = update ]; then
  [[ "${2:-}" =~ ^[0-9]+$ ]] || die "indica l'ID del container, per esempio: update 105"
  pct exec "$2" -- test -d /opt/ezyopn || die "EzyOpn non è nel container $2, oppure il container è spento"
  deploy "$2"
  exit
fi
[ -t 0 ] || die "serve un terminale interattivo"

echo "EzyOpn: nuovo container LXC. Premi Invio per accettare i valori proposti."
ID=$(ask "ID del container" "$(pvesh get /cluster/nextid)")
[[ "$ID" =~ ^[0-9]+$ ]] || die "ID non valido"
if pct status "$ID" >/dev/null 2>&1 || qm status "$ID" >/dev/null 2>&1; then die "l'ID $ID è già in uso"; fi

mapfile -t BRIDGES < <(ip -o link show type bridge | awk -F': ' '$2 ~ /^vmbr/ {print $2}')
echo "Reti disponibili: ${BRIDGES[*]:-nessuna}"
BRIDGE=$(ask "Rete da cui si raggiunge OPNsense (la sua LAN)" "${BRIDGES[0]:-vmbr0}")
ip link show "$BRIDGE" >/dev/null 2>&1 || die "la rete $BRIDGE non esiste"
IP=$(ask "Indirizzo IP, per esempio 192.168.1.10/24, oppure dhcp" dhcp)
NET="name=eth0,bridge=$BRIDGE,ip=$IP"
if [ "$IP" != dhcp ]; then
  [[ "$IP" =~ ^[0-9.]+/[0-9]+$ ]] || die "indirizzo non valido"
  GW=$(ask "Gateway (di solito OPNsense)" "${IP%.*}.1")
  [[ "$GW" =~ ^[0-9.]+$ ]] || die "gateway non valido"
  NET+=",gw=$GW"
fi

mapfile -t STORES < <(pvesm status -content rootdir | awk 'NR>1 && $3=="active" {print $1}')
[ "${#STORES[@]}" -gt 0 ] || die "nessuno storage accetta container"
echo "Storage disponibili: ${STORES[*]}"
STORE=$(ask "Storage per il disco" "${STORES[0]}")
[[ " ${STORES[*]} " == *" $STORE "* ]] || die "storage non valido"
TSTORE=$(pvesm status -content vztmpl | awk 'NR>1 && $3=="active" {print $1; exit}')
[ -n "$TSTORE" ] || die "nessuno storage accetta i template"

echo "Cerco il template Debian..."
pveam update >/dev/null || echo "Elenco dei template non aggiornato, uso quello presente."
TEMPLATE=$(pveam available --section system | awk '$2 ~ /^debian-1[23]-standard/ {print $2}' | sort -V | tail -n1)
[ -n "$TEMPLATE" ] || die "template Debian 12 o 13 non trovato"
[[ "$(pveam list "$TSTORE")" == *"$TEMPLATE"* ]] || pveam download "$TSTORE" "$TEMPLATE"

pct create "$ID" "$TSTORE:vztmpl/$TEMPLATE" --hostname ezyopn --ostype debian --unprivileged 1 --features nesting=1 \
  --cores 1 --memory 512 --swap 256 --rootfs "$STORE:4" --net0 "$NET" --onboot 1
pct start "$ID"

echo "Attendo la rete del container..."
for i in $(seq 30); do
  pct exec "$ID" -- sh -c "ip -4 addr show eth0 | grep -q 'inet '" 2>/dev/null && break
  [ "$i" -lt 30 ] || die "il container $ID non ha ricevuto un indirizzo. Controlla la rete $BRIDGE, poi eliminalo e riprova"
  sleep 2
done
if ! pct exec "$ID" -- sh -c 'command -v python3 && command -v openssl' >/dev/null; then
  pct exec "$ID" -- sh -c 'apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq python3 openssl' >/dev/null \
    || die "il container $ID non riesce a installare Python: controlla che esca su Internet"
fi
deploy "$ID"
pct exec "$ID" -- /usr/local/sbin/ezyopn --setup || true
echo "Container $ID. Per rifare la configurazione: pct exec $ID -- /usr/local/sbin/ezyopn --setup"
