#!/usr/bin/env bash
# Crea un LXC Debian con EzyOpn. Da eseguire nella shell del nodo Proxmox.
#   installa:  bash -c "$(curl -fsSL https://raw.githubusercontent.com/massan71/ezyopn/main/proxmox.sh)"
#   senza domande, configurazione dopo:  aggiungi  -- auto
#   aggiorna:  bash -c "$(curl -fsSL https://raw.githubusercontent.com/massan71/ezyopn/main/proxmox.sh)" -- update ID
set -euo pipefail

REPO=massan71/ezyopn
AUTO=
trap 'echo "Interrotto alla riga $LINENO: $BASH_COMMAND" >&2' ERR
die() { echo "Errore: $*" >&2; exit 1; }
ask() { local v; if [ -n "$AUTO" ]; then echo "$1: $2" >&2; echo "$2"; return; fi; read -rp "$1 [$2]: " v; echo "${v:-$2}"; }

prefer() { # prefer "nomi preferiti" disponibili...: il primo preferito che esiste, altrimenti il primo disponibile
  local want=$1 p; shift
  for p in $want; do [[ " $* " == *" $p "* ]] && { echo "$p"; return; }; done
  echo "${1:-}"
}

latest() { # etichetta dell'ultima release pubblicata, per esempio v0.24.1
  local t; t=$(curl -fsSL -o /dev/null -w '%{url_effective}' "https://github.com/$REPO/releases/latest") || die "GitHub non risponde"
  t=${t##*/}; [[ "$t" =~ ^v[0-9]+(\.[0-9]+)+$ ]] || die "nessuna release trovata"
  echo "$t"
}

deploy() { # scarica l'ultima release e la installa nel container $1
  local tmp tag; tag=$(latest); tmp=$(mktemp -d)
  # shellcheck disable=SC2064
  trap "rm -rf '$tmp'" EXIT
  echo "Scarico EzyOpn ${tag#v}..."
  curl -fsSL "https://github.com/$REPO/archive/refs/tags/$tag.tar.gz" -o "$tmp/e.tar.gz" || die "download non riuscito"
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
[ "${1:-}" = auto ] && AUTO=1
[ -n "$AUTO" ] || [ -t 0 ] || die "serve un terminale interattivo"

echo "EzyOpn: nuovo container LXC."
[ -n "$AUTO" ] || echo "Premi Invio per accettare i valori proposti."
ID=$(ask "ID del container" "$(pvesh get /cluster/nextid)")
[[ "$ID" =~ ^[0-9]+$ ]] || die "ID non valido"
if pct status "$ID" >/dev/null 2>&1 || qm status "$ID" >/dev/null 2>&1; then die "l'ID $ID è già in uso"; fi

mapfile -t BRIDGES < <(ip -o link show type bridge | awk -F': ' '$2 ~ /^vmbr/ {print $2}')
echo "Reti disponibili: ${BRIDGES[*]:-nessuna}"
BRIDGE=$(ask "Rete da cui si raggiunge OPNsense (la sua LAN)" "$(prefer "vmbr0" "${BRIDGES[@]:-vmbr0}")")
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
STORE=$(ask "Storage per il disco" "$(prefer "local-lvm local-zfs" "${STORES[@]}")")
[[ " ${STORES[*]} " == *" $STORE "* ]] || die "storage non valido"
TSTORE=$(pvesm status -content vztmpl | awk 'NR>1 && $3=="active" {print $1; exit}')
[ -n "$TSTORE" ] || die "nessuno storage accetta i template"

echo "Cerco il template Debian..."
pveam update >/dev/null || echo "Elenco dei template non aggiornato, uso quello presente."
ARCH=$(dpkg --print-architecture) # l'elenco contiene template per più processori
AVAILABLE=$(pveam available --section system | awk '{print $2}')
CREATED=
for DEB in 13 12; do # i Proxmox meno recenti elencano Debian 13 ma non sanno crearlo: in quel caso si usa la 12
  TEMPLATE=$(grep "^debian-$DEB-standard.*_$ARCH\.tar" <<<"$AVAILABLE" | sort -V | tail -n1 || true)
  [ -n "$TEMPLATE" ] || continue
  [[ "$(pveam list "$TSTORE")" == *"$TEMPLATE"* ]] || pveam download "$TSTORE" "$TEMPLATE" || { echo "Download di Debian $DEB non riuscito." >&2; continue; }
  echo "Creo il container $ID con Debian $DEB..."
  if pct create "$ID" "$TSTORE:vztmpl/$TEMPLATE" --hostname ezyopn --arch "$ARCH" --ostype debian --unprivileged 1 --features nesting=1 \
    --cores 1 --memory 512 --swap 256 --rootfs "$STORE:4" --net0 "$NET" --onboot 1; then CREATED=1; break; fi
  if pct status "$ID" >/dev/null 2>&1; then die "creazione interrotta: controlla il container $ID prima di riprovare"; fi
  echo "Debian $DEB non riuscita." >&2
done
[ -n "$CREATED" ] || die "container non creato. Il motivo è nelle righe qui sopra"
pct start "$ID" || die "il container $ID è stato creato ma non parte. Per il motivo: pct start $ID --debug"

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
if [ -n "$AUTO" ]; then
  echo "Fatto: container $ID creato, EzyOpn installato e ancora spento. Quando OPNsense è pronto:"
  echo "  pct exec $ID -- /usr/local/sbin/ezyopn --setup"
  exit
fi
pct exec "$ID" -- /usr/local/sbin/ezyopn --setup || true
echo
echo "Plugin facoltativo: quali app usa ogni dispositivo. Usa un container di servizio con 2 GB di memoria."
echo "Se non ti interessa premi Invio: EzyOpn funziona ugualmente e puoi aggiungerlo quando vuoi."
read -rp "Installo anche questo plugin? (s/N): " MORE
case "$MORE" in s|S|si|SI|sì) bash -c "$(curl -fsSL "https://raw.githubusercontent.com/$REPO/$(latest)/plugins/ntopng.sh")" || echo "Plugin non installato. EzyOpn funziona comunque." ;; esac
echo "Container $ID. Per rifare la configurazione: pct exec $ID -- /usr/local/sbin/ezyopn --setup"
