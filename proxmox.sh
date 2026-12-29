#!/usr/bin/env bash
# Crea un LXC Debian con EzyOpn. Da eseguire nella shell del nodo Proxmox.
#   installa:  bash -c "$(curl -fsSL https://raw.githubusercontent.com/massan71/ezyopn/main/proxmox.sh)"
#   senza domande, configurazione dopo:  aggiungi  -- auto
#   aggiorna:  bash -c "$(curl -fsSL https://raw.githubusercontent.com/massan71/ezyopn/main/proxmox.sh)" -- update ID
set -euo pipefail

REPO=massan71/ezyopn
AUTO=
# English by default; EZYOPN_LANG=it for Italian
t() { if [ "${EZYOPN_LANG:-en}" = it ]; then printf '%s' "$2"; else printf '%s' "$1"; fi; }
say() { t "$1" "$2"; echo; }
trap 'echo "$(t "Stopped at line" "Interrotto alla riga") $LINENO: $BASH_COMMAND" >&2' ERR
die() { echo "$(t "Error" "Errore"): $(t "$1" "$2")" >&2; exit 1; }
ask() { local v q; q=$(t "$1" "$2"); if [ -n "$AUTO" ]; then echo "$q: $3" >&2; echo "$3"; return; fi; read -rp "$q [$3]: " v; echo "${v:-$3}"; }

prefer() { # prefer "nomi preferiti" disponibili...: il primo preferito che esiste, altrimenti il primo disponibile
  local want=$1 p; shift
  for p in $want; do [[ " $* " == *" $p "* ]] && { echo "$p"; return; }; done
  echo "${1:-}"
}

latest() { # etichetta dell'ultima release pubblicata, per esempio v0.24.1
  local t; t=$(curl -fsSL -o /dev/null -w '%{url_effective}' "https://github.com/$REPO/releases/latest") || die "GitHub is not responding" "GitHub non risponde"
  t=${t##*/}; [[ "$t" =~ ^v[0-9]+(\.[0-9]+)+$ ]] || die "no release found" "nessuna release trovata"
  echo "$t"
}

deploy() { # scarica l'ultima release e la installa nel container $1
  local tmp tag; tag=$(latest); tmp=$(mktemp -d)
  # shellcheck disable=SC2064
  trap "rm -rf '$tmp'" EXIT
  say "Downloading EzyOpn ${tag#v}..." "Scarico EzyOpn ${tag#v}..."
  curl -fsSL "https://github.com/$REPO/archive/refs/tags/$tag.tar.gz" -o "$tmp/e.tar.gz" || die "download failed" "download non riuscito"
  pct exec "$1" -- sh -c 'rm -rf /root/ezyopn-src && mkdir -p /root/ezyopn-src'
  pct push "$1" "$tmp/e.tar.gz" /root/ezyopn-src/e.tar.gz
  pct exec "$1" -- sh -c 'cd /root/ezyopn-src && tar xzf e.tar.gz --strip-components=1 && ./install.sh && cd / && rm -rf /root/ezyopn-src'
}

[ "$(id -u)" = 0 ] || die "root is required" "serve root"
command -v pct >/dev/null && command -v pveam >/dev/null || die "run this command in the shell of the Proxmox node" "esegui questo comando nella shell del nodo Proxmox"

if [ "${1:-}" = update ]; then
  [[ "${2:-}" =~ ^[0-9]+$ ]] || die "give the container ID, for example: update 105" "indica l'ID del container, per esempio: update 105"
  pct exec "$2" -- test -d /opt/ezyopn || die "EzyOpn is not in container $2, or the container is off" "EzyOpn non è nel container $2, oppure il container è spento"
  deploy "$2"
  exit
fi
[ "${1:-}" = auto ] && AUTO=1
[ -n "$AUTO" ] || [ -t 0 ] || die "an interactive terminal is required" "serve un terminale interattivo"

say "EzyOpn: new LXC container." "EzyOpn: nuovo container LXC."
[ -n "$AUTO" ] || say "Press Enter to accept the suggested values." "Premi Invio per accettare i valori proposti."
ID=$(ask "Container ID" "ID del container" "$(pvesh get /cluster/nextid)")
[[ "$ID" =~ ^[0-9]+$ ]] || die "invalid ID" "ID non valido"
if pct status "$ID" >/dev/null 2>&1 || qm status "$ID" >/dev/null 2>&1; then die "ID $ID is already in use" "l'ID $ID è già in uso"; fi

mapfile -t BRIDGES < <(ip -o link show type bridge | awk -F': ' '$2 ~ /^vmbr/ {print $2}')
say "Available networks: ${BRIDGES[*]:-none}" "Reti disponibili: ${BRIDGES[*]:-nessuna}"
BRIDGE=$(ask "Network that reaches OPNsense (its LAN)" "Rete da cui si raggiunge OPNsense (la sua LAN)" "$(prefer "vmbr0" "${BRIDGES[@]:-vmbr0}")")
ip link show "$BRIDGE" >/dev/null 2>&1 || die "network $BRIDGE does not exist" "la rete $BRIDGE non esiste"
IP=$(ask "IP address, for example 192.168.1.10/24, or dhcp" "Indirizzo IP, per esempio 192.168.1.10/24, oppure dhcp" dhcp)
NET="name=eth0,bridge=$BRIDGE,ip=$IP"
if [ "$IP" != dhcp ]; then
  [[ "$IP" =~ ^[0-9.]+/[0-9]+$ ]] || die "invalid address" "indirizzo non valido"
  GW=$(ask "Gateway (usually OPNsense)" "Gateway (di solito OPNsense)" "${IP%.*}.1")
  [[ "$GW" =~ ^[0-9.]+$ ]] || die "invalid gateway" "gateway non valido"
  NET+=",gw=$GW"
fi

mapfile -t STORES < <(pvesm status -content rootdir | awk 'NR>1 && $3=="active" {print $1}')
[ "${#STORES[@]}" -gt 0 ] || die "no storage accepts containers" "nessuno storage accetta container"
say "Available storage: ${STORES[*]}" "Storage disponibili: ${STORES[*]}"
STORE=$(ask "Storage for the disk" "Storage per il disco" "$(prefer "local-lvm local-zfs" "${STORES[@]}")")
[[ " ${STORES[*]} " == *" $STORE "* ]] || die "invalid storage" "storage non valido"
TSTORE=$(pvesm status -content vztmpl | awk 'NR>1 && $3=="active" {print $1; exit}')
[ -n "$TSTORE" ] || die "no storage accepts templates" "nessuno storage accetta i template"

say "Looking for the Debian template..." "Cerco il template Debian..."
pveam update >/dev/null || say "Template list not refreshed, using the current one." "Elenco dei template non aggiornato, uso quello presente."
ARCH=$(dpkg --print-architecture) # l'elenco contiene template per più processori
AVAILABLE=$(pveam available --section system | awk '{print $2}')
CREATED=
for DEB in 13 12; do # i Proxmox meno recenti elencano Debian 13 ma non sanno crearlo: in quel caso si usa la 12
  TEMPLATE=$(grep "^debian-$DEB-standard.*_$ARCH\.tar" <<<"$AVAILABLE" | sort -V | tail -n1 || true)
  [ -n "$TEMPLATE" ] || continue
  [[ "$(pveam list "$TSTORE")" == *"$TEMPLATE"* ]] || pveam download "$TSTORE" "$TEMPLATE" || { say "Download of Debian $DEB failed." "Download di Debian $DEB non riuscito." >&2; continue; }
  say "Creating container $ID with Debian $DEB..." "Creo il container $ID con Debian $DEB..."
  if pct create "$ID" "$TSTORE:vztmpl/$TEMPLATE" --hostname ezyopn --arch "$ARCH" --ostype debian --unprivileged 1 --features nesting=1 \
    --cores 1 --memory 512 --swap 256 --rootfs "$STORE:4" --net0 "$NET" --onboot 1; then CREATED=1; break; fi
  if pct status "$ID" >/dev/null 2>&1; then die "creation interrupted: check container $ID before trying again" "creazione interrotta: controlla il container $ID prima di riprovare"; fi
  say "Debian $DEB failed." "Debian $DEB non riuscita." >&2
done
[ -n "$CREATED" ] || die "container not created. The reason is in the lines above" "container non creato. Il motivo è nelle righe qui sopra"
pct start "$ID" || die "container $ID was created but does not start. To see why: pct start $ID --debug" "il container $ID è stato creato ma non parte. Per il motivo: pct start $ID --debug"

say "Waiting for the container's network..." "Attendo la rete del container..."
for i in $(seq 30); do
  pct exec "$ID" -- sh -c "ip -4 addr show eth0 | grep -q 'inet '" 2>/dev/null && break
  [ "$i" -lt 30 ] || die "container $ID did not get an address. Check network $BRIDGE, then delete it and try again" "il container $ID non ha ricevuto un indirizzo. Controlla la rete $BRIDGE, poi eliminalo e riprova"
  sleep 2
done
if ! pct exec "$ID" -- sh -c 'command -v python3 && command -v openssl' >/dev/null; then
  pct exec "$ID" -- sh -c 'apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq python3 openssl' >/dev/null \
    || die "container $ID cannot install Python: check that it can reach the Internet" "il container $ID non riesce a installare Python: controlla che esca su Internet"
fi
deploy "$ID"
if [ -n "$AUTO" ]; then
  say "Done: container $ID created, EzyOpn installed and still off. When OPNsense is ready:" "Fatto: container $ID creato, EzyOpn installato e ancora spento. Quando OPNsense è pronto:"
  echo "  pct exec $ID -- /usr/local/sbin/ezyopn --setup"
  exit
fi
pct exec "$ID" -- /usr/local/sbin/ezyopn --setup || true
echo
read -rp "$(t "See the optional plugins now? (y/N): " "Vuoi vedere adesso i plugin facoltativi? (s/N): ")" MORE
case "$MORE" in s|S|si|SI|sì|y|Y|yes) bash -c "$(curl -fsSL "https://raw.githubusercontent.com/$REPO/$(latest)/plugins.sh")" || true ;; esac
say "Container $ID. To run the setup again: pct exec $ID -- /usr/local/sbin/ezyopn --setup" "Container $ID. Per rifare la configurazione: pct exec $ID -- /usr/local/sbin/ezyopn --setup"
