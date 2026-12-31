#!/usr/bin/env bash
# Plugin facoltativo di EzyOpn: il registro di blocchi, allarmi e modifiche, conservato in Splunk Enterprise.
# Splunk sta in un container suo: EzyOpn ci scrive e ci cerca, e tu lo apri dal browser. Il programma e la licenza sono di Splunk: lo scarichi con il tuo account.
# E' l'alternativa al registro leggero con VictoriaLogs (logs.sh): EzyOpn ne usa uno solo. Se c'e' gia' quello, i suoi eventi si copiano e il suo container si toglie solo alla fine.
# Da eseguire nella shell del nodo Proxmox su cui gira EzyOpn.
#   installa:  bash -c "$(curl -fsSL https://raw.githubusercontent.com/massan71/ezyopn/main/plugins/splunk.sh)"
#   aggiorna:  aggiungi  -- update
#   toglie:    aggiungi  -- remove
#   collega Claude, con l'app «Splunk MCP Server»:  aggiungi  -- claude
#   ricopia gli eventi del vecchio registro, se si era interrotto:  aggiungi  -- copy
set -euo pipefail

REPO=massan71/ezyopn CONF=/etc/ezyopn-splunk.conf OLDCONF=/etc/ezyopn-logs.conf
MOST=350000000   # gli eventi vecchi copiati: sotto i 500 MB al giorno della licenza di prova
# English by default; EZYOPN_LANG=it for Italian
t() { if [ "${EZYOPN_LANG:-en}" = it ]; then printf '%s' "$2"; else printf '%s' "$1"; fi; }
say() { t "$1" "$2"; echo; }
trap 'echo "$(t "Stopped at line" "Interrotto alla riga") $LINENO: $BASH_COMMAND" >&2' ERR
die() { echo "$(t "Error" "Errore"): $(t "$1" "$2")" >&2; exit 1; }
ask() { local v q; q=$(t "$1" "$2"); read -rp "$q [$3]: " v; echo "${v:-$3}"; }
yes() { local v; read -rp "$(t "$1 (y/n)" "$2 (s/n)"): " v; [[ "${v,,}" =~ ^(s|si|sì|y|yes)$ ]]; }
ezy() { pct exec "$EZY" -- /usr/local/sbin/ezyopn "$@"; }
named() { [ "$(pct config "$1" 2>/dev/null | awk '/^hostname/ {print $2}')" = "$2" ]; } # l'ID potrebbe essere stato riusato
again() { echo "  bash -c \"\$(curl -fsSL https://raw.githubusercontent.com/$REPO/main/plugins.sh)\" -- $1 splunk"; } # il comando per tornarci sopra
agent() { pct exec "$CT" -- python3 -B /usr/local/lib/ezyopn-plugin/agent.py "$@"; }

[ "$(id -u)" = 0 ] || die "root is required" "serve root"
command -v pct >/dev/null && command -v qm >/dev/null || die "run this command in the shell of the Proxmox node" "esegui questo comando nella shell del nodo Proxmox"
[ -t 0 ] || die "an interactive terminal is required" "serve un terminale interattivo"

EZY=
while read -r id; do
  if pct exec "$id" -- test -d /opt/ezyopn 2>/dev/null </dev/null; then EZY=$id; break; fi
done < <(pct list | awk 'NR>1 && $2=="running" {print $1}')
CT='' OLD=''
# shellcheck disable=SC1090
if [ -r "$CONF" ]; then . "$CONF"; fi
if [ -r "$OLDCONF" ]; then
  OLD=$(sed -n 's/^CT=//p' "$OLDCONF")
  if [[ ! "$OLD" =~ ^[0-9]+$ ]] || ! named "$OLD" ezyopn-logs; then OLD=; fi
fi

LINK=
link() { # il collegamento di Splunk: si copia dal suo sito, dopo l'accesso
  local v
  if [ "${EZYOPN_LANG:-en}" = it ]; then cat <<T

Splunk si scarica dal suo sito, con il tuo account gratuito:
  1. apri  https://www.splunk.com/en_us/download/splunk-enterprise.html  e accedi
  2. scegli Linux, poi alla riga .deb premi «Copy wget link»
  3. incolla qui quello che ha copiato
T
  else cat <<T

Splunk is downloaded from its own site, with your free account:
  1. open  https://www.splunk.com/en_us/download/splunk-enterprise.html  and sign in
  2. choose Linux, then on the .deb row press «Copy wget link»
  3. paste here what it copied
T
  fi
  read -rp "> " v
  [ -n "$v" ] || return 0
  LINK=$(grep -oE 'https://download\.splunk\.com/products/splunk/releases/[0-9.]+/linux/splunk-[0-9.]+-[0-9a-f]+-linux-amd64\.deb' <<<"$v" | head -n1 || true)
  [ -n "$LINK" ] || die "this is not the link of Splunk Enterprise for Linux, .deb" "non è il collegamento di Splunk Enterprise per Linux, .deb"
}
get() { # scarica il pacchetto nel container e ne verifica l'impronta
  say "Downloading Splunk, about 1.5 GB: it takes a few minutes..." "Scarico Splunk, circa 1,5 GB: ci vuole qualche minuto..."
  pct exec "$CT" -- sh -s -- "$LINK" <<'I'
set -eu
rm -rf /var/tmp/splunk; mkdir -p /var/tmp/splunk; cd /var/tmp/splunk
curl -fsSL "$1" -o splunk.deb
curl -fsSL "$1.sha512" -o sums
WANT=$(grep -oE '[0-9a-f]{128}' sums | head -n1); HAVE=$(sha512sum splunk.deb | cut -d' ' -f1)
[ -n "$WANT" ] && [ "$WANT" = "$HAVE" ] || { echo "Il file scaricato non corrisponde alla sua impronta" >&2; rm -rf /var/tmp/splunk; exit 1; }
I
}
pieces() { # l'agente, dall'ultima versione pubblicata
  local tag; tag=$(curl -fsSL -o /dev/null -w '%{url_effective}' "https://github.com/$REPO/releases/latest"); tag=${tag##*/}
  [[ "$tag" =~ ^v[0-9]+(\.[0-9]+)+$ ]] || die "no release found on GitHub" "nessuna release trovata su GitHub"
  { if [ -r plugins/splunk-agent.py ]; then cat plugins/splunk-agent.py; else curl -fsSL "https://raw.githubusercontent.com/$REPO/$tag/plugins/splunk-agent.py"; fi; } |
    pct exec "$CT" -- sh -c 'cat > /tmp/agent.py && python3 -c "compile(open(\"/tmp/agent.py\").read(), \"agent\", \"exec\")" && install -m 0644 /tmp/agent.py /usr/local/lib/ezyopn-plugin/agent.py && rm /tmp/agent.py'
}
ready() { # aspetta che Splunk riceva eventi e risponda alle ricerche
  say "Starting Splunk: the first time it takes a few minutes..." "Avvio Splunk: la prima volta ci vuole qualche minuto..."
  if ! pct exec "$CT" -- sh -s <<'I'
systemctl restart splunk || exit 1
for i in $(seq 90); do
  if curl -fsk -o /dev/null -m 5 https://127.0.0.1:8088/services/collector/health && [ "$(curl -sk -o /dev/null -m 5 -w '%{http_code}' https://127.0.0.1:8089/services/server/info)" != 000 ]; then exit 0; fi
  sleep 4
done
exit 1
I
  then
    say "Splunk did not start. Its last messages:" "Splunk non è partito. I suoi ultimi messaggi:" >&2
    pct exec "$CT" -- sh -c 'journalctl -u splunk -n 15 --no-pager; tail -n 15 /opt/splunk/var/log/splunk/splunkd.log 2>/dev/null' >&2 || true
    return 1
  fi
}

hour() { # la stessa ora di casa di EzyOpn: senza, le giornate di Splunk seguono l'ora UTC
  local z
  [ -n "$EZY" ] || return 0
  z=$(pct exec "$EZY" -- python3 -c 'import tomllib; print(tomllib.load(open("/etc/ezyopn/ezyopn.toml","rb")).get("control",{}).get("timezone","Europe/Rome"))' </dev/null) || return 0
  [[ "$z" =~ ^[A-Za-z0-9_+-]+(/[A-Za-z0-9_+-]+)*$ ]] || return 0
  pct exec "$CT" -- sh -s -- "$z" <<'I' || say "The time zone was not set: Splunk keeps its own." "Il fuso orario non è cambiato: Splunk tiene il suo."
set -eu
[ -e "/usr/share/zoneinfo/$1" ] || { apt-get update -qq; DEBIAN_FRONTEND=noninteractive apt-get install -y -qq tzdata >/dev/null; }
[ -e "/usr/share/zoneinfo/$1" ]
ln -sfn "/usr/share/zoneinfo/$1" /etc/localtime; echo "$1" > /etc/timezone
I
}

copy() { # gli eventi di VictoriaLogs, dal giorno piu' recente, finche' c'e' posto nella licenza
  local now d a z n sum=0 empty=0
  [ -n "$OLD" ] || return 0
  pct exec "$OLD" -- systemctl is-active -q victoria-logs || { say "The old log is not running: turn on container $OLD, then run:" "Il vecchio registro è fermo: accendi il container $OLD, poi esegui:"; again copy; return 1; }
  say "Copying the events of the old log..." "Copio gli eventi del vecchio registro..."
  now=$(pct exec "$OLD" -- cat /etc/ezyopn-plugin/moved 2>/dev/null </dev/null || true)
  [[ "$now" =~ ^[0-9]+$ ]] || now=$(date +%s)
  z=$now
  for d in $(seq 365); do
    if pct exec "$OLD" -- test -e "/etc/ezyopn-plugin/copied-$d" </dev/null; then z=$((z - 86400)); empty=0; continue; fi # una copia ripresa non fa doppioni
    a=$((z - 86400))
    n=$(pct exec "$OLD" -- curl -fsS http://127.0.0.1:9428/select/logsql/query --data-urlencode 'query=*' -d "start=$a" -d "end=$z" </dev/null | agent --import) || { say "Copy interrupted. To resume it:" "Copia interrotta. Per riprenderla:"; again copy; return 1; }
    pct exec "$OLD" -- touch "/etc/ezyopn-plugin/copied-$d" </dev/null
    [[ "$n" =~ ^[0-9]+$ ]] || n=0
    if [ "$n" = 0 ]; then empty=$((empty + 1)); [ "$empty" -lt 10 ] || break; else empty=0; echo "  $(date -d "@$a" +%d/%m)  $((n / 1000000)) MB"; fi
    sum=$((sum + n)); z=$a
    if [ "$sum" -gt "$MOST" ]; then
      say "Older events stay behind: copying them all today would exceed the daily limit of the trial license. Tomorrow you can go on with:" "Gli eventi più vecchi restano indietro: copiarli tutti oggi supererebbe il limite giornaliero della licenza di prova. Domani puoi continuare con:"; again copy
      return 1
    fi
  done
  return 0
}
bury() { # toglie il vecchio container
  say "The old log (container $OLD, VictoriaLogs) is no longer needed: its events are now in Splunk." "Il vecchio registro (container $OLD, VictoriaLogs) non serve più: i suoi eventi ora sono in Splunk."
  if yes "Delete container $OLD?" "Elimino il container $OLD?"; then
    pct stop "$OLD" 2>/dev/null || true; pct destroy "$OLD"; rm -f "$OLDCONF"; OLD=
  else say "It stays. To delete it later:" "Resta. Per eliminarlo più avanti:"; again copy; fi
}

case "${1:-}" in
remove)
  [ -n "$CT" ] || die "the plugin is not installed on this node" "il plugin non è installato su questo nodo"
  named "$CT" ezyopn-splunk || die "container $CT is not the plugin: leaving it alone. If you already deleted it by hand: rm $CONF" "il container $CT non è il plugin: non lo tocco. Se l'hai già eliminato a mano: rm $CONF"
  say "Removing Splunk: container, collected events and everything you created in it. EzyOpn and OPNsense stay as they are." "Tolgo Splunk: container, eventi raccolti e tutto ciò che ci hai creato dentro. EzyOpn e OPNsense restano come sono."
  yes "Go ahead?" "Procedo?" || exit 0
  [ -z "$EZY" ] || ezy --disable-logs || true
  pct stop "$CT" 2>/dev/null || true; pct destroy "$CT"; rm -f "$CONF"
  say "Done." "Fatto."; exit ;;
update|copy|claude)
  [ -n "$CT" ] || die "the plugin is not installed on this node" "il plugin non è installato su questo nodo"
  named "$CT" ezyopn-splunk || die "container $CT is not the plugin: leaving it alone. If you already deleted it by hand: rm $CONF" "il container $CT non è il plugin: non lo tocco. Se l'hai già eliminato a mano: rm $CONF"
  if [ "$1" = copy ]; then
    [ -n "$OLD" ] || die "there is no old log left to copy" "non c'è più un vecchio registro da copiare"
    if copy; then bury; fi
    exit
  fi
  if [ "$1" = claude ]; then
    pct exec "$CT" -- test -d /opt/splunk/etc/apps/Splunk_MCP_Server </dev/null || die "first install the «Splunk MCP Server» app in Splunk: Apps, Find More Apps. Then repeat this command" "prima installa l'app «Splunk MCP Server» in Splunk: Apps, Find More Apps. Poi ripeti questo comando"
    read -rsp "$(t "Password of the Splunk user admin (it is not shown, nor kept): " "Password dell'utente admin di Splunk (non si vede e non si conserva): ")" PW; echo
    [ -n "$PW" ] || die "no password: nothing changed" "nessuna password: non è cambiato niente"
    pieces; hour
    agent --claude; ready
    FP=$(agent --claude-user <<<"$PW"); PW=
    pct exec "$CT" -- systemctl restart ezyopn-plugin
    ADDR=$(pct exec "$CT" -- sh -c "ip -4 -o addr show eth0 | awk '{print \$4}' | cut -d/ -f1 | head -n1")
    GO="curl -fsSLo ~/splunk-mcp.py https://raw.githubusercontent.com/$REPO/main/tools/splunk-mcp.py && python3 ~/splunk-mcp.py --setup https://$ADDR:8089 $FP"
    if [ "${EZYOPN_LANG:-en}" = it ]; then cat <<T

Splunk è pronto. L'utente «claude» legge solo gli eventi di EzyOpn. Restano due passi:
  1. In Splunk, https://$ADDR:8000, apri l'app «Splunk MCP Server», Setting, Encrypted Tokens:
     genera la chiave se manca, poi crea un token per l'utente «claude» e copialo. Si vede una volta sola.
  2. Sul computer con Claude, nel Terminale, incolla questo comando. Ti chiederà il token:

$GO

Il token vale come una password: non scriverlo in chat.
T
    else cat <<T

Splunk is ready. The user «claude» only reads EzyOpn's events. Two steps are left:
  1. In Splunk, https://$ADDR:8000, open the «Splunk MCP Server» app, Setting, Encrypted Tokens:
     generate the key if missing, then create a token for the user «claude» and copy it. It is shown only once.
  2. On the computer with Claude, in the Terminal, paste this command. It will ask for the token:

$GO

The token is like a password: do not write it in a chat.
T
    fi
    exit
  fi
  say "Press Enter without pasting anything to update only the part of EzyOpn and keep this Splunk." "Premi Invio senza incollare niente per aggiornare solo la parte di EzyOpn e tenere questo Splunk."
  link
  [ -z "$LINK" ] || get
  pieces
  if [ -n "$LINK" ]; then
    say "Updating Splunk..." "Aggiorno Splunk..."
    pct exec "$CT" -- sh -ec 'systemctl stop splunk; dpkg -i /var/tmp/splunk/splunk.deb >/dev/null; rm -rf /var/tmp/splunk; chown -R splunk:splunk /opt/splunk'
  fi
  hour; agent --app; ready; pct exec "$CT" -- systemctl restart ezyopn-plugin
  say "Done: plugin updated, the log is kept." "Fatto: plugin aggiornato, il registro resta."; exit ;;
"") ;;
*) die "unknown option: $1" "opzione sconosciuta: $1" ;;
esac

[ -z "$CT" ] || die "the plugin is already installed. Add at the end of the command: -- update to update it, -- remove to remove it" "il plugin è già installato. In fondo al comando aggiungi: -- update per aggiornarlo, -- remove per toglierlo"
[ -n "$EZY" ] || die "no running container with EzyOpn found" "non trovo un container acceso con EzyOpn"
[[ "$(ezy --help)" == *enable-logs* ]] || die "update EzyOpn first, from the app" "aggiorna prima EzyOpn, dall'app"
[ "$(dpkg --print-architecture)" = amd64 ] || die "Splunk Enterprise only runs on Intel and AMD processors" "Splunk Enterprise funziona solo su processori Intel e AMD"
if [ "$(pct exec "$EZY" -- python3 -c 'import tomllib; s = tomllib.load(open("/etc/ezyopn/ezyopn.toml","rb"))["siem"]; print(s.get("enabled", False) and s.get("protocol") != "plugin")')" = True ]; then
  die "EzyOpn already sends events to a SIEM, and it can only use one. To switch to the plugin set enabled = false in the [siem] section of /etc/ezyopn/ezyopn.toml, in container $EZY" "EzyOpn invia già gli eventi a un SIEM, e può usarne uno solo. Per passare al plugin metti enabled = false nella sezione [siem] di /etc/ezyopn/ezyopn.toml, nel container $EZY"
fi
FW=$(pct exec "$EZY" -- python3 -c 'import socket,tomllib,urllib.parse as u; print(socket.gethostbyname(u.urlsplit(tomllib.load(open("/etc/ezyopn/ezyopn.toml","rb"))["opnsense"]["url"]).hostname))') || die "cannot read the address of OPNsense" "non leggo l'indirizzo di OPNsense"
LINE=$(pct config "$EZY" | sed -n 's/^net0: //p') # stessa rete di EzyOpn
BRIDGE=$(grep -o 'bridge=[^,]*' <<<"$LINE" | cut -d= -f2); TAG=$(grep -o ',tag=[0-9]*' <<<"$LINE" || true)
[ -n "$BRIDGE" ] || die "cannot recognise the network of container $EZY" "non riconosco la rete del container $EZY"

FREE=$(awk '/MemAvailable/ {print int($2/1024)}' /proc/meminfo); CORES=$(nproc); [ "$CORES" -lt 4 ] || CORES=4
if [ "${EZYOPN_LANG:-en}" = it ]; then cat <<T

Plugin di EzyOpn: registro degli eventi in Splunk. È l'alternativa pesante e completa a quello con VictoriaLogs, che usa 512 MB.

  Container   $CORES core, fino a 6 GB di memoria, 50 GB di disco, sulla rete $BRIDGE. Memoria libera adesso: $FREE MB
  Cosa tiene  blocchi, allarmi e modifiche per 90 giorni, al massimo 10 GB. Si cambia dall'app
  Cosa no     i siti visitati e gli avvisi sui siti
  Licenza     è quella di Splunk. Parte una prova completa di 60 giorni; poi ne serve un'altra (vedi il README)
T
[ -z "$OLD" ] || cat <<T
  Prende il posto del registro attuale (container $OLD, VictoriaLogs): copio i suoi eventi e lo elimino solo alla fine, se dici di sì
T
else cat <<T

EzyOpn plugin: event log in Splunk. It is the full, heavy alternative to the one with VictoriaLogs, which uses 512 MB.

  Container   $CORES cores, up to 6 GB of memory, 50 GB of disk, on network $BRIDGE. Free memory now: $FREE MB
  Keeps       blocks, alarms and changes for 90 days, 10 GB at most. You can change it from the app
  Does not    visited sites and site alerts
  License     it is Splunk's. A full 60-day trial starts; after that you need another one (see the README)
T
[ -z "$OLD" ] || cat <<T
  It takes the place of the current log (container $OLD, VictoriaLogs): I copy its events and delete it only at the end, if you say yes
T
fi
echo
[ "$FREE" -gt 4500 ] || die "at least 4.5 GB of free memory is required" "servono almeno 4,5 GB di memoria libera"
if ! grep -qw avx /proc/cpuinfo; then
  say "Warning: this processor has no AVX. A part of Splunk (KV Store) will not start: searches work, some apps for Splunk do not." "Attenzione: questo processore non ha AVX. Una parte di Splunk (KV Store) non partirà: le ricerche funzionano, alcune app per Splunk no."
fi
yes "Install it?" "Lo installo?" || exit 0
yes "To use Splunk you must accept its terms: https://www.splunk.com/en_us/legal/splunk-general-terms.html  Have you read and accepted them?" "Per usare Splunk devi accettare le sue condizioni: https://www.splunk.com/en_us/legal/splunk-general-terms.html  Le hai lette e le accetti?" || exit 0
link; [ -n "$LINK" ] || die "the link is missing" "manca il collegamento"
echo; say "Choose the password to open Splunk (user: admin). At least 8 characters; it does not appear while you type." "Scegli la password per aprire Splunk (utente: admin). Almeno 8 caratteri; mentre scrivi non si vede."
while :; do
  read -rsp "Password: " PW; echo
  [ "${#PW}" -ge 8 ] || { say "Too short." "Troppo corta."; continue; }
  [[ "$PW" != *[[:space:]]* ]] || { say "No spaces, please." "Senza spazi, per favore."; continue; }
  read -rsp "$(t "Again: " "Di nuovo: ")" PW2; echo
  [ "$PW" != "$PW2" ] || break
  say "They do not match." "Non coincidono."
done; PW2=

CT=$(ask "ID of the new container" "ID del nuovo container" "$(pvesh get /cluster/nextid)")
[[ "$CT" =~ ^[0-9]+$ ]] || die "invalid ID" "ID non valido"
if pct status "$CT" >/dev/null 2>&1 || qm status "$CT" >/dev/null 2>&1; then die "ID $CT is already in use" "l'ID $CT è già in uso"; fi
IP=$(ask "IP address, for example ${FW%.*}.62/24, or dhcp" "Indirizzo IP, per esempio ${FW%.*}.62/24, oppure dhcp" dhcp); NET="name=eth0,bridge=$BRIDGE$TAG,ip=$IP"
if [ "$IP" != dhcp ]; then [[ "$IP" =~ ^[0-9.]+/[0-9]+$ ]] || die "invalid address" "indirizzo non valido"; NET+=",gw=$FW"; fi
mapfile -t STORES < <(pvesm status -content rootdir | awk 'NR>1 && $3=="active" {print $1}')
[ "${#STORES[@]}" -gt 0 ] || die "no storage accepts containers" "nessuno storage accetta container"
DEF=${STORES[0]}; for s in local-lvm local-zfs; do [[ " ${STORES[*]} " != *" $s "* ]] || { DEF=$s; break; }; done
STORE=$(ask "Storage for the disk (${STORES[*]})" "Storage per il disco (${STORES[*]})" "$DEF")
[[ " ${STORES[*]} " == *" $STORE "* ]] || die "invalid storage" "storage non valido"
ROOM=$(pvesm status -storage "$STORE" | awk 'NR==2 {print int($6/1048576)}')
[ "${ROOM:-0}" -ge 25 ] || die "storage $STORE has $ROOM GB free: at least 25 are required" "lo storage $STORE ha $ROOM GB liberi: ne servono almeno 25"
TSTORE=$(pvesm status -content vztmpl | awk 'NR>1 && $3=="active" {print $1; exit}'); [ -n "$TSTORE" ] || die "no storage accepts templates" "nessuno storage accetta i template"

pveam update >/dev/null || true
AVAILABLE=$(pveam available --section system | awk '{print $2}'); CREATED=
for DEB in 12 13; do # entrambe supportate da Splunk 10
  TEMPLATE=$(grep "^debian-$DEB-standard.*_amd64\.tar" <<<"$AVAILABLE" | sort -V | tail -n1 || true); [ -n "$TEMPLATE" ] || continue
  [[ "$(pveam list "$TSTORE")" == *"$TEMPLATE"* ]] || pveam download "$TSTORE" "$TEMPLATE" || continue
  say "Creating container $CT with Debian $DEB..." "Creo il container $CT con Debian $DEB..."
  if pct create "$CT" "$TSTORE:vztmpl/$TEMPLATE" --hostname ezyopn-splunk --tags ezyopn --description "Plugin di EzyOpn: il registro degli eventi, in Splunk. Per toglierlo: plugins.sh -- remove splunk" --arch amd64 --ostype debian --unprivileged 1 --features nesting=1 \
    --cores "$CORES" --memory 6144 --swap 1024 --rootfs "$STORE:50" --net0 "$NET" --onboot 1; then CREATED=1; break; fi
  if pct status "$CT" >/dev/null 2>&1; then die "creation interrupted: check container $CT before trying again" "creazione interrotta: controlla il container $CT prima di riprovare"; fi
done
[ -n "$CREATED" ] || die "container not created: the reason is in the lines above" "container non creato: il motivo è nelle righe qui sopra"
undo() { say "Installation failed. EzyOpn has not changed, and the log you had keeps working. To start over: pct stop $CT; pct destroy $CT" "Installazione non riuscita. EzyOpn non è cambiato, e il registro che avevi continua a funzionare. Per ripartire da capo: pct stop $CT; pct destroy $CT" >&2; }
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
apt-get install -y -qq ca-certificates curl openssl procps python3 >/dev/null
D=/etc/ezyopn-plugin; mkdir -p $D /usr/local/lib/ezyopn-plugin; chmod 700 $D; umask 077
echo 90 > $D/days
date +%s > $D/installed
openssl rand -hex 32 > $D/token
openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj /CN=ezyopn-splunk -keyout $D/key.pem -out $D/cert.pem 2>/dev/null
cat > /etc/systemd/system/splunk.service <<'U'
[Unit]
Description=Splunk Enterprise, registro degli eventi di EzyOpn
After=network-online.target
Wants=network-online.target

[Service]
Type=forking
GuessMainPID=no
User=splunk
Group=splunk
ExecStart=/opt/splunk/bin/splunk start --accept-license --answer-yes --no-prompt
ExecStop=/opt/splunk/bin/splunk stop
TimeoutStartSec=900
TimeoutStopSec=300
LimitNOFILE=65536
Restart=on-failure
RestartSec=30

[Install]
WantedBy=multi-user.target
U
cat > /etc/systemd/system/ezyopn-plugin.service <<'U'
[Unit]
Description=Plugin di EzyOpn per il registro degli eventi
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=/usr/bin/python3 -B /usr/local/lib/ezyopn-plugin/agent.py
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
U
chmod 644 /etc/systemd/system/splunk.service /etc/systemd/system/ezyopn-plugin.service
I
get
say "Installing Splunk..." "Installo Splunk..."
pct exec "$CT" -- sh -ec 'dpkg -i /var/tmp/splunk/splunk.deb >/dev/null; rm -rf /var/tmp/splunk; id splunk >/dev/null 2>&1 || useradd --system --home-dir /opt/splunk --shell /bin/bash splunk'
# la password passa da stdin, mai sulla riga di comando; nel file finisce solo cifrata, e il file si toglie dopo il primo avvio
pct exec "$CT" -- sh -ec 'umask 077; { printf "[user_info]\nUSERNAME = admin\nHASHED_PASSWORD = "; openssl passwd -6 -stdin; } > /opt/splunk/etc/system/local/user-seed.conf; chown -R splunk:splunk /opt/splunk' <<<"$PW"
pieces; hour
agent --app
pct exec "$CT" -- sh -ec 'systemctl daemon-reload; systemctl enable -q splunk ezyopn-plugin'
ready
pct exec "$CT" -- rm -f /opt/splunk/etc/system/local/user-seed.conf
agent --account <<<"$PW"; PW=
pct exec "$CT" -- systemctl restart ezyopn-plugin
printf 'CT=%s\n' "$CT" > "$CONF"

say "Connecting the plugin to EzyOpn..." "Collego il plugin a EzyOpn..."
card() {
pct exec "$CT" -- sh -s <<'I'
set -eu
IP=$(ip -4 -o addr show eth0 | awk '{print $4}' | cut -d/ -f1 | head -n1)
FP=$(openssl x509 -in /etc/ezyopn-plugin/cert.pem -noout -fingerprint -sha256 | cut -d= -f2 | tr -d : | tr A-F a-f)
printf '{"url":"https://%s:3002","fingerprint":"%s","mac":"%s","token":"%s"}' "$IP" "$FP" "$(cat /sys/class/net/eth0/address)" "$(cat /etc/ezyopn-plugin/token)"
I
}
sleep 4
trap 'say "Connection failed. The log you had has not been touched. To start over repeat the command and add: -- remove" "Collegamento non riuscito. Il registro che avevi non è stato toccato. Per ripartire da capo ripeti il comando con in fondo: -- remove" >&2' ERR
ezy --enable-logs <<<"$(card)"
trap 'echo "$(t "Stopped at line" "Interrotto alla riga") $LINENO: $BASH_COMMAND" >&2' ERR
if [ -n "$OLD" ]; then # da adesso i nuovi eventi vanno in Splunk: qui sotto si copiano quelli di prima
  sleep 5; date +%s | pct exec "$OLD" -- sh -c 'cat > /etc/ezyopn-plugin/moved' || true
  if copy; then bury; fi
fi
ADDR=$(pct exec "$CT" -- sh -c "ip -4 -o addr show eth0 | awk '{print \$4}' | cut -d/ -f1 | head -n1")
if [ "${EZYOPN_LANG:-en}" = it ]; then cat <<T

Fatto. Il registro è in Splunk: nell'app lo trovi in «Registro», come prima.
Per aprire Splunk:  https://$ADDR:8000   utente admin, con la password che hai scelto. Il browser avvisa del certificato: è normale, è fatto in casa.
Il cruscotto e gli esercizi:  https://github.com/$REPO/blob/main/docs/splunk.it.md
Non aprirlo mai verso Internet. Per aggiornarlo o toglierlo, con update oppure remove:
$(again update)
T
else cat <<T

Done. The log is in Splunk: in the app you find it under «Log», as before.
To open Splunk:  https://$ADDR:8000   user admin, with the password you chose. The browser warns about the certificate: that is normal, it is home-made.
Dashboard and exercises:  https://github.com/$REPO/blob/main/docs/splunk.md
Never open it to the Internet. To update or remove it, with update or remove:
$(again update)
T
fi
