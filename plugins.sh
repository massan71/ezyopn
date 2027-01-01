#!/usr/bin/env bash
# EzyOpn plugins and extras: one command, one menu. Run it in the shell of the Proxmox node.
#   menu:             bash -c "$(curl -fsSL https://raw.githubusercontent.com/massan71/ezyopn/main/plugins.sh)"
#   Italian:          add  -- it
#   Claude in Splunk: add  -- claude splunk
#   before updating the Omada controller or MISP, is the system ready? add  -- check omada  or  -- check misp
#   without the menu: add  -- install|update|remove PLUGIN...     (trap logs splunk ntopng gluetun)
# Each plugin keeps its own script in plugins/: this one shows what is installed and runs them, always from the latest release.
set -euo pipefail

REPO=massan71/ezyopn PLUGINS=(trap logs splunk ntopng gluetun)
t() { if [ "${EZYOPN_LANG:-en}" = it ]; then printf '%s' "$2"; else printf '%s' "$1"; fi; }
say() { t "$1" "$2"; echo; }
die() { echo "$(t "Error" "Errore"): $(t "$1" "$2")" >&2; exit 1; }
trap 'echo "$(t "Stopped at line" "Interrotto alla riga") $LINENO: $BASH_COMMAND" >&2' ERR

case "${1:-}" in it|en) export EZYOPN_LANG=$1; shift ;; esac
[ "$(id -u)" = 0 ] || die "root is required" "serve root"
command -v pct >/dev/null && command -v qm >/dev/null || die "run this command in the shell of the Proxmox node" "esegui questo comando nella shell del nodo Proxmox"
[ -t 0 ] || die "an interactive terminal is required" "serve un terminale interattivo"

EZY=
while read -r id; do
  if pct exec "$id" -- test -d /opt/ezyopn 2>/dev/null </dev/null; then EZY=$id; break; fi
done < <(pct list | awk 'NR>1 && $2=="running" {print $1}')
[ -n "$EZY" ] || [[ "$*" =~ ^check\ (omada|misp)$ ]] || die "no running container with EzyOpn found. Install EzyOpn first, with proxmox.sh" "non trovo un container acceso con EzyOpn. Installa prima EzyOpn, con proxmox.sh"
ezy() { pct exec "$EZY" -- /usr/local/sbin/ezyopn "$@"; }
if [ -z "${EZYOPN_LANG:-}" ] && [ -n "$EZY" ]; then EZYOPN_LANG=$(ezy --lang 2>/dev/null </dev/null || true); [ "$EZYOPN_LANG" = it ] || EZYOPN_LANG=en; export EZYOPN_LANG; fi

about() {
  case "$1" in
    trap) t "Trap: a fake server that exposes attackers (384 MB)" "Trappola: un finto server che scopre chi attacca (384 MB)" ;;
    logs) t "Event log, light: VictoriaLogs (512 MB)" "Registro degli eventi, leggero: VictoriaLogs (512 MB)" ;;
    splunk) t "Event log, full: Splunk instead of VictoriaLogs (6 GB)" "Registro degli eventi, completo: Splunk al posto di VictoriaLogs (6 GB)" ;;
    ntopng) t "App usage per device, with ntopng (2 GB)" "App usate da ogni dispositivo, con ntopng (2 GB)" ;;
    gluetun) t "VPN for the devices you choose, with gluetun (512 MB)" "VPN per i dispositivi che scegli, con gluetun (512 MB)" ;;
    # extras: nothing new on Proxmox, only a guided setup inside EzyOpn
    ai) t "Ettore, the AI assistant (Ollama or online)" "Ettore, l'assistente AI (Ollama o online)" ;;
    claude) t "Investigations with Claude" "Indagini con Claude" ;;
    mcp) t "MCP server, to use EzyOpn from Claude" "Server MCP, per usare EzyOpn da Claude" ;;
    notify) t "Phone notifications (ntfy) and webhook" "Notifiche sul telefono (ntfy) e webhook" ;;
    ha) t "Home Assistant" "Home Assistant" ;;
    virustotal) t "VirusTotal checks" "Verifiche con VirusTotal" ;;
    fingerbank) t "Device recognition with Fingerbank" "Riconoscimento dei dispositivi con Fingerbank" ;;
    nuclei) t "Security check of the devices, with Nuclei" "Controllo di sicurezza dei dispositivi, con Nuclei" ;;
    omada) t "Omada Wi-Fi controller" "Controller Wi-Fi Omada" ;;
    phone) t "FRITZ!Box phone line" "Linea telefonica del FRITZ!Box" ;;
    share) t "Publish the trap's blocklist on GitHub" "Pubblica su GitHub la lista nera della trappola" ;;
    misp) t "MISP: attackers to MISP, reported addresses to Splunk" "MISP: chi attacca a MISP, indirizzi segnalati a Splunk" ;;
    console) t "OPNsense terminal in the app" "Terminale di OPNsense nell'app" ;;
  esac
}
EXTRAS=(ai claude mcp notify ha virustotal fingerbank nuclei omada phone share misp console)
has() { [ -e "/etc/ezyopn-$1.conf" ]; }
on() { [[ " $ACTIVE " == *" $1 "* ]]; }
look() { # which extras are on: read from the configuration, never the secrets
  ACTIVE=$(pct exec "$EZY" -- python3 -c 'import tomllib; print(*[k for k, v in tomllib.load(open("/etc/ezyopn/ezyopn.toml", "rb")).items() if isinstance(v, dict) and v.get("enabled")])' </dev/null) || ACTIVE=
}

pick() { # pick many|one "question" key "text" ...: the chosen keys, one per line. Empty: nothing chosen
  local how=$1 q=$2 args=() i n=0 v keys=(); shift 2
  if command -v whiptail >/dev/null; then
    while [ $# -gt 0 ]; do args+=("$1" "$2"); if [ "$how" = many ]; then args+=(OFF); fi; n=$((n + 1)); shift 2; done
    if [ "$how" = many ]; then set -- --separate-output --checklist "$q"$'\n'"$(t "Space selects, Enter confirms." "Spazio per scegliere, Invio per confermare.")"; else set -- --menu "$q"; fi
    whiptail --title EzyOpn --ok-button OK --cancel-button "$(t Back Indietro)" "$@" $((n + 7 + $(wc -l <<<"$q"))) 78 "$n" "${args[@]}" 3>&1 1>&2 2>&3 || true
    return
  fi
  echo >&2; echo "$q" >&2
  while [ $# -gt 0 ]; do n=$((n + 1)); keys+=("$1"); echo "  $n) $2" >&2; shift 2; done
  if [ "$how" = many ]; then read -rp "$(t "Numbers, separated by spaces (Enter: back): " "Numeri, separati da spazi (Invio: indietro): ")" v; else read -rp "$(t "Number (Enter: back): " "Numero (Invio: indietro): ")" v; v=${v%% *}; fi
  for i in $v; do if [[ "$i" =~ ^[0-9]+$ ]] && [ "$i" -ge 1 ] && [ "$i" -le "$n" ]; then echo "${keys[i - 1]}"; fi; done
}

fetch() { # the script of a plugin, from the latest release like the app
  if [ -r "plugins/$1.sh" ]; then cat "plugins/$1.sh"; return; fi
  if [ -z "${TAG:-}" ]; then TAG=$(curl -fsSL -o /dev/null -w '%{url_effective}' "https://github.com/$REPO/releases/latest") || return 1; TAG=${TAG##*/}; fi
  [[ "$TAG" =~ ^v[0-9]+(\.[0-9]+)+$ ]] || return 1
  curl -fsSL "https://raw.githubusercontent.com/$REPO/$TAG/plugins/$1.sh"
}
run() { # run install|update|remove PLUGIN: a failure does not stop the others
  local s args=(); [ "$1" = install ] || args=("$1")
  echo; echo "== $(about "$2")"
  if [ "$1" = update ] && [[ "$2" =~ ^(ntopng|gluetun)$ ]]; then say "This plugin is updated from the app." "Questo plugin si aggiorna dall'app."; return; fi
  s=$(fetch "$2") || { say "The script was not downloaded: try again later." "Lo script non si scarica: riprova più tardi."; return; }
  bash -c "$s" "$2" ${args[@]+"${args[@]}"} || say "Not completed: the reason is in the lines above. The other plugins are not affected." "Non completato: il motivo è nelle righe qui sopra. Gli altri plugin non cambiano."
}
one() { # il registro e' uno solo
  if [[ " $1 " == *" logs "* && " $1 " == *" splunk "* ]]; then say "Choose only one event log: VictoriaLogs or Splunk." "Scegli un solo registro degli eventi: VictoriaLogs o Splunk."; return 1; fi
}
pause() { read -rp "$(t "Press Enter to go back to the menu. " "Premi Invio per tornare al menu. ")" _; }

omada_facts() { # nel container del controller, in sola lettura: una riga chiave=valore per ogni cosa da confrontare
  cat <<'SH'
b=/opt/tplink/EAPController
. /etc/os-release; echo "os=$ID"; echo "release=$VERSION_ID"; echo "arch=$(uname -m)"
if grep -qw avx /proc/cpuinfo; then echo avx=1; else echo avx=0; fi
j=$(for x in "$b/jre/bin/java" "${JAVA_HOME:-/none}/bin/java" java; do command -v "$x" >/dev/null 2>&1 && "$x" -version 2>&1 | sed -n 's/.*version "\([0-9]*\).*/\1/p' | head -n1 && break; done); echo "java=$j"
m=$(for x in "$b/bin/mongod" mongod; do command -v "$x" >/dev/null 2>&1 && "$x" --version 2>/dev/null | sed -n 's/.*db version v\([0-9.]*\).*/\1/p' | head -n1 && break; done); echo "mongo=$m"
echo "disk=$(df -Pm "$b" | awk 'NR==2 {print $4}')"; echo "memory=$(awk '/MemTotal/ {print int($2 / 1024)}' /proc/meminfo)"
echo "package=$(dpkg-query -W -f '${Version}' omadac 2>/dev/null || true)"
SH
}
misp_facts() {
  cat <<'SH'
b=/var/www/MISP
. /etc/os-release; echo "os=$ID"; echo "release=$VERSION_ID"; echo "arch=$(uname -m)"
echo "disk=$(df -Pm "$b" | awk 'NR==2 {print $4}')"; echo "memory=$(awk '/MemTotal/ {print int($2 / 1024)}' /proc/meminfo)"
if [ -x /usr/local/sbin/misp-update ]; then echo updater=1; else echo updater=0; fi
echo "pending=$(LC_ALL=C apt-get -s -q upgrade 2>/dev/null | grep -c '^Inst ')"
SH
}
seek() { # seek omada|misp: lo script che cerca il controller in un nodo: stampa nodo, container e righe chiave=valore. Solo lettura
  sed "s#DOVE#$(where "$1")#" <<'NODE'
for id in $(pct list 2>/dev/null | awk 'NR>1 && $2=="running" {print $1}'); do
  pct exec "$id" -- test -d DOVE 2>/dev/null </dev/null || continue
  echo "node=$(hostname -s)"; echo "ct=$id"
  pct exec "$id" -- sh <<'SH'
NODE
  "$1_facts"
  printf 'SH\nexit 0\ndone\n'
}
where() { if [ "$1" = omada ]; then echo /opt/tplink/EAPController; else echo /var/www/MISP; fi; }
other_nodes() { # gli altri nodi accesi del cluster, "nome indirizzo"
  [ -r /etc/pve/.members ] || return 0
  grep -oE '"[A-Za-z0-9-]+": *\{[^{}]*"online": *1[^{}]*"ip": *"[0-9a-fA-F.:]+"' /etc/pve/.members | sed -E 's/^"([^"]+)".*"ip": *"([^"]+)"$/\1 \2/' | awk -v me="$(hostname -s)" '$1 != me' || true
}
check() { # check omada|misp
  local out node ip keys shut='' name=MISP
  [ "$1" = misp ] || name=$(t "the Omada controller" "il controller Omada")
  say "Looking for $name. Reading only, nothing changes." "Cerco $name. Solo lettura, non cambia niente."
  out=$(seek "$1" | bash) || out=
  if [ -z "$out" ]; then
    while read -r node ip <&3; do
      echo "  $node..."
      keys=(); if [ -r "/etc/pve/nodes/$node/ssh_known_hosts" ]; then keys=(-o "UserKnownHostsFile=/etc/pve/nodes/$node/ssh_known_hosts" -o GlobalKnownHostsFile=none); fi
      # la chiave del cluster, che Proxmox usa gia' tra i suoi nodi
      out=$(seek "$1" | ssh -o BatchMode=yes -o ConnectTimeout=6 -o "HostKeyAlias=$node" ${keys[@]+"${keys[@]}"} "root@$ip" bash -s) || { shut+=" $node"; out=; }
      [ -z "$out" ] || break
    done 3< <(other_nodes)
  fi
  if [ -z "$out" ]; then
    [ -z "$shut" ] || say "These nodes did not answer:$shut. Run the same command in their shell." "Questi nodi non hanno risposto:$shut. Lancia lo stesso comando nella loro shell."
    die "no running container with $name found. If it is in a virtual machine or in Docker, this check cannot see it" "non trovo un container acceso con $name. Se è in una macchina virtuale o in Docker, questo controllo non lo vede"
  fi
  node=$(sed -n 's/^node=//p' <<<"$out")
  say "Found: node $node, container $(sed -n 's/^ct=//p' <<<"$out")." "Trovato: nodo $node, container $(sed -n 's/^ct=//p' <<<"$out")."
  out=$(grep -vE '^(node|ct)=' <<<"$out")
  printf '%s\n\n' "$out"
  if [ -z "$EZY" ]; then
    say "EzyOpn is not on this node. In the shell of its node, paste this (with its ID instead of 105):" "EzyOpn non è su questo nodo. Nella shell del suo nodo incolla questo (con il suo ID al posto di 105):"
    echo; echo "echo '$(tr '\n' ' ' <<<"$out")' | tr ' ' '\n' | pct exec 105 -- /usr/local/sbin/ezyopn --$1-facts"; return
  fi
  printf '%s\n' "$out" | pct exec "$EZY" -- /usr/local/sbin/ezyopn "--$1-facts" 2>/dev/null || say "EzyOpn did not read them: update it to 0.84 or later from the app, then repeat." "EzyOpn non li ha letti: aggiornalo dall'app alla 0.84 o successiva, poi ripeti."
}

if [ $# -gt 0 ]; then
  do=$1; shift
  if [ "$do" = check ]; then [[ "$*" =~ ^(omada|misp)$ ]] || die "check only works with omada or misp" "check funziona solo con omada o misp"; check "$1"; exit; fi
  [[ "$do" =~ ^(install|update|remove|copy|claude)$ ]] && [ $# -gt 0 ] || die "write install, update or remove, then the plugins: ${PLUGINS[*]}" "scrivi install, update o remove, poi i plugin: ${PLUGINS[*]}"
  if [ "$do" = claude ] && [ "$*" != splunk ]; then die "claude only works with splunk" "claude funziona solo con splunk"; fi
  for p in "$@"; do [[ " ${PLUGINS[*]} " == *" $p "* ]] || die "unknown plugin: $p" "plugin sconosciuto: $p"; done
  [ "$do" != install ] || one "$*" || exit 1
  for p in "$@"; do run "$do" "$p"; done
  exit
fi

while :; do
  look; IN=() OUT=() state=
  for p in "${PLUGINS[@]}"; do
    if has "$p"; then IN+=("$p" "$(about "$p")"); state+=$'\n'"  [x] $(about "$p")"; elif [ "$p" = logs ] && has splunk; then :; else OUT+=("$p" "$(about "$p")"); state+=$'\n'"  [ ] $(about "$p")"; fi
  done
  items=()
  if [ ${#OUT[@]} -gt 0 ]; then items+=(install "$(t "Install plugins" "Installa plugin")"); fi
  if [ ${#IN[@]} -gt 0 ]; then items+=(update "$(t "Update plugins" "Aggiorna plugin")" remove "$(t "Remove plugins" "Togli plugin")"); fi
  if has logs && has splunk; then items+=(copy "$(t "Finish the move from the old log to Splunk" "Finisci il passaggio dal vecchio registro a Splunk")"); fi
  if has splunk; then items+=(claude "$(t "Connect Claude to Splunk" "Collega Claude a Splunk")"); fi
  items+=(extras "$(t "Extras inside EzyOpn: AI, notifications, VirusTotal..." "Funzioni in più di EzyOpn: AI, notifiche, VirusTotal...")" language "$(t "Passa all'italiano" "Switch to English")")
  clear 2>/dev/null || true
  do=$(pick one "EzyOpn, container $EZY$state"$'\n\n'"$(t "What do you want to do?" "Cosa vuoi fare?")" "${items[@]}")
  case "$do" in
    install) list=$(pick many "$(t "Which plugins do you want to install?" "Quali plugin vuoi installare?")" "${OUT[@]}") ;;
    update) list=$(pick many "$(t "Which plugins do you want to update?" "Quali plugin vuoi aggiornare?")" "${IN[@]}") ;;
    remove) list=$(pick many "$(t "Which plugins do you want to remove?" "Quali plugin vuoi togliere?")" "${IN[@]}") ;;
    copy|claude) list=splunk ;;
    extras)
      items=(); for x in "${EXTRAS[@]}"; do if on "$x"; then items+=("$x" "[x] $(about "$x")"); else items+=("$x" "[ ] $(about "$x")"); fi; done
      x=$(pick one "$(t "[x] is on. Choose one to set it up, change it or turn it off." "[x] è accesa. Scegline una per configurarla, cambiarla o spegnerla.")" "${items[@]}")
      [ -n "$x" ] || continue
      way=enable
      if on "$x" && [[ ! "$x" =~ ^(ai|mcp|notify|ha)$ ]]; then # these four have no switch-off command
        way=$(pick one "$(about "$x")" enable "$(t "Set it up again" "Configurala di nuovo")" disable "$(t "Turn it off" "Spegnila")")
        [ -n "$way" ] || continue
      fi
      ezy "--$way-$x" || say "Not completed: the reason is in the lines above." "Non completato: il motivo è nelle righe qui sopra."
      pause; continue ;;
    language) if [ "$EZYOPN_LANG" = it ]; then EZYOPN_LANG=en; else EZYOPN_LANG=it; fi; continue ;;
    *) exit 0 ;;
  esac
  [ -n "$list" ] || continue
  if [ "$do" = install ] && ! one "$(tr '\n' ' ' <<<"$list")"; then pause; continue; fi
  for p in $list; do run "$do" "$p"; done
  pause
done
