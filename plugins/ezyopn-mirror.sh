#!/bin/sh
# Sul nodo Proxmox: invia al plugin di EzyOpn per le app usate una copia del traffico di OPNsense. Non cambia il percorso dei pacchetti originali.
# uso: ezyopn-mirror SCHEDA_DI_OPNSENSE SCHEDA_DEL_CONTAINER [stop]
# Le due schede spariscono a ogni riavvio di macchina o container: per questo si ricontrolla ogni dieci secondi.
SRC=$1 DST=$2 PREF=49377
have() { tc filter show dev "$SRC" "$1" pref $PREF 2>/dev/null | grep -q "device $DST)"; }
drop() { for d in ingress egress; do tc filter del dev "$SRC" $d pref $PREF 2>/dev/null; done; }
fix() {
  [ -e "/sys/class/net/$SRC" ] && [ -e "/sys/class/net/$DST" ] || return 1
  # la scheda del container riceve solo la copia: resta staccata dalla rete di casa
  [ ! -e "/sys/class/net/$DST/master" ] || ip link set dev "$DST" nomaster
  ip link set dev "$DST" up
  # il plugin e' spento: ha abbassato la sua scheda e non gli si manda niente
  if [ "$(cat "/sys/class/net/$DST/carrier" 2>/dev/null)" != 1 ]; then ! have ingress || { drop; echo "copia ferma: plugin spento"; }; return 0; fi
  if have ingress && have egress; then return 0; fi
  # ntopng vuole pacchetti di grandezza normale, non quelli uniti dalla scheda
  ethtool -K "$DST" tso off gso off gro off >/dev/null 2>&1
  tc qdisc show dev "$SRC" | grep -q clsact || tc qdisc add dev "$SRC" clsact || return 1
  drop
  tc filter add dev "$SRC" ingress pref $PREF protocol all u32 match u32 0 0 action mirred egress mirror dev "$DST" &&
    tc filter add dev "$SRC" egress pref $PREF protocol all u32 match u32 0 0 action mirred egress mirror dev "$DST" || { drop; return 1; }
  echo "copia attiva: $SRC verso $DST"
}
case "${3:-}" in
  stop) drop; [ -n "$(tc filter show dev "$SRC" ingress 2>/dev/null)$(tc filter show dev "$SRC" egress 2>/dev/null)" ] || tc qdisc del dev "$SRC" clsact 2>/dev/null; exit 0;;
  once) fix; exit;;
esac
while :; do fix; sleep 10; done
