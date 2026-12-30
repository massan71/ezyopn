#!/bin/sh
# Installa o aggiorna EzyOpn su Debian 12 o successiva. Non sovrascrive la configurazione.
set -eu
# English by default; EZYOPN_LANG=it for Italian
t() { if [ "${EZYOPN_LANG:-en}" = it ]; then printf '%s' "$2"; else printf '%s' "$1"; fi; }
say() { t "$1" "$2"; echo; }
[ "$(id -u)" = 0 ] || { say "Run as root" "Esegui come root"; exit 1; }
cd "$(dirname "$0")"
python3 -c 'import sys; sys.exit(sys.version_info < (3, 11))' || { say "Python 3.11 or later is required" "Serve Python 3.11 o successivo"; exit 1; }
if [ ! -e /usr/share/zoneinfo/Europe/Rome ] || [ ! -s /etc/ssl/certs/ca-certificates.crt ]; then # servono per orari e HTTPS
  apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq tzdata ca-certificates >/dev/null
fi
id ezyopn >/dev/null 2>&1 || useradd --system --home-dir /var/lib/ezyopn --shell /usr/sbin/nologin ezyopn
install -d -m 0755 /opt/ezyopn/ezyopn
install -m 0644 ezyopn/*.py /opt/ezyopn/ezyopn/
install -d -m 0755 /opt/ezyopn/ezyopn/web
install -m 0644 ezyopn/web/* /opt/ezyopn/ezyopn/web/
# GitHub scrive la versione negli archivi; da una copia git la chiediamo a git
if grep -Eq '^[0-9a-f]{40}$' REVISION; then install -m 0644 REVISION /opt/ezyopn/REVISION
else git rev-parse HEAD > /opt/ezyopn/REVISION 2>/dev/null || rm -f /opt/ezyopn/REVISION; fi
install -d -m 0750 -g ezyopn /etc/ezyopn
[ -e /etc/ezyopn/ezyopn.toml ] || install -m 0640 -g ezyopn deploy/ezyopn.toml.example /etc/ezyopn/ezyopn.toml
if [ ! -e /etc/ezyopn/secrets.env ]; then
  (umask 077; printf 'EZYOPN_API_KEY=\nEZYOPN_API_SECRET=\nEZYOPN_APP_TOKEN=%s\n' "$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')" > /etc/ezyopn/secrets.env)
fi
if [ ! -e /etc/ezyopn/cert.pem ]; then
  (umask 077; openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 3650 -subj "/CN=ezyopn" \
    -addext "subjectAltName=DNS:ezyopn,DNS:localhost" -keyout /etc/ezyopn/key.pem -out /etc/ezyopn/cert.pem 2>/dev/null)
  chgrp ezyopn /etc/ezyopn/key.pem /etc/ezyopn/cert.pem
  chmod 0640 /etc/ezyopn/key.pem /etc/ezyopn/cert.pem
fi
cat > /usr/local/sbin/ezyopn <<'W'
#!/bin/sh
set -a; . /etc/ezyopn/secrets.env; set +a
cd /opt/ezyopn && exec python3 -B -m ezyopn "$@"
W
chmod 0755 /usr/local/sbin/ezyopn
install -m 0644 deploy/ezyopn.service /etc/systemd/system/ezyopn.service
install -m 0644 deploy/ezyopn-tunnel.service /etc/systemd/system/ezyopn-tunnel.service
install -m 0644 deploy/ezyopn-dhcp.service deploy/ezyopn-ears.service deploy/ezyopn-scan.service /etc/systemd/system/
if [ -x /opt/ezyopn-nuclei/nuclei ]; then (cd /opt/ezyopn && python3 -B -m ezyopn.scanner --install) || say "Nuclei stays at the previous version." "Nuclei resta alla versione di prima."; fi
install -m 0755 deploy/ezyopn-update.py /usr/local/sbin/ezyopn-update
install -m 0644 deploy/ezyopn-update.service deploy/ezyopn-update.path /etc/systemd/system/
install -m 0755 deploy/ezyopn-net.py /usr/local/sbin/ezyopn-net
install -m 0644 deploy/ezyopn-net.service deploy/ezyopn-net.path /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now ezyopn-update.path >/dev/null 2>&1 || say "Warning: updating from the app is not active." "Attenzione: l'aggiornamento dall'app non è attivo."
systemctl enable --now ezyopn-net.path >/dev/null 2>&1 || true
systemctl enable ezyopn-ears >/dev/null 2>&1 || true
systemctl enable ezyopn-dhcp >/dev/null 2>&1 || say "Warning: the names declared by devices will not arrive." "Attenzione: i nomi che i dispositivi dichiarano non arriveranno."
if systemctl is-active --quiet ezyopn; then systemctl restart ezyopn; systemctl restart ezyopn-dhcp || true; systemctl restart ezyopn-ears || true; systemctl try-restart ezyopn-scan || true; say "EzyOpn updated." "EzyOpn aggiornato."; else say "Installed. Now run: ezyopn --setup" "Installato. Ora esegui: ezyopn --setup"; fi
