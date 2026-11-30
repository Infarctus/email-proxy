#!/bin/sh
# Sync a Let's Encrypt certificate into the app's TLS directory and reload the
# service so STARTTLS picks up the new certificate without downtime (SIGHUP).
# Intended for a certbot deploy hook. Override SRC/DST/SERVICE via env vars.
set -eu
SRC=${SRC:-/etc/letsencrypt/live/example.org}
DST=${DST:-/etc/email-proxy/tls}
SERVICE=${SERVICE:-email-proxy.service}
install -d -m 0700 -o email-proxy -g email-proxy "$DST"
install -m 0600 -o email-proxy -g email-proxy "$SRC/fullchain.pem" "$DST/fullchain.pem.tmp"
install -m 0600 -o email-proxy -g email-proxy "$SRC/privkey.pem" "$DST/privkey.pem.tmp"
mv -f "$DST/fullchain.pem.tmp" "$DST/fullchain.pem"
mv -f "$DST/privkey.pem.tmp" "$DST/privkey.pem"
if /usr/bin/systemctl is-active --quiet "$SERVICE"; then
    /usr/bin/systemctl reload "$SERVICE"
fi
