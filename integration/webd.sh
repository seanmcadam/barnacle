#!/bin/sh
# HTTPS target for the service-check job, plus HTTP on 8000 for the probe.
# The certificate is created at start and is valid for 30 days, which is
# what the cert-days assertion allows. DNS for this container's name is
# the compose resolver at 127.0.0.11, not a server on this container:
# Docker redirects UDP 53, and a dnsmasq on another port never saw a query.
set -eu

# alpine:3.25 ships BusyBox without httpd. busybox-extras provides it.
apk add --no-cache openssl busybox-extras

mkdir -p /srv
printf 'barnacle-ok\n' > /srv/index.html
# notBefore is yesterday so a clock skew of a few seconds still counts the
# leaf as valid. notAfter is 30 days out, which the cert-days check expects.
now="$(date -u +%s)"
start="$(date -u -d "@$((now - 86400))" +%Y%m%d%H%M%SZ 2>/dev/null || date -u +%Y%m%d%H%M%SZ)"
end="$(date -u -d "@$((now + 30 * 86400))" +%Y%m%d%H%M%SZ 2>/dev/null || true)"
if [ -n "$end" ] && openssl req -x509 -newkey rsa:2048 -keyout /tmp/key.pem -out /tmp/cert.pem -nodes -subj /CN=web -not_before "$start" -not_after "$end"; then
  :
else
  openssl req -x509 -newkey rsa:2048 -keyout /tmp/key.pem -out /tmp/cert.pem -days 30 -nodes -subj /CN=web
fi
openssl x509 -in /tmp/cert.pem -noout -enddate

cd /srv
# Alternate HTTP port for the M9 probe. BusyBox httpd daemonizes unless -f
# is set, so HTTPS can stay in the foreground on 443.
httpd -p 8000 -h /srv
echo "http 8000 ready"
exec openssl s_server -accept 443 -cert /tmp/cert.pem -key /tmp/key.pem -WWW -quiet
