#!/bin/sh
# HTTPS target and DNS resolver for the service-check job.
# The certificate is created at start and is valid for 30 days, which is
# what the cert-days assertion allows. dnsmasq answers barnacle.test with
# 192.0.2.10 so the DNS check can require that expected address.
# Port 5353, not 53: Docker redirects UDP 53 to its embedded resolver.
set -eu

apk add --no-cache openssl dnsmasq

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

dnsmasq --no-daemon --no-resolv --address=/barnacle.test/192.0.2.10 --listen-address=0.0.0.0 --port=5353 --log-queries &
dns_pid=$!
sleep 0.3
if ! kill -0 "$dns_pid"; then
  echo "dnsmasq exited" >&2
  exit 1
fi

cd /srv
exec openssl s_server -accept 443 -cert /tmp/cert.pem -key /tmp/key.pem -WWW -quiet
