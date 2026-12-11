#!/bin/sh
# net-snmp agent for the M5 integration job. IF-MIB counters come from the
# container interfaces. This is the snmpsim stand-in: a real agent, not a walk file.
set -eu
apk add --no-cache net-snmp
mkdir -p /etc/snmp /var/lib/net-snmp
if id snmp >/dev/null 2>&1; then
  chown snmp:snmp /var/lib/net-snmp
fi
# 1161 avoids the privileged port. In this runner, snmpd exits immediately
# on "udp:161" ("Error opening specified endpoint"). 0.0.0.0 forces IPv4.
cat > /etc/snmp/snmpd.conf << 'EOF'
view all included .1 80
rocommunity public
sysLocation ci
sysContact barnacle
EOF
exec snmpd -f -Lo -c /etc/snmp/snmpd.conf udp:0.0.0.0:1161
