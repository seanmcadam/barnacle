#!/bin/sh
# OpenSSH for the M9 probe integration job. The probe only needs the
# identification banner on port 22.
set -eu

apk add --no-cache openssh
ssh-keygen -A
cat > /etc/ssh/sshd_config <<'EOF'
Port 22
PermitRootLogin no
PasswordAuthentication no
KbdInteractiveAuthentication no
UsePAM no
UseDNS no
PidFile /tmp/sshd.pid
EOF

echo "sshd ready"
exec /usr/sbin/sshd -D -e
