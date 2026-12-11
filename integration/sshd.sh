#!/bin/sh
# OpenSSH for the M7 integration job. Host keys live on a volume so the test
# can replace the ed25519 key and prove a changed pin is refused.
# The smartctl stub is copied onto a root-owned path because sudo will not
# run a program that is only a bind mount.
set -eu

apk add --no-cache openssh sudo

mkdir -p /etc/ssh/keys
if [ ! -s /etc/ssh/keys/ssh_host_ed25519_key ]; then
  ssh-keygen -t ed25519 -f /etc/ssh/keys/ssh_host_ed25519_key -N ""
fi

if ! id barnacle >/dev/null 2>&1; then
  adduser -D -H -s /bin/sh barnacle
fi
# adduser locks the account (shadow password '!'). OpenSSH 10 refuses
# public-key login for that lock. '*' disables the password and still
# allows pubkey authentication.
sed -i 's/^barnacle:!:/barnacle:*:/' /etc/shadow
if ! id admin >/dev/null 2>&1; then
  adduser -D -s /bin/sh admin
fi
printf '%s\n' 'admin:ci-install-secret' | chpasswd
printf '%s\n' 'admin ALL=(ALL) ALL' 'Defaults:admin !requiretty' > /etc/sudoers.d/admin
chmod 440 /etc/sudoers.d/admin
mkdir -p /home/barnacle/.ssh
chmod 700 /home/barnacle/.ssh
if [ ! -f /home/barnacle/.ssh/authorized_keys ]; then
  touch /home/barnacle/.ssh/authorized_keys
fi
chmod 600 /home/barnacle/.ssh/authorized_keys
chown -R barnacle:barnacle /home/barnacle

cp /opt/smartctl.sh /usr/sbin/smartctl
chown root:root /usr/sbin/smartctl
chmod 755 /usr/sbin/smartctl
cat > /etc/ssh/sshd_config <<'EOF'
Port 22
HostKey /etc/ssh/keys/ssh_host_ed25519_key
PermitRootLogin no
PasswordAuthentication yes
KbdInteractiveAuthentication no
UsePAM no
PubkeyAuthentication yes
AuthorizedKeysFile .ssh/authorized_keys
UseDNS no
PidFile /tmp/sshd.pid
EOF

echo "sshd ready"
exec /usr/sbin/sshd -D -e
