#!/bin/bash
set -euo pipefail
install -m 600 -o fixture -g fixture /fixture/client.pub /home/fixture/.ssh/authorized_keys
printf 'restrict %s\n' "$(cat /fixture/privileged.pub)" > /etc/ssh/authorized_keys/mcpz-agent
chmod 0644 /etc/ssh/authorized_keys/mcpz-agent
install -m 0644 -o root -g root /fixture/approval-public.pem /etc/mcpz/approval-public.pem
ssh-keygen -A
/usr/sbin/sshd -t
exec /usr/sbin/sshd -D -e -o PermitRootLogin=no -o PasswordAuthentication=no \
  -o KbdInteractiveAuthentication=no -o PubkeyAuthentication=yes -o "AllowUsers=fixture mcpz-agent" \
  -o AllowTcpForwarding=no -o AllowAgentForwarding=no -o X11Forwarding=no \
  -o PermitTunnel=no -o PermitEmptyPasswords=no -o DisableForwarding=yes -o PermitTTY=no
