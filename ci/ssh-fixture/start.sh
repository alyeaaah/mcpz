#!/bin/bash
set -euo pipefail
install -m 600 -o fixture -g fixture /fixture/client.pub /home/fixture/.ssh/authorized_keys
ssh-keygen -A
exec /usr/sbin/sshd -D -e -o PermitRootLogin=no -o PasswordAuthentication=no \
  -o KbdInteractiveAuthentication=no -o PubkeyAuthentication=yes -o AllowUsers=fixture \
  -o AllowTcpForwarding=no -o AllowAgentForwarding=no -o X11Forwarding=no \
  -o PermitTunnel=no -o PermitEmptyPasswords=no -o DisableForwarding=yes -o PermitTTY=no
