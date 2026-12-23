#!/bin/sh
set -eu
umask 077
if [ "$1" = controller ]; then
    exec setpriv --reuid=pilot --regid=pilot --init-groups sleep infinity
fi
ssh-keygen -A >/dev/null
/usr/sbin/sshd -e -o PasswordAuthentication=no -o KbdInteractiveAuthentication=no \
    -o PermitRootLogin=no -o AllowUsers=pilot -o AllowTcpForwarding=local \
    -o PermitOpen=127.0.0.1:18600 -o AllowAgentForwarding=no -o X11Forwarding=no
exec setpriv --reuid=pilot --regid=pilot --init-groups --reset-env /bin/sh /opt/pilot/validator.sh
