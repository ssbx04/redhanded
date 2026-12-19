#!/usr/bin/env bash
# Read-only security audit of the host. Changes nothing. Run on the server:
#   bash deploy/audit.sh          (some checks use sudo for details)
SERVICE=${SERVICE:-app}
ENVFILE=${ENVFILE:-/etc/app.env}
set +e
echo "== OS =="; . /etc/os-release 2>/dev/null; echo "$PRETTY_NAME / kernel $(uname -r)"
echo "== reboot required =="; test -f /var/run/reboot-required && echo YES || echo no
echo "== listening ports (0.0.0.0 = world-exposed) =="; sudo ss -tlnp 2>/dev/null | awk 'NR==1 || /LISTEN/{print $4, $7}'
echo "== firewall (ufw) =="; sudo ufw status verbose 2>/dev/null | head -15 || echo "ufw not installed (on a cloud VM, check the provider firewall / security group)"
echo "== fail2ban =="; systemctl is-active fail2ban 2>/dev/null; sudo fail2ban-client status 2>/dev/null | head -3
echo "== SSH (effective) =="; sudo sshd -T 2>/dev/null | grep -E '^(passwordauthentication|permitrootlogin|pubkeyauthentication|kbdinteractiveauthentication) '
echo "== secrets & paths =="; sudo ls -l "$ENVFILE" 2>/dev/null; ls -ld /opt/$SERVICE /var/lib/$SERVICE 2>/dev/null
echo "== service hardening =="; systemctl cat "$SERVICE" 2>/dev/null | grep -E 'User=|NoNewPrivileges|ProtectSystem|ProtectHome|PrivateTmp|Restrict|CapabilityBounding|ReadWritePaths|LockPersonality|SystemCallFilter'
echo "== automatic updates =="; systemctl is-active unattended-upgrades 2>/dev/null || echo "unattended-upgrades inactive/absent"
echo "== pending security updates =="; sudo apt-get -s upgrade 2>/dev/null | grep -ic security
echo
echo "Good signs: key-only SSH (passwordauthentication no, permitrootlogin no), only 22/80/443 exposed,"
echo "app on 127.0.0.1, 600 secrets, hardened service, fail2ban active, auto-updates on."
