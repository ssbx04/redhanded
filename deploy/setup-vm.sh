#!/usr/bin/env bash
# One-time server setup: dedicated user, locked-down directories, a secrets file. Idempotent.
# Run as root on the server:  sudo bash deploy/setup-vm.sh
set -euo pipefail

APP_USER=app
CODE_DIR=/opt/app
DATA_DIR=/var/lib/app
ENV_FILE=/etc/app.env

id "$APP_USER" &>/dev/null || useradd --system --no-create-home --shell /usr/sbin/nologin "$APP_USER"

mkdir -p "$CODE_DIR" "$DATA_DIR"
chown root:root "$CODE_DIR"                 # code is root-owned; the service can read but not modify it
chown "$APP_USER:$APP_USER" "$DATA_DIR"     # data is the only thing the service owns
chmod 750 "$CODE_DIR"
chmod 700 "$DATA_DIR"

if [ ! -f "$ENV_FILE" ]; then
  umask 077
  cat > "$ENV_FILE" <<EOF
APP_SECRET=$(node -e "console.log(require('crypto').randomBytes(32).toString('hex'))")
ADMIN_TOKEN=$(node -e "console.log(require('crypto').randomBytes(24).toString('hex'))")
PORT=3000
HOST=127.0.0.1
DATA_DIR=$DATA_DIR
COOKIE_SECURE=1
TRUST_PROXY=1
TURNSTILE_SITE_KEY=
TURNSTILE_SECRET=
EOF
  chown root:root "$ENV_FILE"
  chmod 600 "$ENV_FILE"                      # secrets readable by root only
  echo "Generated $ENV_FILE (secrets inside). Add your Turnstile keys there if you use Turnstile."
fi

echo "Done. Put the code in $CODE_DIR (npm ci --omit=dev), install deploy/app.service, then: systemctl enable --now app"
