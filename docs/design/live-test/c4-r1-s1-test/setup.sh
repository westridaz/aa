#!/usr/bin/env bash
# Run ON KMS as the deploying (non-root) user. Creates the project folder and fresh credentials. Starts nothing. Changes no firewall.
set -euo pipefail
SRC=$(cd "$(dirname "$0")" && pwd); P=$HOME/docker/aa/c4-r1-s1-test
[ ! -e "$P/.env" ] || { echo ".env already exists: refusing to overwrite credentials"; exit 1; }
mkdir -p "$P" && chmod 700 "$P"
cp "$SRC/docker-compose.yml" "$SRC/docker-compose.none.yml" "$SRC/verify.sh" "$SRC/runner.sh" "$SRC/shots.mjs" "$P/"; chmod 700 "$P/verify.sh" "$P/runner.sh"
umask 077
{ sed -e '/^T_SECRET_KEY=/d;/^T_FERNET_KEY=/d;/^T_ADMIN_PASSWORD=/d' "$SRC/env.example"
  echo "T_SECRET_KEY=$(openssl rand -base64 48 | tr -d '\n')"
  echo "T_FERNET_KEY=$(openssl rand -base64 32 | tr '+/' '-_' | tr -d '\n')"
  echo "T_ADMIN_PASSWORD=$(openssl rand -base64 18 | tr -d '\n')"
} > "$P/.env"
chmod 600 "$P/.env"
echo "created $P (700) with a new .env (600). The admin password exists only in that file."
