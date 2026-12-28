#!/bin/sh
# Generate inside a private directory, preserving all existing secrets.
set -eu
umask 077
cd "$(dirname "$0")"
mkdir -p secrets
chmod 700 secrets
for file in owner app metrics; do
  if [ ! -e "secrets/$file" ]; then
    openssl rand -hex 32 >"secrets/$file"
  fi
  test -s "secrets/$file"
done
if [ ! -e secrets/tenants.json ]; then
  printf '%s\n' '{}' >secrets/tenants.json
fi
# Compose mounts these individual files read-only for the unprivileged container UID.
# The parent is private on the host. Only mount the required files for each service.
chmod 444 secrets/owner secrets/app secrets/tenants.json secrets/metrics
echo 'PostgreSQL and monitoring secrets ready. Keep deploy/secrets private and backed up.'
