#!/usr/bin/env bash
set -euo pipefail
# File-backed Compose secrets preserve host ownership on Linux. The isolated
# root setup stages them for the official non-root image users (group 0).
mkdir -p /runtime-secrets
chown root:0 /runtime-secrets
chmod 750 /runtime-secrets
# Isolated lab snapshot repository. Separate named volume; not an off-host backup.
mkdir -p /snapshots
chown root:0 /snapshots
chmod 770 /snapshots
for name in elastic_password kibana_password security_key saved_objects_key reporting_key; do
  cp "/run/secrets/$name" "/runtime-secrets/$name"
  chown root:0 "/runtime-secrets/$name"
  chmod 640 "/runtime-secrets/$name"
done
cd /usr/share/elasticsearch
if [[ ! -f /certs/.ready ]]; then
  # Refuse partial state rather than silently replacing a trusted CA.
  if [[ -f /certs/ca/ca.crt ]]; then
    echo 'Partial certificate state: inspect the certs volume before recovery.' >&2
    exit 1
  fi
  bin/elasticsearch-certutil ca --silent --pem --out /certs/ca.zip
  unzip -q /certs/ca.zip -d /certs
  bin/elasticsearch-certutil cert --silent --pem \
    --in /opt/commandshield/instances.yml \
    --ca-cert /certs/ca/ca.crt --ca-key /certs/ca/ca.key \
    --out /certs/instances.zip
  unzip -q /certs/instances.zip -d /certs
  rm /certs/ca.zip /certs/instances.zip
  chown -R root:0 /certs
  find /certs -type d -exec chmod 750 {} \;
  find /certs -type f -exec chmod 640 {} \;
  chmod 600 /certs/ca/ca.key
  touch /certs/.ready
fi
