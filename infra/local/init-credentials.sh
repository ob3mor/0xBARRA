#!/usr/bin/env bash
set -euo pipefail
elastic_password=$(cat /run/commandshield-secrets/elastic_password)
kibana_password=$(cat /run/commandshield-secrets/kibana_password)
# Generated credentials contain only hexadecimal characters; refuse unsafe edits.
[[ "$elastic_password" =~ ^[a-f0-9]{64}$ ]]
[[ "$kibana_password" =~ ^[a-f0-9]{64}$ ]]
for attempt in {1..30}; do
  if curl --silent --fail --cacert config/certs/ca/ca.crt \
    -u "elastic:${elastic_password}" -H 'Content-Type: application/json' \
    -X POST https://elasticsearch:9200/_security/user/kibana_system/_password \
    --data-binary "{\"password\":\"${kibana_password}\"}" >/dev/null; then
    echo 'Kibana system credential configured.'
    exit 0
  fi
  sleep 2
done
echo 'Credential initialization failed; inspect service status without sharing secrets.' >&2
exit 1
