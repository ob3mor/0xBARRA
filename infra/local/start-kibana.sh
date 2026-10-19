#!/usr/bin/env bash
set -euo pipefail
cd /usr/share/kibana
if [[ ! -f config/kibana.keystore ]]; then
  bin/kibana-keystore create
fi
# Keep sensitive settings out of Kibana's command-line environment translation.
bin/kibana-keystore add elasticsearch.password --stdin --force < /run/secrets/kibana_password
bin/kibana-keystore add xpack.security.encryptionKey --stdin --force < /run/secrets/security_key
bin/kibana-keystore add xpack.encryptedSavedObjects.encryptionKey --stdin --force < /run/secrets/saved_objects_key
bin/kibana-keystore add xpack.reporting.encryptionKey --stdin --force < /run/secrets/reporting_key
exec /usr/local/bin/kibana-docker
