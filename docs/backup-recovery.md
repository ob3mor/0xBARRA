# Backup and recovery

Status: operator runbook; snapshot restore is NOT VALIDATED in the foundation.

1. Keep index backups through Elasticsearch's snapshot API with a dedicated registered repository and minimum required privileges. Choose a local repository path and capacity in a reviewed change. Do not copy an active Elasticsearch data directory and call it a consistent backup.
2. Export Kibana saved objects (dashboard, data view and rules where supported) from the actual installed release. Preserve required references and document import ordering. Never fabricate saved-object IDs.
3. Preserve stable Kibana encryption keys, Elasticsearch credentials and certificate trust in an encrypted operator-controlled backup separate from Git. Private CA/leaf keys remain sensitive. Record fingerprint and integrity checks, not key contents.
4. Restore onto a separate disposable local environment. Verify version compatibility, certificate identity, authenticated access, index counts, known sample queries and Kibana object usability.
5. Record commands and actual failures. Only label backup/recovery verified after a successful independent restore. Deleting Docker volumes destroys unbacked lab data and certificate trust.
