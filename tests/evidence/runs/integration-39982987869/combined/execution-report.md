# Actual lab execution report

Execution and peer acceptance are separate. All PASS entries still await independent review.

| Case | Execution | Evidence / remaining gap |
|---|---|---|
| T01 | PASS | Actual benign PowerShell source observations and successful command exit in disposable Windows job |
| T02 | PASS | Actual benign CMD process observations and successful command exit |
| T03 | PASS | Authenticode/schema-validated actual Sysmon Event 1 source with observed parent process name |
| T04 | PASS | Actual native event reader/live collector delivered 4688/4104/Sysmon 1 with exact source fields within the measured original 120-second window; see separate Windows-native run |
| T05 | PASS | Actual persisted/scheduled Kibana rules matched intended labelled synthetic controls after successful execution; no unexpected fixture IDs |
| T06 | PASS | Actual persisted/scheduled Kibana rules matched intended labelled synthetic controls after successful execution; no unexpected fixture IDs |
| T07 | PASS | Actual persisted/scheduled Kibana rules matched intended labelled synthetic controls after successful execution; no unexpected fixture IDs |
| T08 | PASS | Actual persisted/scheduled Kibana rules matched intended labelled synthetic controls after successful execution; no unexpected fixture IDs |
| T09 | PASS | Actual persisted/scheduled Kibana rules matched intended labelled synthetic controls after successful execution; no unexpected fixture IDs |
| T10 | PASS | Benign scoped action allowed with actual matching AppLocker 8003 record |
| T11 | NOT RUN | Required complete case evidence not yet established |
| T12 | PASS | Actual denied target with matching 8004 event; ordinary CMD control allowed |
| T13 | PASS | Saved local policy state restored and test executable allowed after a verified block |
| T14 | PASS | Native Elasticsearch stopped during actual scoped 8004 block and allowed CMD; durable policy-event queue replayed with exact identity and zero duplicates after restart, then Windows policy rolled back |
| T15 | PASS | Dedicated identity positive/negative API operations under exact space/index privileges |
| T16 | PASS | Actual snapshot restored into independent index and data/dashboard survived service restart |

## Limits

Linux source transport is an explicit redacted artifact/batch path. When supplied, separate Windows-native evidence covers direct local delivery and simultaneous prevention/outage. Snapshot restore, ASR behavior and recovery are claimed only when actual checks pass. No Azure resources or reviewer identities are invented.
