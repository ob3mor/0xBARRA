# Elastic roles and private access — Omar, CS-23

The runtime implementation is `scripts/integration_lab.py:provision_roles`. Actual execution status is recorded per persona in integration-summary.json; a proposed matrix alone is not proof of provisioned access. Test identities are temporary and removed during cleanup, not persistent teammate accounts.

All three runtime personas passed their positive/negative operations and temporary identity cleanup in the completed integration stage of [39944887401](https://github.com/ob3mor/Threate-WIN-Hunter/actions/runs/39944887401). Its original summary is retained with hashes. Workflow cancellation and a later Discover browser failure do not turn those completed checks into an overall browser or independent-review pass.

| Persona | Granted scope | Positive check | Forbidden checks |
|---|---|---|---|
| Setup administrator | Isolated lab lifecycle | Setup, role/index creation | Kept separate from runtime identities |
| Detection editor | Exact test space, read/view_index_metadata on exact telemetry and alert index; installed Security feature editing | Source count, dashboard read, disabled-rule create/delete | Telemetry writes, user administration |
| Investigator | Same exact read-only indices/space | Source count, dashboard read | Telemetry writes, user administration, dashboard/rule creation |
| QA reviewer | Same read-only scope | Source count, dashboard read | Same denied operations as investigator |
| Collector | create_doc on one precreated exact index; no cluster privilege | Source delivery/replay | No setup or interactive Kibana privilege granted |

The installed Basic release's actual feature IDs are discovered through /api/features (Discover, Dashboard and Security). Roles are created through the supported Kibana role API so space privileges are translated correctly. No wildcard indices/spaces or superuser runtime identities are used. API-key permission is limited to manage_own_api_key for the detection editor, not all-user administration. Scheduled rule behavior and UI editing are tested separately.

For 9.5.5, the observed catalogue exposes `discover_v2`, `dashboard_v2` and `securitySolutionRulesV4`. The rules feature explicitly separates read and all API/alerting privileges in [the release's feature definition](https://github.com/elastic/kibana/blob/v9.5.5/x-pack/solutions/security/packages/features/src/rules/v4_features/kibana_features.ts). Unknown catalogues fail closed; feature registration alone does not prove the dedicated identity tests passed.

Elasticsearch/Kibana listen only on loopback with authenticated HTTPS. Separate endpoints use an independently authorized private SSH tunnel and trusted public CA. No public listener, trial activation or Azure resource is configured.

Retention verification applies a seven-day ILM policy only to the unique integration index and reads back the actual managed state. Seven days of elapsed deletion is not simulated. The SQLite collector bounds logical payloads to 64 MiB, one event to 1 MiB and the queue to 10,000 records. Database/WAL overhead needs additional disk space. Delivered receipts are pruned; deduplication remains in Elasticsearch stable document IDs. Source logs may rotate during prolonged outages; monitor errors/capacity.

See [backup/recovery](backup-recovery.md) for same-host snapshot limits. Credentials are generated privately, never included in evidence exports, and destroyed with the disposable runner.
