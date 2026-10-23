# Backup and recovery — Omar, CS-05/23

`scripts/integration_lab.py` exercises actual Elasticsearch fs snapshots on the pinned Basic stack. A named snapshots volume is mounted only into the setup container and Elasticsearch; path.repo names that exact mount. The setup container grants the official Elasticsearch user group access without exposing a host directory.

The harness registers a unique repository, snapshots only its unique test index without global state, waits for SUCCESS, restores into a different named index and compares counts. It exports actual Kibana objects with deep references and imports them into a separate space. A populated-stack restart separately checks indexed counts, Basic license and dashboard availability. Read snapshot_restore, dashboard and restart_persistence in that invocation's integration-summary.json; only PASS is validation.

This demonstrates an independent index restore on the same transient host. It does not prove an off-host backup, whole-cluster recovery, user/role restore or Windows VM snapshot recovery. A snapshots volume can be lost with the host. Do not call a copied active data directory a consistent backup.

Actual recovered evidence: [run 39944887401](https://github.com/ob3mor/Threate-WIN-Hunter/actions/runs/39944887401) completed the integration stage successfully before owner cancellation. The restored index contained the same twenty document IDs and full source payloads; a populated-stack restart retained the original data, dashboard and Basic license. Original results/hashes are retained in `tests/evidence/runs/integration-39944887401/`. The later browser Discover failure and overall cancellation are recorded separately.

For a persistent lab, choose an authorized off-host repository, test compatibility on a separate disposable environment and retain encrypted operator backups of stable Kibana encryption keys, credentials and certificate trust. Keep secret contents outside Git/Trello and record integrity fingerprints instead. Index counts alone do not prove every application object is usable; inspect searches, alerts and dashboard panels after restore.

To preserve local data, use Compose stop or down without -v. Deleting volumes destroys unbacked data/trust. CI down -v is limited to its own disposable stack; do not copy that teardown command into a persistent recovery procedure. Windows policy restoration is a separate [rollback](rollback.md).
