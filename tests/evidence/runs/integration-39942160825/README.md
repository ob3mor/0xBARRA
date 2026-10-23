# Actual integration exports — overall run failed

Source: [GitHub run 39942160825](https://github.com/ob3mor/Threate-WIN-Hunter/actions/runs/39942160825), implementation head `1d5b74b080704f4c721df4fae2f79b6fabab689d`.

`dashboard.json`, `dashboard.ndjson` and `rules.ndjson` preserve actual API-returned artifact bytes. The running Basic stack persisted nine dashboard panels and imported the real export into a separate space. Four scheduled detection rules matched only the expected labelled synthetic fixtures; the service sequence used both intended source fixtures. CMD refinement and dedicated-identity positive/negative RBAC checks passed.

`stage-log.txt` is an allowlist excerpt of actual GitHub log lines: per-check statuses, restore allocation counters/deciders and container state only. It contains no arbitrary application logs, endpoint source, environment, request bodies, secrets or server error text. The original artifact/log hashes are recorded in `manifest.json`; archive tests verify retained bytes.

The overall run FAILED. Restore primary allocation was denied by `disk_threshold` and `restore_in_progress`, leaving global health red; restart health then failed. No OOM was recorded. An unavailable Kibana endpoint during identity cleanup prevented the integration summary from being written. The browser step therefore failed before login because its summary prerequisite was absent. No rendered dashboard screenshot, snapshot recovery or independent QA acceptance is claimed for this run.

Later code frees disposable runner disk headroom without disabling Elasticsearch safeguards, cleans up only the unique failed restore target and preserves reports on cleanup errors. Those changes require their own successful execution; this historical result is not rewritten.
