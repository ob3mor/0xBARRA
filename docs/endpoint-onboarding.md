# Windows collection and private transport — Omar/Rawda, CS-12/13

Two explicit paths are supplied. [Native Windows run 39982987945](https://github.com/ob3mor/Threate-WIN-Hunter/actions/runs/39982987945) executed the actual collector CLI/private checkpoints against a same-VM native Elasticsearch Basic node over verified loopback TLS: eight source marker records matched within 32.11 seconds, with outage replay and simultaneous local prevention verified. The separate-endpoint private tunnel path remains untested. Linux CI separately validates redacted artifact/batch ingestion into Compose.

## Reproducible CI path

Windows generates benign actual 4688/4104/Sysmon 1 and applicable policy events. An allowlist mapper pseudonymizes identities and replaces scripts/commands. Only redacted artifacts move to Linux. A durable SQLite collector sends source identities over verified loopback TLS using an API key limited to create_doc on one exact index.

The integration test stops Elasticsearch, verifies pending records, restarts it, compares source/indexed content, then replays after simulated acknowledgement loss. Stable _create IDs prevent duplicates. This batch artifact transport does not prove a continuously connected Windows agent, a 120-second delivery SLA, or concurrent local prevention during the same outage.

## Private live collector

Latest full native proof: [39982987945](https://github.com/ob3mor/Threate-WIN-Hunter/actions/runs/39982987945), eight exact marker matches within 32.11 seconds, 32 total delivered events and successful joint outage/prevention/rollback. Create-only bulk requests are bounded to 100 events / 4 MiB; only matching 201/409 item acknowledgements advance delivery receipts. Partial failures and lost responses remain queued for stable-ID replay. The key retains only create_doc on the exact precreated index. Search visibility follows normal Elasticsearch refresh; the lab's separate administrator requests a refresh only when verifying search counts.

Use Python 3.12 and `scripts/windows_collector.py` after enabling source logging separately. It invokes the read-only exporter, maps actual fields, advances channel checkpoints only after durable enqueue and retries delivery. It does not execute collected command/script text or install a service/Fleet policy.

1. Start the pinned Basic stack using [installation](../README.md). Keep listeners on loopback. For a separate Windows VM use an existing authorized SSH tunnel: `ssh -N -L 127.0.0.1:9200:127.0.0.1:9200 lab-user@container-host`. Verify the server host key independently; this repo does not provision SSH or open a firewall.
2. Copy only the public ca.crt to a protected endpoint path. The client connects to https://localhost:9200 and verifies CA plus hostname. Do not copy private keys or disable TLS checks.
3. As setup administrator, create an exact commandshield-... index using the reviewed keyword/date mappings in `scripts/integration_lab.py:mappings`. The runtime identity has no setup/template privilege.
4. Create an encoded API key with empty cluster privileges and create_doc on that exact index only. Save its encoded value in a private file, never in command arguments, Git, Trello or transcripts.
5. Run from repository root, substituting paths and the exact index:

```powershell
python scripts/windows_collector.py --private-state C:\private\commandshield-state --index commandshield-windows-lab --api-key-file C:\private\ingest.key --ca C:\private\ca.crt
```

Use `--help` for current channel/polling options. The state directory is ACL-protected to the current user/SYSTEM and contains private names, commands, scripts and SQLite data. Do not upload it as redacted evidence. Appropriate event-reader privileges are required. Missing/disabled required channels and log resets are explicit errors needing operator action. Stopping the process stops collection; reverting source logging is a separate action.

The bounded spool fails instead of silently dropping data. Monitor queue errors and disk usage. Source event logs can rotate during a long outage, so no unlimited no-loss guarantee is made. Do not delete checkpoints/spool to conceal a gap. Endpoint-state retention and Elasticsearch retention are separate responsibilities.

## Alternatives and acceptance

`logging/elastic/winlogbeat.yml.example` remains an untested Winlogbeat fallback template. Pin and authenticate a compatible official release, validate configuration and install templates/pipelines with a separate setup identity before ingest-only use. Fleet/Elastic Agent assets are not installed by the custom collector. See [Winlogbeat installation](https://www.elastic.co/docs/reference/beats/winlogbeat/winlogbeat-installation-configuration).

Match original host, UTC timestamp, provider/channel, code and record ID to indexed data; inspect actual process fields. Test direct latency, log rotation, outage/replay and permissions on the intended endpoint. Synthetic rule fixtures cannot satisfy source-delivery acceptance.
