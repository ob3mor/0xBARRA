# Local Elastic deployment

## Prerequisites

Use a local Linux container host or Docker Desktop with a Linux backend. Verify Docker Engine, Compose v2, available memory and SSD space. Use a supported host kernel configuration for the pinned Elastic release; on a Linux lab host inspect vm.max_map_count and set it to 1048576 if required by the upstream container guidance. Such host configuration is an operator action, not performed by these scripts. Containers must not be published on a public interface.

The checked-in version is identical for Elasticsearch and Kibana. It was selected from upstream release documentation. Before upgrading, read upstream security advisories and release notes and validate both images and integrations together. No image is claimed to be tested until the runtime workflow has actually passed.

## Prepare and start

From repository root:

```text
python scripts/init_local.py
docker compose --env-file infra/local/.env -f infra/local/compose.yaml config --quiet
docker compose --env-file infra/local/.env -f infra/local/compose.yaml up -d --wait --wait-timeout 600
docker compose --env-file infra/local/.env -f infra/local/compose.yaml ps
python scripts/smoke_local.py
```

Initialization generates unique hexadecimal secrets and protects the local secret directory with current-user/SYSTEM ACLs on Windows or 0700/0600 on POSIX. It preserves existing secrets and .env. Local Compose secrets are file mounts, not an encrypted external vault. The isolated root setup copies them into a separate named runtime volume with root:0 ownership, 0750 directory and 0640 file permissions. Non-root application containers use read-only access through their existing group 0. Host permissions are not widened. Do not share or commit secrets. Retain the runtime volume only as part of this trusted local lab and protect it with the same care as other secret backups.

The setup service generates the local CA and leaf certificates inside a named Docker volume. The smoke script exports only the public CA into ignored infra/local/certs/ca.crt, validates certificate hostnames and TLS, checks unauthenticated Elasticsearch is rejected, verifies active Basic licensing, cluster health and Kibana availability, then indexes/searches a synthetic marker. Cleanup deletes only its uniquely named commandshield-smoke-* index. It never tests Windows prevention or live detection rules.

## Browser trust and administrator login

Open https://localhost:5601 only after trusting the public CA. Verify the CA fingerprint on the local host before an operator imports it into their user/browser trust store. Do not bypass browser certificate warnings or set verification_mode:none. Administrator login: elastic, with the locally generated elastic_password.txt. Do not reuse the kibana_system identity interactively. Remove lab CA trust when retiring the lab.

## Endpoint connection

The secure default works from the container host. A separate endpoint needs an authorized private tunnel forwarding its localhost:9200 to the container host's localhost:9200. Use the public CA and a dedicated ingest credential. See endpoint-onboarding.md. This repository does not install SSH, alter the firewall or expose a LAN listener automatically.

## Stop, restart and persistence

```text
docker compose --env-file infra/local/.env -f infra/local/compose.yaml stop
docker compose --env-file infra/local/.env -f infra/local/compose.yaml up -d --wait --wait-timeout 600
```

Use down without -v to remove containers while keeping data. Never use down -v unless deliberate destruction of this disposable lab is authorized and needed data is backed up. Initial secrets must match persisted Elasticsearch users; editing the local secret file is not password rotation. Use the authenticated security API and synchronized local secret update for deliberate rotation. Preserve all Kibana encryption keys to keep saved objects readable.

## Backup and recovery

Use Elasticsearch's authenticated snapshot API and a registered repository for index backups; a live filesystem copy is not a supported Elasticsearch snapshot. Until a snapshot repository is configured and restore-tested, mark backups NOT VALIDATED. Export real Kibana saved objects separately. Keep secrets and the certificate volume in an encrypted operator-controlled backup; do not put them in Git. Validate recovery on a separate disposable lab before claiming it works. See backup-recovery.md.

## Troubleshooting

Inspect compose ps first. On certificate setup failure, inspect for partial volume state; do not regenerate a trusted CA silently. For Elasticsearch failures check host memory, kernel setting, disk space, certificate paths and whether persisted credentials match files. Yellow can be normal for replicas on a single-node lab; red is not acceptable. For Kibana check credentials service success, certificate trust and resource limits. Inspect logs locally and redact before sharing; logs may contain sensitive data. The bootstrap retries and smoke requests are bounded and failures return a nonzero exit code.

Snapshot restore can expose disk pressure even when an initial small index was writable. Run 39942160825 recorded a `disk_threshold` allocation denial on the restored primary. Inspect node filesystem counters and the allocation explanation; free capacity or resize storage rather than disabling disk safeguards. The hosted integration job reclaims only fixed unused Android/Haskell SDK directories on its own disposable Linux runner and checks headroom before pulling images. This cleanup is not performed on a developer workstation. See [Elastic disk allocation settings](https://www.elastic.co/docs/reference/elasticsearch/configuration-reference/cluster-level-shard-allocation-routing-settings).

Primary references: [Elastic Docker setup](https://www.elastic.co/docs/deploy-manage/deploy/self-managed/install-elasticsearch-with-docker), [Compose example](https://www.elastic.co/docs/deploy-manage/deploy/self-managed/install-elasticsearch-docker-compose), [Kibana Docker configuration](https://www.elastic.co/docs/deploy-manage/deploy/self-managed/install-kibana-with-docker), [release notes](https://www.elastic.co/docs/release-notes/elasticsearch).
