# Documentation

## 0xBΛRRΛ

- [Architecture](v4/ARCHITECTURE.md)
- [Threat model and privacy](v4/THREAT_MODEL.md)
- [Policy matrix](v4/POLICY_MATRIX.md)
- [Build, install and recover](v4/OPERATIONS.md)
- [Verification](v4/VERIFICATION.md)

## CommandShield lab archive

The guides and evidence below document the earlier Windows telemetry and Elastic lab. Recorded test outcomes apply to their original commits. See the [original project overview and screenshots](https://github.com/ob3mor/Threate-WIN-Hunter/blob/43e53044878153f876a59900ab12cee5daf4fc27/README.md).

### Start and operate the lab

| Guide | Purpose |
|---|---|
| [Installation](local-deployment.md) | Prerequisites, Docker, TLS trust, login and troubleshooting |
| [Architecture](ARCHITECTURE.md) · [Scope](scope.md) | Data flow, trust boundaries and supported scenarios |
| [Windows inventory](lab-inventory.md) · [Collector onboarding](endpoint-onboarding.md) | Observed lab capabilities and event delivery |
| [Windows logging](../windows/logging/README.md) · [Policy lab](../windows/policies/README.md) | Source configuration, audit, limited enforcement and restoration |
| [RBAC](rbac-matrix.md) · [Backup](backup-recovery.md) · [Rollback](rollback.md) | Access boundaries and recovery procedures |

### Investigate and verify

| Guide | Purpose |
|---|---|
| [Hunting hypotheses](../detection/hunting-hypotheses.md) · [Rules](../detection/rules/README.md) | Four tool families, queries, fixtures and limitations |
| [Dashboard](../dashboards/README.md) · [Playbooks](playbooks/README.md) | Visual investigation and analyst decisions |
| [QA matrix](../tests/test-matrix.md) · [Evidence](../tests/evidence/README.md) | Case contracts, retained runs, screenshots and integrity hashes |
| [Verification](verification.md) · [Delivery status](project-status.md) | Actual results, historical failures and remaining coverage |
| [Performance](../tests/performance-report.md) · [Demo](demo.md) | Controlled observations and a reproducible walkthrough |

### Repository map

| Directory | Contents |
|---|---|
| `windows/` | Logging, read-only inspection and guarded policy experiments |
| `logging/` | Windows-to-ECS mappings and Sysmon guidance |
| `detection/` | Hypotheses, research, rule definitions and labelled scenarios |
| `dashboards/` | Native Kibana provisioning and import/export guidance |
| `infra/local/` | The pinned self-managed Elastic Basic stack |
| `scripts/` | Collection, integration, diagnostics and validation tools |
| `tests/` | Unit tests, fixtures, acceptance contracts and current evidence |
| `.github/` | CI, PR/issue templates and [project administration](../.github/project/README.md) |

For development, read [WORKFLOW.md](WORKFLOW.md). Optional Azure requirements are kept in [Scope](scope.md#optional-cloud), alongside the local-first decision; no cloud provisioning code is included.
