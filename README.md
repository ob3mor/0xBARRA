# CommandShield

**Windows threat hunting and local hardening with Elastic Basic.**

Collect Windows telemetry, investigate PowerShell, CMD, WMI and service execution, and validate scoped AppLocker controls. Local policies operate independently of Elastic availability.

[Getting started](#getting-started) · [Architecture](docs/ARCHITECTURE.md) · [Documentation](#documentation)

## What it does

- **Collect:** Security 4688, PowerShell 4104, Sysmon 1 and policy events through a private, durable collector.
- **Detect:** Four EQL rules with labelled positive and benign controls.
- **Investigate:** A nine-panel Kibana dashboard and practical investigation playbooks.
- **Harden:** Audit-first AppLocker experiments, narrowly scoped enforcement and verified rollback.

```mermaid
flowchart LR
    W[Windows event logs] --> C[Durable collector]
    C -->|Verified TLS| E[Elasticsearch Basic]
    E --> K[Kibana dashboards and alerts]
    P[Local Windows policies] --> W
```

The lab uses matching Elasticsearch and Kibana **9.5.5**, authenticated HTTPS and loopback listeners. Active Directory and cloud services are optional.

## Getting started

**Requirements:** Git and Python 3.11+. Running Elastic also requires Docker with Compose v2, a Linux container backend and approximately 8 GiB RAM for a small lab.

```powershell
git clone https://github.com/ob3mor/Threate-WIN-Hunter.git
cd Threate-WIN-Hunter
python -m venv .venv
.venv\Scripts\python -m pip install -r requirements-dev.txt
.venv\Scripts\python -m unittest discover -s tests -v
```

On Linux/macOS, use `.venv/bin/python`. Read the [installation guide](docs/local-deployment.md) for host prerequisites, certificate trust and troubleshooting.

### Start Elastic

```text
python scripts/init_local.py
docker compose --env-file infra/local/.env -f infra/local/compose.yaml config --quiet
docker compose --env-file infra/local/.env -f infra/local/compose.yaml up -d --wait --wait-timeout 600
python scripts/smoke_local.py
```

Open **https://localhost:5601** after trusting the generated public lab CA. The initial user is `elastic`; its password is stored locally in the ignored file `infra/local/secrets/elastic_password.txt`.

Use Compose `stop` to retain data. **`down -v` deletes lab volumes.** Follow [backup and recovery](docs/backup-recovery.md) before removing data or changing persisted credentials.

### Work with Windows

Use a **disposable isolated Windows lab** with recovery access. Follow the [logging guide](windows/logging/README.md), [policy guide](windows/policies/README.md) and [collector onboarding](docs/endpoint-onboarding.md). The guarded policy experiments must not run on a primary workstation.

## Validation status

Local validation currently passes **53 tests**, with one documented Windows symlink skip. Hosted runs verify Windows collection within 32.11 seconds, scoped AppLocker prevention during an Elastic outage, exact rollback, four scheduled rules using synthetic inputs, dashboard/Discover rendering, role permissions and index restore/restart.

Executed checks, retained evidence and remaining limitations are documented in the [verification record](docs/verification.md). ASR behavior and Windows VM snapshot recovery are unproven. Synthetic detection tests are explicitly labelled and remain separate from endpoint evidence.

## Documentation

[Scope](docs/scope.md) · [Detections](detection/rules/README.md) · [Dashboard](dashboards/README.md) · [Playbooks](docs/playbooks/README.md) · [QA matrix](tests/test-matrix.md) · [RBAC](docs/rbac-matrix.md) · [Rollback](docs/rollback.md) · [Demo](docs/demo.md)

See the [contributor guide](docs/WORKFLOW.md) for development and [SECURITY.md](SECURITY.md) for reporting issues.

[Azure](infra/azure/README.md) is a brief optional demonstration, gated by explicit scope and cost approval.
