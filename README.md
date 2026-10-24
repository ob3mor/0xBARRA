<p align="center">
  <img src="docs/assets/commandshield-banner.svg" alt="CommandShield — follow the event, understand the execution. Windows telemetry, Elastic Basic and local controls." width="100%">
</p>

<p align="center">
  <strong>Windows threat hunting. Clear investigations. Local control.</strong><br>
  Collect Windows events, investigate suspicious execution in Kibana, and validate scoped AppLocker controls—even when Elastic is offline.
</p>

<p align="center">
  <a href="https://github.com/ob3mor/Threate-WIN-Hunter/actions/workflows/validate.yml"><img src="https://img.shields.io/badge/Validation-Windows_%2B_Linux-101c25?style=flat-square&amp;labelColor=263b45&amp;color=62efbe" alt="Open the Windows and Linux validation workflow"></a>
  <img src="https://img.shields.io/badge/Elastic-9.5.5-101c25?style=flat-square&amp;labelColor=263b45&amp;color=62efbe" alt="Elasticsearch and Kibana 9.5.5">
  <img src="https://img.shields.io/badge/Python-3.11%2B-101c25?style=flat-square&amp;labelColor=263b45&amp;color=62efbe" alt="Python 3.11 or newer">
  <img src="https://img.shields.io/badge/Stack_edition-Self--managed_Basic-101c25?style=flat-square&amp;labelColor=263b45&amp;color=62efbe" alt="Self-managed Elastic Basic edition">
</p>

<p align="center">
  <a href="#see-it-in-action">Screenshots</a> ·
  <a href="#how-it-works">How it works</a> ·
  <a href="#quick-start">Quick start</a> ·
  <a href="#verified-in-the-lab">Verified results</a> ·
  <a href="#explore-the-project">Documentation</a>
</p>

## See it in action

**One investigation workspace for PowerShell, CMD, WMI and service execution.** Follow process context, compare activity by host, and inspect the source behind each observation.

[![CommandShield Kibana dashboard with PowerShell, CMD, WMI and service-execution panels](tests/evidence/runs/integration-39982987869/kibana-dashboard.png)](tests/evidence/runs/integration-39982987869/kibana-dashboard.png)

*Actual Kibana lab capture. The dashboard contains redacted Windows records alongside visibly labelled synthetic detection controls.*

| Inspect the original event | Check the policy outcome |
|:---:|:---:|
| [![Discover showing actual Windows 4688, 4104, Sysmon 1 and AppLocker records, filtered to synthetic false](tests/evidence/runs/integration-39982987869/kibana-source-discover.png)](tests/evidence/runs/integration-39982987869/kibana-source-discover.png) | [![Kibana panels separating audited and blocked events, synthetic and source records, and alert severity](tests/evidence/runs/integration-39982987869/kibana-dashboard-counts.png)](tests/evidence/runs/integration-39982987869/kibana-dashboard-counts.png) |
| Match timestamps, event codes and source record IDs. This view filters to `commandshield.synthetic: false`. | Separate **audited** from **blocked** and keep synthetic inputs visible. Severity totals include sequence building blocks and tuning trials. |

Click any screenshot for the full image. These genuine browser captures come from the [verified lab run](https://github.com/ob3mor/Threate-WIN-Hunter/actions/runs/39982987869); original exports and SHA-256 hashes are kept in the [evidence package](tests/evidence/runs/integration-39982987869/README.md).

## What you can do

| Capability | In plain English |
|---|---|
| **Collect Windows activity** | Bring Security **4688**, PowerShell **4104**, Sysmon **1** and AppLocker events into a consistent event format. A private collector buffers events through outages and replays them safely. |
| **Hunt execution patterns** | Use four EQL rules to investigate PowerShell, unusual CMD parent processes, WMI ancestry and service-based execution. Each rule includes positive and benign controls. |
| **Investigate with context** | Explore nine dashboard panels, inspect event details, and follow practical playbooks for the four execution families. |
| **Validate local controls** | Start with AppLocker audit, test a narrow block in an isolated lab, confirm normal commands still work, then restore the exact policy baseline. |
| **Check recovery and access** | Verify dedicated user permissions, retained data, index snapshot restore and service restart with recorded evidence. |

## How it works

```mermaid
flowchart LR
    W[Windows event logs] --> C[Durable collector]
    C -->|Verified TLS| E[Elasticsearch Basic]
    E --> K[Kibana investigations]
    P[Local Windows policies] --> W
```

**Windows creates the event → the collector delivers it → Elastic makes it searchable.** Local Windows policies enforce the scoped control independently of the collector or Elastic.

The stack pins Elasticsearch and Kibana to **9.5.5**, uses authenticated HTTPS, and publishes only loopback listeners. A separate Windows endpoint needs an authorized private connection; see the [architecture](docs/ARCHITECTURE.md) and [onboarding guide](docs/endpoint-onboarding.md). Active Directory and cloud services are optional.

## Quick start

**You need:** Git, Python **3.11+**, and—for the Elastic stack—Docker with Compose v2, a Linux container backend and approximately **8 GiB RAM** for a small lab. Check the [installation prerequisites](docs/local-deployment.md#prerequisites) before starting containers.

### 1. Get the project

On Windows, from PowerShell:

```powershell
git clone https://github.com/ob3mor/Threate-WIN-Hunter.git
cd Threate-WIN-Hunter
python -m venv .venv
.\.venv\Scripts\python -m pip install -r requirements-dev.txt
```

On Linux/macOS, create the environment with `python3 -m venv .venv` and use `.venv/bin/python` in place of `.\.venv\Scripts\python` in the commands below.

### 2. Start the local Elastic stack

```powershell
.\.venv\Scripts\python scripts/init_local.py
docker compose --env-file infra/local/.env -f infra/local/compose.yaml config --quiet
docker compose --env-file infra/local/.env -f infra/local/compose.yaml up -d --wait --wait-timeout 600
.\.venv\Scripts\python scripts/smoke_local.py
```

Open **https://localhost:5601** after following the [public CA trust and login instructions](docs/local-deployment.md#browser-trust-and-administrator-login). The initial username is `elastic`; its generated password stays in the ignored local file `infra/local/secrets/elastic_password.txt`.

Use Compose `stop` to retain the lab. **`down -v` deletes its volumes.** Follow [backup and recovery](docs/backup-recovery.md) before removing data or changing persisted credentials.

### 3. Connect the Windows lab

Follow these guides in order: **[Enable logging](windows/logging/README.md) → [Onboard the collector](docs/endpoint-onboarding.md) → [Audit and test policies](windows/policies/README.md).** Then use the [dashboard guide](dashboards/README.md) and [investigation playbooks](docs/playbooks/README.md) to explore the events.

> Run policy experiments only on a **disposable, isolated Windows lab** with recovery access. Export the baseline, audit first, limit enforcement and verify rollback. Keep the primary workstation out of policy experiments.

## Verified in the lab

| Check | Observed result |
|---|---|
| **Windows collection** | Eight exact source marker matches within **32.11 seconds**, using the full collector CLI. |
| **Scheduled detections** | All **four persisted EQL rules** executed successfully against labelled synthetic positive and benign controls. |
| **Investigation UI** | **Nine dashboard panels**, actual export/import and trusted-TLS browser verification of the dashboard and source Discover. |
| **Offline prevention** | Actual scoped AppLocker **8004 block while Elasticsearch was stopped**; ordinary CMD remained allowed, buffered evidence recovered without duplicates, and exact rollback passed. |
| **Access and recovery** | Dedicated-identity allow/deny checks passed; **20 restored documents** matched exactly, and Basic/data/dashboard persisted after restart. |
| **QA coverage** | **15 execution PASS · 0 FAIL · 1 NOT RUN** in the sixteen-case combined report. Local verification ran **53 tests** successfully with one Windows symlink skip. |

Read the [Windows-native run](https://github.com/ob3mor/Threate-WIN-Hunter/actions/runs/39982987945), [integration/browser run](https://github.com/ob3mor/Threate-WIN-Hunter/actions/runs/39982987869) and [case-by-case execution report](tests/evidence/runs/integration-39982987869/combined/execution-report.md). Commands, environments, failed attempts and remaining limits are documented in the [verification record](docs/verification.md).

<details>
<summary><strong>Lab scope and remaining coverage</strong></summary>

- **ASR:** Audit configuration/readback/restoration passed, but applicable behavior event **1122** was not observed. T11 remains **NOT RUN**; ASR enforcement is unproven.
- **Windows recovery:** VM snapshot recovery was not tested. Elasticsearch index restore does not establish Windows VM or off-host disaster recovery.
- **Deployment:** Native Windows delivery used verified loopback TLS; Linux ingestion used redacted artifact/batch transfer. A separate-endpoint private tunnel remains untested.
- **Detection evidence:** Suspicious rule inputs are labelled `commandshield.synthetic=true`. They demonstrate scheduled rule behavior; actual Windows delivery and AppLocker enforcement have separate evidence.
- **Performance:** Measurements describe small hosted lab samples, not production sizing or a sustained latency guarantee.
- **Azure:** Optional and unprovisioned; any deployment requires explicit resource and cost approval.

</details>

## Explore the project

Browse the [documentation index and repository map](docs/README.md) to find each module and guide.

| Start here | Go deeper |
|---|---|
| [Installation](docs/local-deployment.md) · [Architecture](docs/ARCHITECTURE.md) · [Scope](docs/scope.md) | [Collector and onboarding](docs/endpoint-onboarding.md) · [Windows logging](windows/logging/README.md) |
| [Detection rules](detection/rules/README.md) · [Dashboard](dashboards/README.md) · [Playbooks](docs/playbooks/README.md) | [Policy experiments](windows/policies/README.md) · [Rollback](docs/rollback.md) |
| [QA matrix](tests/test-matrix.md) · [Verification](docs/verification.md) · [Demo walkthrough](docs/demo.md) | [RBAC](docs/rbac-matrix.md) · [Backup and recovery](docs/backup-recovery.md) · [Performance observations](tests/performance-report.md) |

For development, see the [contributor guide](docs/WORKFLOW.md). Report security issues through [SECURITY.md](SECURITY.md).
