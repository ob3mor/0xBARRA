# CommandShield

Windows threat hunting and controlled local hardening for PowerShell, CMD, WMI and PsExec. Windows GPO/AppLocker/Defender ASR provide local prevention; Sysmon and Windows event channels feed Elastic Basic for investigation. Elastic outages do not disable local policies.

This repository contains guarded Windows telemetry/policy labs, a private durable collector, ECS/evidence validators, detection scenarios, native Kibana provisioning and investigation playbooks. Actual hosted tests verify source delivery within 120 seconds and narrow AppLocker prevention during an Elastic outage followed by rollback. See [verification](docs/verification.md) for exact runs, failed checks and remaining acceptance limits. It does not promise to block every malicious command.

## Start here

```powershell
git clone https://github.com/ob3mor/Threate-WIN-Hunter.git
cd Threate-WIN-Hunter
python -m venv .venv
.venv\Scripts\python -m pip install -r requirements-dev.txt
.venv\Scripts\python -m unittest discover -s tests -v
.venv\Scripts\python scripts/validate_samples.py
.venv\Scripts\python scripts/check_ecs.py detection/scenarios.ndjson
.venv\Scripts\python scripts/validate_evidence.py
.venv\Scripts\python scripts/validate_repository.py
```

Linux/macOS: use `.venv/bin/python`. Python 3.11+ is required for tooling; Docker Engine with Compose v2 and a Linux container backend is required only to run Elastic. Reserve approximately 8 GiB RAM and sufficient SSD space for the local lab, then measure actual usage.

## Local Elastic

Read [local deployment](docs/local-deployment.md) before starting. From the repository root:

```text
python scripts/init_local.py
docker compose --env-file infra/local/.env -f infra/local/compose.yaml config --quiet
docker compose --env-file infra/local/.env -f infra/local/compose.yaml up -d --wait --wait-timeout 600
python scripts/smoke_local.py
docker compose --env-file infra/local/.env -f infra/local/compose.yaml stop
```

The stack uses matching pinned Elasticsearch/Kibana versions, Basic licensing, authenticated HTTPS, generated local secrets, and loopback-only ports. `init_local.py` does not install Docker, run the stack or change Windows policy. TLS certificates are created by an isolated setup container. Trust the public lab CA using the documented steps; never disable TLS validation. To retain data, use `stop` or `down` without `-v`.

Kibana: https://localhost:5601. Elasticsearch: https://localhost:9200. The initial lab administrator is `elastic`; read its password locally from `infra/local/secrets/elastic_password.txt`. Do not paste it in Trello, chat or GitHub. Give teammates individual least-privilege identities after [RBAC setup](docs/rbac-matrix.md).

## Windows lab (disposable VM only)

Policy and telemetry experiments never run on a primary workstation. On a disposable isolated Windows VM or a fresh hosted Windows runner, [Invoke-PolicyLab.ps1](windows/policies/README.md) exports the exact AppLocker/ASR baseline, requires actual Audit 8003 and scoped block 8004 events with ordinary CMD still allowed, and restores the original state before reporting success; [Invoke-TelemetryLab.ps1](windows/logging/README.md) enables 4688, 4104 and Sysmon 1 temporarily and reverts every setting it changed. Delivery runs through the durable private collector to verified-TLS Elasticsearch. A non-hosted VM additionally requires a private lab attestation file. CI uploads only redacted summaries; snapshot recovery stays NOT RUN and is recorded as a limit. Read [verification](docs/verification.md) for the actual runs and current limits.

## Project map

| Path | Purpose | Owner |
|---|---|---|
| docs/, infra/local/, .github/ | Architecture, local stack and contributor workflow | Omar |
| windows/policies/ | GPO, AppLocker and ASR audit/rollback work | Hager |
| windows/logging/, windows/inspection/, logging/sysmon/ | Windows lab, telemetry and read-only inspection | Rawda |
| detection/, logging/elastic/ | Hunting hypotheses, queries and ECS integration | Arwa |
| tests/, docs/playbooks/ | Test matrix, evidence and QA | Mariam |
| dashboards/ | Native Kibana provisioning, actual export/import and browser verification | Omar |

[Scope](docs/scope.md) · [Architecture](docs/ARCHITECTURE.md) · [Contributor workflow](docs/WORKFLOW.md) · [Task index](docs/TASKS.md) · [Verification](docs/verification.md) · [Endpoint onboarding](docs/endpoint-onboarding.md) · [Rollback](docs/rollback.md) · [QA matrix](tests/test-matrix.md) · [Dashboard specification](dashboards/README.md) · [RBAC](docs/rbac-matrix.md) · [Security](SECURITY.md)

## Inspect, validate and investigate

[Local GPO/AppLocker/Defender ASR](windows/policies/README.md) define Windows prevention independently of Elastic. [Sysmon](logging/sysmon/README.md) and [Windows audit logging](windows/logging/README.md) provide telemetry to the [private live collector and batch path](docs/endpoint-onboarding.md), using verified TLS and explicit ECS mappings. Winlogbeat remains an untested fallback template. No policy experiment should run on a primary workstation.

Use the [read-only Windows registry inspector](windows/inspection/README.md) to export JSON/CSV configuration observations. It never claims effective enforcement from registry presence. Use the [ECS checker](tests/ecs/README.md) on redacted NDJSON to report missing fields without echoing event values. [Four hunting hypotheses and ten labelled synthetic documents](detection/hunting-hypotheses.md) feed the [disabled EQL candidates](detection/rules/README.md) and [investigation playbooks](docs/playbooks/README.md).

The [sixteen-case acceptance specification](tests/cases.json) separates allowed, audited, blocked and detected outcomes. [Evidence bookkeeping](tests/evidence/README.md) checks coverage, hashes and review metadata. Actual execution reports remain separate from the original review-gated acceptance ledger; no independent reviewer is invented. ASR behavior 1122 and Windows snapshot recovery remain unproven. Read each operational check's actual result before claiming integrated completion.

Board: [CommandShield Trello](https://trello.com/b/DoZMxplJ/commandshield-elastic-security-threat-hunting-windows-hardening).

## Working on a task

Read AGENTS.md and the full English agent prompt in your Trello card. Pull main, create a feature branch and open a PR with the card link and actual test evidence. Keep priorities P0/P1/P2 and dependencies. Follow [the complete clone/branch/PR guide](docs/WORKFLOW.md). Do not mark a card Done until acceptance criteria and peer review are satisfied.

## Optional Azure

The local lab is the primary deployment. Azure is only an optional demonstration after explicit cost and scope approval. No cloud resources are created by this repository. See [the cost gate](infra/azure/README.md).
