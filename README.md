# CommandShield

Windows threat hunting and controlled local hardening for PowerShell, CMD, WMI and PsExec. Windows GPO/AppLocker/Defender ASR provide local prevention; Sysmon and Windows event channels feed Elastic Basic for investigation. Elastic outages do not disable local policies.

This repository contains an executable foundation and contributor handoff. Endpoint policies, production rules and dashboard evidence still require the isolated lab validation listed in [verification](docs/verification.md). It does not promise to block every malicious command.

## Start here

```powershell
git clone https://github.com/ob3mor/Threate-WIN-Hunter.git
cd Threate-WIN-Hunter
python -m venv .venv
.venv\Scripts\python -m pip install -r requirements-dev.txt
.venv\Scripts\python -m unittest discover -s tests -v
.venv\Scripts\python scripts/validate_samples.py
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

## Project map

| Path | Purpose | Owner |
|---|---|---|
| docs/, infra/local/, .github/ | Architecture, local stack and contributor workflow | Omar |
| windows/policies/ | GPO, AppLocker and ASR audit/rollback work | Hager |
| windows/logging/, windows/inspection/, logging/sysmon/ | Windows lab, telemetry and read-only inspection | Rawda |
| detection/, logging/elastic/ | Hunting hypotheses, queries and ECS integration | Arwa |
| tests/, docs/playbooks/ | Test matrix, evidence and QA | Mariam |
| dashboards/ | Kibana dashboard specification and later verified export | Omar |

[Scope](docs/scope.md) · [Architecture](docs/ARCHITECTURE.md) · [Contributor workflow](docs/WORKFLOW.md) · [Task index](docs/TASKS.md) · [Endpoint onboarding](docs/endpoint-onboarding.md) · [Rollback](docs/rollback.md) · [QA matrix](tests/test-matrix.md) · [Security](SECURITY.md)

Board: [CommandShield Trello](https://trello.com/b/DoZMxplJ/commandshield-elastic-security-threat-hunting-windows-hardening).

## Working on a task

Read AGENTS.md and the full English agent prompt in your Trello card. Pull main, create a feature branch and open a PR with the card link and actual test evidence. Keep priorities P0/P1/P2 and dependencies. Follow [the complete clone/branch/PR guide](docs/WORKFLOW.md). Do not mark a card Done until acceptance criteria and peer review are satisfied.

## Optional Azure

The local lab is the primary deployment. Azure is only an optional demonstration after explicit cost and scope approval. No cloud resources are created by this repository. See [the cost gate](infra/azure/README.md).
