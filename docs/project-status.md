# Delivery status

The verified local/hosted-runner scope is implemented and accepted under the [recorded leader delegation](../tests/evidence/leader-acceptance-2026-10-23.md). The board contains **34 Done and three Blocked** tasks. Detailed task responsibilities and dependencies remain in [project administration](../.github/project/README.md); this page summarizes the product.

| Component | Delivered behavior |
|---|---|
| Local stack | Matching Elasticsearch/Kibana 9.5.5 Basic, authenticated HTTPS, loopback ports, private credentials and persistent data |
| Windows sources | Actual 4688, Windows PowerShell/Core 4104 and signed/schema-verified Sysmon 1 observations, with logging restoration |
| Collection and mapping | Native Windows CLI/private checkpoint, exact source/index equality, 32.11-second marker delivery and durable duplicate-free replay; separate redacted Linux batch path |
| Inspection | Read-only registry JSON/CSV with explicit support/effective-state limits |
| Policies | Actual AppLocker 8003 audit, scoped 8004 block, ordinary allowed CMD, concurrent Elastic outage and exact local/effective rollback |
| Detection | Four persisted scheduled EQL rules, labelled synthetic positives/negatives, service sequence ancestry and actual server exports |
| Refinement | CMD benign-control alerts reduced from one to zero while retaining the intended positive; documented coverage tradeoff |
| Investigation | Nine native dashboard panels, export/import, actual trusted-TLS browser rendering and source Discover; three genuine screenshots |
| Access and recovery | Three dedicated runtime personas tested, seven-day ILM readback, twenty identical restored documents, populated-stack restart and identity cleanup |
| QA and documentation | Sixteen-case contract, 15 execution PASS/one NOT RUN, 53 local tests with one skip, retained hashes, four playbooks and a verified offline demonstration package |

Current sources: [Windows-native run](../tests/evidence/runs/native-39982987945/README.md) and [integration/browser run](../tests/evidence/runs/integration-39982987869/README.md). See [verification](verification.md) for actual commands/results, historical failures and scope distinctions. Independent peer review is not claimed.

## Remaining work

- **CS-15 / T11 — Blocked:** ASR Audit configuration/restoration passed, but applicable behavior event 1122 was not observed. ASR behavior/enforcement remains unproven.
- **CS-33/34 — Blocked:** optional Azure work has no approved resource/cost scope. CS-32 completes the decision to defer cloud and retain the sufficient local/runner path.
- Windows VM snapshot recovery, remote private tunneling, off-host disaster recovery, sustained production sizing, other teammate clone/push confirmations and a teammate live presentation remain unproven. These accepted scope limits are not test passes.

The baseline remains self-managed Elastic Basic, with optional Active Directory and cloud. No primary-workstation policy was changed.
