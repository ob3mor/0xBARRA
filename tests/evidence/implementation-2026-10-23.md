# Implementation verification — 2026-10-23

**Historical foundation snapshot.** This records PR #2 before live integration was completed. For the current delivery, use [verification](../../docs/verification.md) and the [evidence index](README.md); the earlier NOT RUN and review statements below describe that earlier implementation only.

Repository verified: `https://github.com/ob3mor/Threate-WIN-Hunter.git`. Baseline `228014e` was cloned into a previously empty working directory; `git pull --ff-only` reported up to date. Work is on `feature/cs-06-07-11-24-deliverables`. Tests below ran on Windows with Python 3.12 in an isolated `.venv` using pinned requirements-dev.txt. No policy was changed and no Windows VM was provisioned.

| Command / observation | Actual result |
|---|---|
| `python -m unittest discover -s tests -v` | 40 discovered; 39 passed, 1 skipped: local Windows token cannot create symlinks. Linux CI must cover that containment case. |
| `python scripts/validate_samples.py` | Five existing labelled synthetic source-contract fixtures passed. |
| `python scripts/check_ecs.py tests/fixtures/events.ndjson` | Five valid synthetic records; no findings. |
| `python scripts/check_ecs.py detection/scenarios.ndjson` | Ten valid synthetic records; no findings. |
| `python scripts/validate_evidence.py` | Valid bookkeeping: sixteen NOT RUN, zero PASS/FAIL/SKIPPED live cases. |
| `python scripts/validate_evidence.py --require-complete` | Expected exit 1: live acceptance incomplete. This is a tested guard, not live acceptance success. |
| `python scripts/validate_repository.py` | Static Compose defaults, dependency graph and limited credential patterns passed. |
| `git diff --check` | Passed. |
| `python windows/inspection/inspect_policy.py --output tests/evidence/private/policy-observation.json` | Read-only workstation run succeeded; all three configured keys/values absent; all effective states unknown. |
| `python windows/inspection/inspect_policy.py --format csv --output tests/evidence/private/policy-observation.csv` | CSV created without changing registry; output remains ignored/private. |

## Deliverables and dependencies

| Task | Delivered | Remaining acceptance |
|---|---|---|
| CS-06 | Four source-specific hypotheses, verified ATT&CK links, positive/negative labelled scenarios | CS-01 scope sign-off and peer review |
| CS-07 | Sixteen cases with objective pass/fail, independent outcomes, evidence template/index and validator | Plan review; execution belongs to CS-25 |
| CS-11 | Read-only 64-bit registry inspector, JSON schema/CSV, missing/denied/type/export tests, real read-only host observation | CS-08/09 lab prerequisites and independent review; host observation is not lab effective-policy evidence |
| CS-16 | Event-type ECS checker, redacted findings, mutation tests including PowerShell Core and service mapping | Actual CS-13 endpoint records and their quality report; review |
| CS-17/18/19 | Four disabled EQL candidate payloads, fixture expectations, real Elasticsearch query harness and successful runner execution | Actual endpoint mapping, persisted Kibana rules/scheduled alert results, peer review |
| CS-24 | Shared triage/preservation workflow, four family playbooks, labelled sample decisions | Reviewed CS-17/18/19 live rule behavior and peer review |
| CS-29 | Complete live-case ledger, artifact hash/path/redaction/reviewer guards and status separation | Original redacted audit/block evidence, actual execution/performance/rollback and independent sign-off |
| CS-30 | Updated installation, module roles and links to QA/dashboard/RBAC/rollback/tools | Upstream dashboard/RBAC/evidence dependencies and peer review; no final integrated success claim |

## Runtime boundaries and rollback

Docker is unavailable on this workstation; no local stack or EQL runtime check ran here. The successful disposable Linux runner results below are separate. They do not create Kibana rules or prove scheduling/alerts, source Windows delivery, policy audit/block, local prevention during outage, rollback, RBAC or original evidence. All sixteen live matrix cases remain NOT RUN.

No Azure resources or cloud cost approval were used. No access was impersonated. Only the authenticated account's clone/pull was verified; collaborator listings are not teammate clone evidence. Raw workstation reports stay in ignored private storage. Committed samples use invented lab identities and explicit synthetic markers. Manual source/diff review and the limited pattern scan found no secrets or raw event exports; this is not a general PII detection guarantee.

Rollback is a Git revert of the focused implementation commits. The inspector only reads registry. Quality/evidence checks read files and may exclusively create a requested report. EQL candidates stay disabled; the runtime harness creates/deletes only its unique disposable synthetic index. No policy rollback is claimed because no policy experiment was performed.

## Observed GitHub validation

Tested implementation commit: `7f26149bf3f34bb090b0ed4fc0c643b0d0b07cda`, [PR #2](https://github.com/ob3mor/Threate-WIN-Hunter/pull/2).

- [Validate run 39862453903](https://github.com/ob3mor/Threate-WIN-Hunter/actions/runs/39862453903): **success**, Windows and Linux. Linux executed all 40 unit tests without skips, including the symlink escape guard. Fixture/ECS/evidence checks passed; Linux Compose configuration and shell syntax checks passed.
- [Local stack smoke run 39862453905](https://github.com/ob3mor/Threate-WIN-Hunter/actions/runs/39862453905): **success**. Started the pinned authenticated TLS stack, verified active Basic licensing and synthetic round trip, executed all four EQL candidates against the ten synthetic documents, restarted services, repeated the smoke test and cleaned up the disposable runner lab.

| Actual EQL query | Matched fixture IDs | Negative fixture matches |
|---|---|---|
| commandshield-cs17-powershell | PS-POS-01 | 0 |
| commandshield-cs18-cmd | CMD-POS-01 | 0 |
| commandshield-cs19-wmi | WMI-POS-01 | 0 |
| commandshield-cs19-service | PSEXEC-SERVICE-POS-01, PSEXEC-POS-01 | 0 |

These are actual query results on explicitly synthetic indexed data. Candidate files are not Kibana exports, no scheduled alerts were created, and no original Windows events were ingested. The later documentation-only evidence commit does not change the tested query/tool implementation. Peer sign-off is still absent; no task is independently approved.
