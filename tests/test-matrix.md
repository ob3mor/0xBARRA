# Lab acceptance matrix

Initial state: every live lab case below is NOT RUN. Unit tests validate fixture and bootstrap contracts only. Mariam owns actual execution and independent evidence review.

| ID | Case | Expected result | Required evidence | Status |
|---|---|---|---|---|
| T01 | Benign PowerShell marker | Allowed; original 4688 and configured 4104 visible | Source records, host/user/command, effective logging | NOT RUN |
| T02 | Benign CMD marker | Allowed; process creation visible | 4688/Sysmon 1 and parent context | NOT RUN |
| T03 | Sysmon process baseline | Event 1 with actual parent fields | Original provider record + configuration version | NOT RUN |
| T04 | Source-to-Elastic delivery | Matched host, timestamp, event.code and provider | Original and indexed record identity | NOT RUN |
| T05 | PowerShell synthetic positive | Intended reviewed rule matches labelled fixture | Query, fixture ID and actual rule result | NOT RUN |
| T06 | PowerShell benign negative | No unjustified alert for approved operation | Query and actual negative result | NOT RUN |
| T07 | CMD context synthetic positive/negative | Distinguish unusual and ordinary parent contexts | Both fixtures, actual query results | NOT RUN |
| T08 | WMI hypothesis | Correctly interprets WMI ancestry; WMIC is not required | Safe synthetic case + relevant rule evidence | NOT RUN |
| T09 | PsExec/service hypothesis | Correlates available service/process context | Positive and admin-negative evidence | NOT RUN |
| T10 | AppLocker AuditOnly | Test allowed; relevant audit event visible | Effective policy, source record, allowed operation | NOT RUN |
| T11 | ASR Audit | Applicable action audited; no false block claim | Per-rule state, applicable audit event | NOT RUN |
| T12 | Limited lab enforcement | Reviewed case blocked; ordinary operations still allowed | Effective scoped policy and real block event | NOT RUN |
| T13 | Rollback | Exact original state and allowed operation restored | Baseline and restored policy, test output | NOT RUN |
| T14 | Collector/Elastic outage and recovery | Measured buffering/loss; local prevention persists | Source/index counts and enforcement proof | NOT RUN |
| T15 | RBAC allowed/forbidden operations | Each identity only has approved capabilities | Redacted positive and negative access results | NOT RUN |
| T16 | Stack restart and backup restore | Persisted state usable; separate restore validated | Health/license and independent recovery evidence | NOT RUN |

For each case capture expected vs actual, command, exact environment/version, evidence path/hash, reviewer and limitations. Use tests/evidence/template.json. A missing event is a failed/unknown collection claim, not evidence of prevention. Do not execute malicious payloads to make a detection demonstration work.

## Objective acceptance and bookkeeping

[cases.json](cases.json) is the machine-readable specification for all sixteen IDs above: case type, independent expected outcomes, source, objective pass/fail conditions and task dependencies. Test a unique harmless marker in a recorded UTC interval; T04 uses a recorded 120-second delivery window. A test with missing prerequisites stays NOT RUN. A deliberate decision not to execute becomes SKIPPED with a reason. An attempted case that contradicts the expected result becomes FAIL with evidence. Do not silently change an attempted failure to NOT RUN.

Outcomes are independent: `allowed` means the operation actually succeeded; `audited` means a matching would-block policy event; `blocked` requires an actual denied action and corresponding policy record; `detected` requires successful execution of the installed rule and a linked alert. `not_detected` also requires proof the rule ran successfully across the whole interval. `observed`, `restored` and `denied` cover delivery/recovery/access checks. A synthetic process document cannot prove allowed/audited/blocked behavior. A synthetic alert can prove only the tested detection behavior, not endpoint delivery.

For T01 use `Write-Output COMMANDSHIELD_BENIGN`; T02 uses `cmd.exe /c echo COMMANDSHIELD_BENIGN`. These are lab-only collection controls, not exploitation. T05-T09 use the labelled examples in [hunting scenarios](../detection/scenarios.ndjson); actual ingestion/rules must be performed separately by the lab operator. T10-T14 require reviewed isolated policies, a baseline and recovery access from [rollback](../docs/rollback.md).

Copy [template.json](evidence/template.json), record full tested commit, timezone-aware `tested_at`, command, expected/actual, environment and independent reviewer. Attach only manually redacted artifacts with repository-relative paths and SHA256. Keep originals in ignored `tests/evidence/private/`; hash the redacted copy after redaction. Preserve provider/channel/event ID/record ID relationships, substituting stable lab pseudonyms for host/user identifiers. Remove secrets, script contents unrelated to the marker, real addresses and personal paths. Pattern scans cannot replace manual review.

```text
python scripts/validate_evidence.py
python scripts/validate_evidence.py --require-complete
```

The first command checks bookkeeping and file integrity while accepting honestly unexecuted cases. The second fails until all sixteen cases are PASS. Neither command authenticates a reviewer or proves an artifact's interpretation; independent review remains required. [index.json](evidence/index.json) records every live case as NOT RUN; implementation unit tests are tracked separately and do not change these statuses.
