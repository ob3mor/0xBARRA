# Controlled performance observations

These tiny hosted samples are point/window observations, not sustained benchmarks, an idle-versus-enabled comparison, a remote-network SLA or production sizing.

## Current Windows-native sample

[Run 39982987945](https://github.com/ob3mor/Threate-WIN-Hunter/actions/runs/39982987945) passed the complete collector CLI, source equality, concurrent outage/prevention and rollback checks. [Original artifacts and hashes](evidence/runs/native-39982987945/README.md) record:

| Observation | Measured value |
|---|---|
| Exact source marker matches | 8 |
| Maximum creation-to-verified-index time | 32.11 seconds |
| Time before CLI / inside CLI | 11.53 / 20.58 seconds |
| Total delivered events, including background | 32 |
| Windows observation window / total Sysmon process events | 50.66 seconds / 21 |
| Endpoint CPU at sampling | 0% |
| RAM total / free | 8,584,425,472 / 5,145,788,416 bytes |
| System disk total / free | 274,284,392,448 / 87,655,997,440 bytes |

While native Elasticsearch was stopped, the narrow AppLocker target was actually blocked with event 8004 and ordinary CMD stayed allowed. One policy record was buffered and recovered with exact indexed content and zero replay duplicates; exact policy/logging restoration passed. Windows VM snapshot recovery remains NOT RUN.

## Current Linux integration sample

[Run 39982987869](https://github.com/ob3mor/Threate-WIN-Hunter/actions/runs/39982987869) passed the full integration/browser workflow. Its [original summary](evidence/runs/integration-39982987869/integration-summary.json) records 20 indexed documents, 153,031 primary store bytes, **7,651.55 bytes/document**, Elasticsearch process CPU 17% and JVM heap 391,580,304 bytes. Seven-day ILM configuration/readback, exact twenty-document index restore and populated-stack restart passed. Elapsed seven-day deletion was not simulated.

For a hypothetical retention scenario, multiply the observed daily record rate by measured bytes/document and retention days to estimate primary data. Add segment variation, replicas, snapshots, source logs, SQLite/WAL and disk headroom. This sample establishes no credible production daily event rate or budget.

The [verification history](../docs/verification.md#historical-attempts) retains earlier timing failures and the bounded-bulk repair. Different runners and small workloads do not establish a sustained speedup distribution. Acceptance follows the [scoped leader delegation](evidence/leader-acceptance-2026-10-23.md), without an independent-review claim.
