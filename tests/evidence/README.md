# Evidence index (CS-07 / CS-29)

## Current execution packages

| Package | What it proves |
|---|---|
| [Windows-native 39982987945](runs/native-39982987945/README.md) | Direct source delivery within 32.11 seconds, actual offline AppLocker prevention, durable recovery and exact rollback |
| [Windows/Linux/browser 39982987869](runs/integration-39982987869/README.md) | Scheduled rules, dashboard/Discover screenshots, role checks, exact index restore, populated-stack restart and combined sixteen-case execution metadata |

These are the two complete final runs, tested at the same implementation head. Their original bytes, source distinctions, genuine screenshots and manifests are retained unchanged. The combined execution report records **15 PASS, zero FAIL and one NOT RUN**; the independent-review ledger below is a separate artifact.

## Historical packages

Superseded packages were removed from the current checkout to keep one current evidence set. Their original bytes and SHA-256 manifests remain available at the immutable pre-cleanup commit:

- [Native reader run 39872033672](https://github.com/ob3mor/Threate-WIN-Hunter/tree/b92bea7e53311829147b24e190fc984084ae812d/tests/evidence/runs/native-39872033672)
- [Native CLI run 39881370276](https://github.com/ob3mor/Threate-WIN-Hunter/tree/b92bea7e53311829147b24e190fc984084ae812d/tests/evidence/runs/native-39881370276)
- [Failed restore/restart diagnostics 39942160825](https://github.com/ob3mor/Threate-WIN-Hunter/tree/b92bea7e53311829147b24e190fc984084ae812d/tests/evidence/runs/integration-39942160825)
- [Completed integration stage / cancelled workflow 39944887401](https://github.com/ob3mor/Threate-WIN-Hunter/tree/b92bea7e53311829147b24e190fc984084ae812d/tests/evidence/runs/integration-39944887401)

The [verification history](../../docs/verification.md#historical-attempts) preserves failure/cancellation semantics. Cleanup does not turn earlier failures or unavailable checks into passes.

## Independent-review ledger and validation

`index.json` covers every ID in [cases.json](../cases.json). It is a live-acceptance ledger, not unit-test output. `template.json` is a single NOT RUN record to copy when preparing lab execution. `scripts/validate_evidence.py` validates statuses, expected outcomes, full commit/timestamp metadata for executed tests, artifact containment and SHA256, explicit redaction flags and recorded reviewers for PASS. It rejects synthetic prevention claims and unexecuted records with invented outcomes.

Paths are relative to the repository root. Symlinks or parent traversal leaving that root fail validation. All paths must reference files, and hashes must match the actual redacted bytes. Save original source exports privately, then create safe redacted copies for review. Do not publish originals merely to satisfy a validator.

The original independent-review ledger remains NOT RUN; no reviewer is invented to make its validator pass. Actual execution artifacts are assembled separately by `scripts/summarize_lab.py`: execution-matrix.json, execution-report.md, original redacted Windows event identities and actual operational exports. Original hashed reports retain their AWAITING INDEPENDENT REVIEW labels. The subsequent [leader-authorized acceptance](leader-acceptance-2026-10-23.md) records delegated assistant assessment of the verified scope, with explicit exceptions. This scoped completion overrides the peer gate for this delivery without rewriting historical artifacts or claiming independent review. Use hashes/commit/run links to assess the actual invocation. The limited repository credential scan plus manual artifact review is not a guarantee that every possible sensitive value is absent.
