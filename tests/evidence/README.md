# Evidence index (CS-07 / CS-29)

`index.json` covers every ID in [cases.json](../cases.json). It is a live-acceptance ledger, not unit-test output. `template.json` is a single NOT RUN record to copy when preparing lab execution. `scripts/validate_evidence.py` validates statuses, expected outcomes, full commit/timestamp metadata for executed tests, artifact containment and SHA256, explicit redaction flags and recorded reviewers for PASS. It rejects synthetic prevention claims and unexecuted records with invented outcomes.

Paths are relative to the repository root. Symlinks or parent traversal leaving that root fail validation. All paths must reference files, and hashes must match the actual redacted bytes. Save original source exports privately, then create safe redacted copies for review. Do not publish originals merely to satisfy a validator.

No original audit/block records or teammate sign-off were available when the ledger was created. All sixteen live cases remain NOT RUN. CS-29 remains incomplete until real evidence and independent sign-off arrive. The limited repository credential scan plus manual review checks committed artifacts; it does not guarantee absence of personal data.
