# Local demonstration — Omar, CS-31

Use the pinned Basic lab and real execution artifacts from the Windows source and policy lab workflow. A complete live presentation has not been recorded; the steps below are a reproducible operator runbook.

1. Explain local prevention versus Elastic investigation with [architecture](ARCHITECTURE.md). Windows policies operate locally; no cloud or trial feature is needed.
2. Run normal static/unit checks, then the GitHub Windows lab. Show the exact commit/run and source summaries. Distinguish successful steps from the workflow's overall outcome.
3. Show actual redacted 4688, Windows PowerShell/Core 4104 and Sysmon 1 record IDs; compare source/index identity. Explain the Linux artifact/batch path separately from the verified same-VM native Windows collector CLI path. The separate-endpoint private tunnel is still untested.
4. In a successful integration run, use the actual dashboard space/ID from integration-summary.json. Expand rows in the four tool-family saved searches and inspect parent/host/time. Source events and synthetic fixtures are visibly distinct.
5. Show persisted scheduled rule exports and their expected synthetic positives/negatives. Encoded/office/WMI/service scenarios are invented query inputs, not executed attacks. Show the measured two-control CMD refinement without claiming a production false-positive rate.
6. Present actual AppLocker 8003 audit, 8004 scoped block, ordinary allowed CMD and exact rollback results. A failed rollback or absent ASR 1122 must stay visible. Never rerun policy changes on the presenter's primary machine.
7. Show dedicated-identity allowed/denied operations, index snapshot restore, service restart and durable replay, using only checks that actually passed.
8. Finish with execution-report.md and the sixteen-case matrix. Execution PASS is not independent peer sign-off. Native run 39881370276 proves a controlled maximum 110.94-second delivery and simultaneous outage/prevention; state the remaining Windows snapshot, ASR behavior, remote tunnel and independent-review gaps. Read the latest per-check results before presenting snapshot or RBAC success.

Offline fallback: download only the redacted artifact allowlist. Use a real kibana-dashboard.png only with matching browser-summary.json PASS; include real dashboard/rule NDJSON and hashed execution records. Failed/missing screenshot generation means fallback screenshots are not available. Do not draw a fake successful UI or call a replayed artifact a live demo. Never include private raw scripts, keys or credentials. Azure remains an optional unapproved appendix.
