# Verification record — 2026-10-23

The exact private repository is ob3mor/Threate-WIN-Hunter. Local authenticated GitHub CLI works as ob3mor; the GitHub connector returned 404 for this repository. No substitute repository was written. Docker is absent on the primary workstation; all runtime results below are GitHub-hosted runner results. No policy experiment was run on that workstation.

## Actual verified executions

| Check | Result and evidence |
|---|---|
| Current local implementation checks | 50 Python tests ran successfully, including one documented Windows symlink skip; sample validator, repository validator and diff whitespace check passed |
| Merged foundation | PR #1, then [PR #2](https://github.com/ob3mor/Threate-WIN-Hunter/pull/2), squash 4ea6c179095bb29731a7b839c1673937e9e4277d; owner-requested acceptance, no independent peer review claimed |
| Basic Docker/TLS/auth/EQL/restart | [39863088030](https://github.com/ob3mor/Threate-WIN-Hunter/actions/runs/39863088030); actual synthetic EQL search, distinct from scheduled rule alerts |
| Merged-main static CI | [39864527998](https://github.com/ob3mor/Threate-WIN-Hunter/actions/runs/39864527998) |
| Actual Windows logging | [39868655195](https://github.com/ob3mor/Threate-WIN-Hunter/actions/runs/39868655195): 4688, Windows PowerShell/Core 4104, Sysmon 1 and logging restoration passed; this run's policy/integration later failed |
| Actual policy recovery | Windows job in [39871069521](https://github.com/ob3mor/Threate-WIN-Hunter/actions/runs/39871069521) passed Audit 8003, scoped block 8004, ordinary CMD, local/effective AppLocker restoration and original ASR states |
| Actual direct Windows collector | Entire [39872033672](https://github.com/ob3mor/Threate-WIN-Hunter/actions/runs/39872033672) passed: signed/hash-verified native Elasticsearch 9.5.5 Basic, verified loopback TLS, live native event reader/private durable collector, eight matched source records, maximum creation-to-verified-index time 79.19 seconds |
| Local prevention during outage | Same native run: Elasticsearch stopped, actual scoped 8004 block and ordinary allowed CMD, durable queue/recovery, exact source/index identity and zero replay duplicates, followed by policy rollback |
| Actual full Windows collector CLI | Entire [39881370276](https://github.com/ob3mor/Threate-WIN-Hunter/actions/runs/39881370276) passed: private ACL/checkpoint/key files, actual `windows_collector.py --once`, eight source records, maximum 110.94 seconds, concurrent outage/prevention and exact rollback. Original redacted artifacts and hashes are retained under `tests/evidence/runs/native-39881370276/` |
| Scheduled rules and dashboard API | [39881370269](https://github.com/ob3mor/Threate-WIN-Hunter/actions/runs/39881370269): ten actual redacted source records delivered/replayed; all four persisted scheduled rules succeeded with expected synthetic fixture ancestry, CMD tuning preserved the positive and removed its benign control, and nine native dashboard panels exported/imported. Overall run failed RBAC mapping and snapshot/restart; browser was not executed in this run |
| Arwa research integration | [PR #3](https://github.com/ob3mor/Threate-WIN-Hunter/pull/3) merged as `544a4de388a552990335f98a132ffc4c2185de24` after conflict resolution, research corrections and [successful Windows/Linux static CI](https://github.com/ob3mor/Threate-WIN-Hunter/actions/runs/39874368789). This is code/document review, not independent operational QA |
| Measured CMD refinement | Integration artifact from 39871069521: two synthetic controls, before 1 positive + 1 benign alert, after 1 positive + 0 benign alerts; successful scheduled runs. This is not a production false-positive rate |

The Windows-native node is a separate ephemeral test deployment, not proof of a remote private network path or a replacement for the Linux Compose stack. Raw source names/scripts/commands stay private. Redacted artifact transfer to Linux is a second, explicitly batch transport path.

## In-progress operational validation

[PR #4](https://github.com/ob3mor/Threate-WIN-Hunter/pull/4) contains source/policy labs, actual ECS normalization, durable/private collection, scheduled rule tests, native dashboard provisioning, dedicated-identity RBAC, snapshot/restore and evidence assembly. Read each check's status in its actual run summary. Do not infer downstream PASS from a successful Windows job.

Earlier failures remain visible: AppLocker baseline XML initially restored but the target stayed blocked (fixed by AppID runtime refresh); sequence summaries did not copy fixture fields (ancestry/group validation added); legacy Kibana create routes returned 404 (replaced by the native 9.5 Dashboards API); a snapshot/restore stage returned HTTP 408. None is rewritten as a pass. Current runtime results will be added after execution.

[Follow-up 39942160825](https://github.com/ob3mor/Threate-WIN-Hunter/actions/runs/39942160825) passed the Windows job, all four scheduled rules, CMD refinement, native dashboard export/import and dedicated-identity RBAC. Restore diagnostics identified an unassigned primary with `disk_threshold` and `restore_in_progress` allocation denials; no OOM was observed. The unassigned target kept global health red and the subsequent restart health gate failed. Cleanup then hit an unavailable Kibana endpoint before writing the summary, so browser verification did not start. Follow-up code reclaims only unused SDK directories on the disposable Linux runner, checks disk headroom without disabling disk safeguards, cancels only its failed unique restore target and preserves reports even on cleanup errors. The new run must pass before recovery or browser success is claimed.

## Acceptance and external limits

ASR Audit configuration/readback/restoration passed, but no applicable 1122 behavior event was observed. T11 remains unproven. No ASR enforcement is claimed. Windows snapshot recovery is NOT RUN: the owner explicitly chose runners and accepted recording this limitation because no isolated snapshot VM is available. This does not validate persistent-VM lockout recovery.

`tests/evidence/index.json` remains the original review-gated acceptance ledger. Separate execution reports can show actual PASS while still awaiting independent review. No teammate or reviewer identity is fabricated. All four teammate GitHub write roles are now present and no invitation is pending, but only Arwa's existing PR proves a contributor branch/PR workflow; other own clone/push confirmations remain unavailable.

Branch protection was unavailable on the observed private-repository plan (HTTP 403); it is not claimed enabled. Azure has no authorized resource/cost scope and no resource was provisioned. Optional cloud work remains deferred.
