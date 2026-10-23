# CommandShield delivery status — 2026-10-23

This record follows the original task ownership and dependency graph. Implemented behavior, observed execution and independent acceptance are separate. Existing Trello Done states are preserved; they do not imply that an unavailable Windows or reviewer check ran. See [verification](verification.md) for exact runs and failed checks.

## Omar — infrastructure, integration and documentation

- CS-01/02/35/36: scope, architecture, repository publication, contributor workflow and Windows/Linux validation CI are published. PR #2 merged; branch protection was unavailable on the observed private-repository plan, so enforcement is not claimed.
- CS-05: pinned Elasticsearch/Kibana 9.5.5 Basic, authenticated TLS, loopback ports, private generated credentials, persistent data and opt-in stack smoke are implemented and tested. Snapshot recovery and populated-stack restart are separate operational checks currently being repaired.
- CS-12: durable source collection is implemented. Native run 39881370276 executed the complete Windows collector CLI/private checkpoint path and matched eight actual records within 110.94 seconds. A separate Linux batch path matched ten redacted records and replayed without duplicates. The remote endpoint tunnel is documented but untested.
- CS-20: nine native dashboard panels, actual server export and separate-space import/readback passed. Real browser rendering and screenshots are separate pending results.
- CS-23: exact index/space roles, dedicated temporary identities and positive/negative authorization tests passed in run 39942160825. Seven-day ILM and the snapshot harness are implemented. Recovery fixes remain under execution after an observed disk-threshold allocation denial; temporary lab users are not teammate accounts.
- CS-30/31: README, installation, onboarding, rollback, backup and demonstration runbooks are maintained. The demonstration has not been presented live; a fallback screenshot is available only after actual browser verification passes.
- CS-32/33/34: the chosen path is local Basic plus hosted runners. Azure scope/cost is unapproved; no cloud resources were provisioned.
- CS-00: all four GitHub collaborator write roles are present with no pending invitation. Arwa's PR proves her contribution workflow. Other contributors' own clone/push confirmations remain unavailable.

## Rawda — Windows telemetry and inspection

- CS-03: hosted Windows Server 2022 inventory records OS/build, RAM, disk, local policy tools and Sysmon capabilities. Separate standard test user/recovery administrator roles are preserved. Hosted execution does not prove a recoverable persistent-VM snapshot.
- CS-08/09/10: actual 4688, Windows PowerShell/Core 4104 and Sysmon 1 marker observations passed with logging restoration. Microsoft signature, version, binary hash and runtime schema are checked before installation.
- CS-11: the read-only registry inspector emits structured observations with scope/support information. Registry presence alone is not effective enforcement evidence.
- CS-22: AppLocker 8003/8004 records are captured and their audit/block semantics preserved. Native outage evidence matches actual 8004 to indexed content. Defender channel support is implemented, but applicable 1122 behavior evidence remains unavailable.

## Hager — policy audit, limited enforcement and rollback

- CS-04/14: logging/policy baselines, support checks and guarded AppLocker AuditOnly are implemented. A narrowly scoped standard-user executable runs with actual audit 8003.
- CS-21: that target is then blocked with actual 8004 while ordinary CMD remains allowed. The same local block was observed while native Elasticsearch was stopped.
- CS-28: exact local/effective AppLocker baseline and original ASR rule states are restored; the formerly blocked target becomes allowed. Runtime AppID refresh addresses observed stale enforcement state.
- CS-15: two ASR Audit states were configured/read back/restored. The harmless WMI attempt produced no matching 1122, so behavioral audit and ASR enforcement are unproven. No broad ASR enforcement is applied.

## Arwa — mappings, hunting and detection

- CS-06: four canonical hypotheses and ATT&CK mappings are published. Arwa's research contribution was corrected, conflict-resolved and merged in PR #3 (`544a4de388a552990335f98a132ffc4c2185de24`) with passing static CI. Research scenarios remain distinct from executed tests.
- CS-13: actual provider/channel-aware Windows ECS mapping preserves source identities privately and exports a separate redacted representation. Synthetic inputs are always labelled.
- CS-17/18/19: all four persisted scheduled rules succeeded in run 39881370269. Expected PowerShell, CMD and WMI controls matched; the service sequence correlated both intended service/process fixture IDs through actual alert ancestry. Four rules were exported from the running Security application.
- CS-26: measured CMD refinement changed its benign-control alerts from one to zero while retaining one intended positive. Office-parent scoping has an explicit coverage tradeoff. Two synthetic controls do not establish a production false-positive rate.

## Mariam — contracts, evidence and QA

- CS-07/16: sixteen-case acceptance specification, event-specific contracts, missing/null/type checks and redacted mapping validation are implemented. Local verification ran 50 tests successfully with one Windows symlink skip, plus sample/repository validators.
- CS-24: investigation playbooks distinguish suspicion, context, legitimate administrative use and proof; they link to the supported hypotheses and source fields.
- CS-25: real benign observations, scheduled synthetic detections, audit/block and rollback have execution evidence. T15 role checks passed in run 39942160825. T11 ASR behavior is unproven; T16 snapshot/restart depends on the current disk-headroom/recovery fixes. Native source and concurrent outage checks are separate from Linux batch checks.
- CS-27: controlled Windows and index CPU/RAM/storage/noise observations and durable replay are recorded in [performance observations](../tests/performance-report.md). They are not sustained benchmarks or production sizing estimates.
- CS-29: original redacted native artifacts are retained with SHA-256 manifests and cross-platform integrity checks. Actual execution reports do not invent peer sign-off. The review-gated `tests/evidence/index.json` remains separate.

## Remaining acceptance limits

1. Finish current RBAC, index restore, populated-stack restart and real browser checks, then retain their actual exports/results.
2. Obtain independent review of new implementation and execution evidence before marking the corresponding tasks complete.
3. Keep T11 ASR behavior, Windows VM snapshot recovery, remote tunnel operation and other teammate clone/push confirmations explicit until the required environment or human evidence exists.
4. Keep Azure deferred unless a concrete scope and cost are explicitly approved.

The owner explicitly chose GitHub-hosted runners because no isolated snapshot-capable Windows VM is available. No policy change ran on the primary workstation. The project baseline remains self-managed Elastic Basic, with no required Active Directory, Wazuh, trial or paid cloud service.
