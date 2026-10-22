# Hunting hypotheses and source contracts (CS-06)

Reviewable design, checked against primary references on 2026-10-23. Prerequisite CS-01 has a published scope but no independent sign-off recorded. No query execution, endpoint delivery or prevention is claimed here. Candidate positive/negative examples in [scenarios.ndjson](scenarios.ndjson) are invented telemetry with `commandshield.synthetic=true`; never execute their command strings as a test runner.

## H-PS: PowerShell interpreter context

Hypothesis: encoded invocation from an unusual document application parent deserves investigation, especially when the account/host has no approved automation. Encoding alone is not malicious. Require a process observation (Security 4688 or Sysmon Operational 1); correlate Windows PowerShell Operational 4104 or PowerShellCore/Operational 4104 where configured. Script block logging can expose sensitive text and may require fragment reassembly.

Required process ECS: @timestamp, host.name, user.name, event.code, winlog.channel, process.name, process.command_line, process.parent.name. Prefer process.entity_id/parent.entity_id for stable ancestry; PID alone is reused. Script event context can live in powershell.file.script_block_text or message and need not contain a process command line. Match parent, account, interval and identifiers before joining different providers.

Synthetic PS-POS-01 models an encoded harmless marker launched by winword.exe; PS-NEG-01 models an ordinary interactive marker. Approved configuration management can use encoded arguments; investigate provenance and change tickets before an exclusion. Missing parent/logging is a coverage gap. ATT&CK: [T1059.001 PowerShell](https://attack.mitre.org/techniques/T1059/001/). QA: T01/T05/T06; investigation: [PowerShell playbook](../docs/playbooks/powershell.md).

## H-CMD: shell parent-child context

Hypothesis: cmd.exe spawned by an office application warrants review; cmd.exe from explorer.exe with a benign echo is an ordinary control. Use Security 4688 or Sysmon 1 with process/parent names, command line, user, host and timestamp. A parent name supplies a lead, not identity/authenticity proof. Prefer executable path, hash/signature and entity identifiers where actually available.

CMD-POS-01 and CMD-NEG-01 differ in parent context. Installers, macros and approved enterprise software can legitimately launch shells. Exclude only a verified narrow application/account/scope with documented tradeoff; never allowlist cmd.exe globally. Missing parent fields make this hypothesis untestable. ATT&CK: [T1059.003 Windows Command Shell](https://attack.mitre.org/techniques/T1059/003/). QA: T02/T07; [CMD playbook](../docs/playbooks/cmd.md).

## H-WMI: provider-spawned execution

Hypothesis: a shell child of WmiPrvSE.exe merits review against management inventory and account context. Security 4688/Sysmon 1 can establish process ancestry when populated; correlate available WMI-Activity/Operational records separately. These do not by themselves establish a remote origin. Required ECS process fields match H-PS; network/source identity must come from additional real telemetry.

WMI-POS-01 models a provider child; WMI-NEG-01 models a read-only CIM inventory client. WMIC is one deprecated client utility, not WMI itself: CIM, PowerShell and APIs may use WMI without wmic.exe. Sysmon 19/20/21 concern WMI subscription registration, not every WMI process invocation; map a proven persistent subscription separately. Authorized inventory/management is a common benign explanation. ATT&CK: [T1047 Windows Management Instrumentation](https://attack.mitre.org/techniques/T1047/). QA: T08; [WMI playbook](../docs/playbooks/wmi.md).

## H-SVC: PsExec and service execution

Hypothesis: a temporary remote-management service followed by an unexpected shell should be correlated with authorization and source context. Sysmon 1/4688 provide process evidence; System Service Control Manager 7045 or Security 4697 (when configured) provide service-install context. Preserve host, timestamp, event.code, winlog.channel and source record identity. Use actual service-name/image fields from the selected pipeline, recording them before building a correlation query. Do not invent an ECS service mapping from raw configuration.

PSEXEC-POS-01 models a psexesvc.exe shell parent; PSEXEC-NEG-01 models an approved service process. Names can change; services.exe alone does not prove PsExec, and a process-only match does not prove service installation or lateral movement. Authorized support, deployment and software installation are benign alternatives. Correlate real source/destination identity before asserting remote execution. ATT&CK: [T1569.002 Service Execution](https://attack.mitre.org/techniques/T1569/002/). QA: T09; [service playbook](../docs/playbooks/psexec.md).

## Review and implementation handoff

CS-17/18/19 must choose the actual endpoint dataset, check mappings with CS-16 and retain both positive and negative rule results. [Disabled EQL candidates](rules/README.md) define queries/severity and have a live Elasticsearch runner check against the eight process examples plus two invented service records. The supplied mappings are explicit synthetic-index contracts; actual endpoint mappings remain unverified. Successful EQL execution is separate from a persisted Kibana rule generating alerts. All scheduled detection acceptance tests remain NOT RUN. Prevention is independently tested through CS-21 and rollback through CS-28.

Source/event references: [Microsoft 4688 fields and command-line caveat](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4688), [Sysmon process and WMI registration events](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon), [PowerShell Core event channel and logging](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_logging_windows), [Elastic ECS process fields](https://www.elastic.co/docs/reference/ecs/ecs-process).

Additional context: [Microsoft service installation event 4697](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4697), [WMI tracing/provider context](https://learn.microsoft.com/en-us/windows/win32/wmisdk/tracing-wmi-activity). Event IDs are meaningful only with their provider/channel.

## Extended research

[Arwa’s CS-06 research notes](research/arwa-hunting-notes.md) preserve broader proposed KQL/provider coverage. They do not change the four implemented hypotheses or constitute runtime evidence.
