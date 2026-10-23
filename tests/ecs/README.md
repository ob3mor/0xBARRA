# ECS quality checks (CS-16)

```text
python scripts/check_ecs.py tests/fixtures/events.ndjson
python scripts/check_ecs.py tests/evidence/private/redacted-events.ndjson --output tests/evidence/private/ecs-report.json
```

Input: one ECS object or Elasticsearch `_source` wrapper per NDJSON line. Nested and dotted field names are accepted. When both forms exist, the dotted name takes precedence. Output: counts and line/field/reason findings, never original event values. Existing output files are not overwritten. Exit 0 means no contract errors (warnings may remain), 1 means invalid/empty data, 2 means input/output failure. Only the channels listed below are covered; other event families are reported as unsupported, not evidence of a broken Windows provider.

| Event | Required beyond timestamp, host.name, string event.code, event.kind=event, winlog.channel | Coverage warnings / optional context |
|---|---|---|
| Security 4688 | user.name, process.name | process.command_line and process.parent.name if collected/mapped; missing fields limit contextual rules |
| Sysmon 1 | user.name, process.name | command line and parent name; ProcessGuid should map to process.entity_id when pipeline supports it |
| PowerShell 4104 | powershell.file.script_block_text or message | user and parent context may need correlation; no command_line requirement; accepts Windows PowerShell and PowerShellCore/Operational |
| Defender 1121/1122 | No process/command-line requirement | Rule GUID and source identity should be preserved privately where supplied |
| System 7045 / Security 4697 | service.name, service.executable (explicit mapping contract) | Original provider/record ID and service account where supplied |
| AppLocker 8003/8004 | commandshield.policy_outcome=audited/blocked | EXE and DLL channel; source identity retained |
| AppLocker 8006/8007 | commandshield.policy_outcome=audited/blocked | MSI and Script channel; source identity retained |

Null, empty and non-string required fields fail. A timezone is mandatory. The synthetic marker, when supplied, must be boolean. Synthetic data remains synthetic regardless of passing quality checks. Unlabelled data is counted as `unlabelled_or_real`; this does not authenticate its origin. Script block content may be fragmented and must be reassembled separately for investigation.

The Windows lab now supplies actual redacted 4688/4104/Sysmon 1 and applicable AppLocker records. The integration harness validates this contract and compares original source/indexed content. Read that invocation's actual_source_delivery_and_outage status; synthetic inputs remain separate. Actual missing-field examples are not invented. Unit mutations provide reason-only examples such as `process.name:missing_or_invalid_string`. The private live mapper also handles 4697/7045/8006/8007/1121/1122, but support in code is not runtime evidence for every provider.

References checked 2026-10-23: [ECS process fields](https://www.elastic.co/docs/reference/ecs/ecs-process), [Microsoft 4688](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4688), [Sysmon event definitions](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon), [PowerShell Core channel](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_logging_windows).
