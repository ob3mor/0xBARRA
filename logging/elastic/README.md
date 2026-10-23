# Source-to-ECS implementation — Arwa, CS-13

`normalize_windows.py` defines explicit channel/provider/field mappings. The custom private live collector uses native Windows event access, avoiding an unsupported claim of Fleet or integration-package installation. The explicit untested Winlogbeat fallback remains in winlogbeat.yml.example; setup and runtime credentials must be separate. See [onboarding](../../docs/endpoint-onboarding.md).

| Original record | Mapped contract |
|---|---|
| All supported events | Timezone-aware UTC timestamp, original channel/provider/code and source record ID; actual host private or pseudonymized for export |
| Security 4688 | NewProcessName, CommandLine, SubjectUserName, ParentProcessName where supplied |
| Sysmon 1 | Image, CommandLine, User, ParentImage where supplied |
| Windows PowerShell / PowerShellCore 4104 | ScriptBlockText as private message; generated marker text replaced in redacted export |
| System 7045 / Security 4697 | ServiceName and ImagePath/ServiceFileName |
| AppLocker 8003/8006 | audited, not blocked |
| AppLocker 8004/8007 | blocked |
| Defender 1122 / 1121 | audited / blocked respectively |

Process names are normalized to lowercase basenames. Private source retains original executable/command text; published marker exports remove private paths/names. Synthetic input must be explicitly synthetic=true with a fixture ID. The mapper never infers authenticity merely from absence of that flag. Event channels/providers are checked, and malformed/missing timestamps fail.

The live reader does not yet reconstruct fragmented 4104 script blocks, ProcessGuid relationships, WMI subscriptions, remote host attribution or full Windows integration assets. These are coverage limits. Unknown user is explicit rather than an invented identity. Schema validation and actual source/index equality are separate checks. Run scripts/check_ecs.py on redacted NDJSON; its findings omit values.

Actual direct Windows validation is linked in [verification](../../docs/verification.md). Actual policy/event ingestion is distinct from scheduled alerts on synthetic suspicious fixtures. Production deployment requires the endpoint's observed data and administrative context; the test mapping is not a blanket production pipeline.
