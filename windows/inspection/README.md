# Read-only policy inspector (CS-11)

Run with Python 3.11+ on Windows, without elevation:

```powershell
python windows/inspection/inspect_policy.py --output tests/evidence/private/policy.json
python windows/inspection/inspect_policy.py --format csv --output tests/evidence/private/policy.csv
```

Create the private output directory first. Existing reports are never overwritten. Exit 0 means reads completed (including absent keys); 1 means denied, malformed or failed observations; 2 means platform/output error. Neither 0 nor 1 means policies are effective. JSON uses [report.schema.json](report.schema.json). CSV has the same check columns, empty fields for null, and omits report metadata; keep the JSON as the authoritative timestamped observation.

The inspector reads only the HKLM 64-bit registry view: process command-line inclusion, Windows PowerShell ScriptBlockLogging, and PowerShell Core ScriptBlockLogging. Only REG_DWORD 0/1 is interpreted. Missing keys, access denied, unexpected types and read failures stay explicit. Raw unexpected values are omitted, so registry strings cannot enter CSV formulas or leak arbitrary content. Host and user identity are not collected.

`configured` means a DWORD value of 1 was observed; `disabled` means 0 was observed at that key. `effective_state` is always `unknown`. Defaults, policy precedence, provider registration, Windows edition and actual runtime events require independent lab evidence. Process Creation audit itself is outside this registry check. AppLocker and Defender ASR are outside this inspector's scope.

Tests use injected readers on every platform and cover absent/denied/error reads, malformed types, JSON/CSV export and overwrite protection. Dependencies CS-08/09 and isolated-VM effective-state checks remain open. Running read-only inspection on the workstation is an observation, not CS-03 lab provisioning or CS-08/09 validation. No rollback is needed for registry reads; delete an unwanted output file locally.

References checked 2026-10-23: [Microsoft process command-line auditing](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/component-updates/command-line-process-auditing), [PowerShell Windows logging](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_logging_windows).
