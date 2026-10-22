# Windows source logging — Rawda, CS-08/09

`Invoke-TelemetryLab.ps1` enables Process Creation auditing and command-line inclusion, Windows PowerShell Script Block Logging, and the separate PowerShell Core setting. It installs a fresh authenticated Sysmon only if no previous installation exists. The disposable-lab guard and elevation check run before changes. Each invocation requires a new output directory.

Run on the disposable GitHub-hosted Windows runner (or an attested isolated VM):

```powershell
./windows/logging/Invoke-TelemetryLab.ps1 -ConfirmIsolatedLab -OutputDirectory "$env:RUNNER_TEMP/commandshield-telemetry"
python logging/elastic/normalize_windows.py "$env:RUNNER_TEMP/commandshield-telemetry/private/source-records.json" "$env:RUNNER_TEMP/commandshield-telemetry/redacted/source-events.ndjson"
```

Harmless PowerShell/CMD operations contain a unique GUID. Actual 4688, Windows PowerShell 4104 and Sysmon 1 records are required. PowerShell Core is recorded separately when installed. Registry configuration alone does not count as source evidence.

Before changes, the script saves advanced audit policy and the exact presence/type/value of three logging settings. Its finally path uninstalls its fresh Sysmon and restores audit/registry state. Audit comparison uses real subcategory GUID/Setting Value rows, excluding CSV metadata. Read both source and rollback summaries.

`private/` contains original event data, scripts, commands and baselines. Keep it private. `redacted/` contains generated marker records with pseudonymized host/user, replaced command/script content and retained source record identity. CI uploads only explicit redacted directories, never arbitrary raw EVTX or baseline files.

`Export-Events.ps1` is a separate read-only bounded source reader. It never enables logging or changes policy. Missing/disabled channels and record-log resets are explicit errors. See [onboarding](../../docs/endpoint-onboarding.md).
