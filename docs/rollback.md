# Exact Windows policy rollback — Hager, CS-28

The hosted lab is the current authorized environment. The owner confirmed no isolated Windows snapshot VM is available. Windows snapshot recovery is NOT RUN; fresh-runner disposal is not proof that a locked-out persistent VM can recover. Never experiment on the primary workstation.

## Baselines and scope

`Invoke-TelemetryLab.ps1` saves auditpol backup plus registry setting presence, kind and value before logging changes. It compares restored audit GUID/value rows and registry values and uninstalls only its fresh Sysmon. It refuses to replace existing Sysmon.

`Invoke-PolicyLab.ps1` saves local AppLocker XML and effective state, original service/channel/converter task state, and each ASR rule's previous action or absence. A temporary standard SID and copied executable are the deny scope. Existing administrator access is retained. These are targeted local settings, not an exported/restored domain GPO, MDM policy or complete Local GPO backup.

## Restoration sequence

1. Keep the private output directory and administrator session available. Never upload private XML, launch output or account data.
2. In finally, transition the test collection back to AuditOnly while AppID is running, then import the original AppLocker baseline without merging, refresh computer policy and invoke the original PolicyConverter task.
3. Compare both local and effective AppLocker XML with their pre-change baselines. Retry the same formerly blocked target for a bounded period. Configuration equality without allowed execution is a failure.
4. If stale runtime state persists, the lab attempts Microsoft's AppID runtime-stop procedure and restores original running service states without changing startup types or deleting system files. Safe return codes/launch error types are recorded. A failed attempt remains FAIL.
5. Restore ASR actions independently, even if AppLocker recovery fails; remove only rules that were absent before the test. Verify the readback for each rule.
6. Remove the temporary user and restore service/channel/task state. Read policy-summary.json, telemetry-rollback.json and any rollback diagnostics. Do not equate a successful block with successful recovery.

The exported baseline can be reimported with `Set-AppLockerPolicy -XmlPolicy PRIVATE_BASELINE` in an elevated session on that same isolated VM. Refresh its actual management mechanism and verify behavior. Do not substitute guessed defaults, merge lab allow rules into the baseline, disable Defender globally or delete system directories to make a test pass.

A persistent VM must also have a separately verified recovery account and tested outside-guest snapshot. If rollback fails, preserve evidence and recover through that established path. The current hosted-runner exception cannot validate that independent recovery mechanism.

Observed failed recovery in runs 39869304301 and 39870460306 is retained in GitHub history: audit 8003 and scoped block 8004 passed, baseline XML matched, but the original target did not run after restoration. New fixes must pass the same behavior check before CS-28 can close. See current [verification](verification.md).
