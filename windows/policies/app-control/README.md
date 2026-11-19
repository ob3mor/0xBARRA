# App Control for Business pilot

This pilot prepares a Windows application allowlist for audit. The intended enforcement path uses Windows Code Integrity to decide whether in-scope code can run. It can operate at startup and during network, collector, or Elasticsearch outages once deployed in enforcement mode. The audit candidate and the enforcement acceptance steps below are a draft for a disposable Windows VM.

## Generate a candidate

From the repository root, use Windows PowerShell on a build with the ConfigCI cmdlets and the Microsoft `DefaultWindows_Audit.xml` example. Choose a new output directory under a private location:

```powershell
$out = Join-Path $env:TEMP ('commandshield-app-control-' + [guid]::NewGuid())
.\windows\policies\New-AppControlAuditCandidate.ps1 -OutputDirectory $out
```

The script writes `app-control-audit.xml` and a compiled `app-control-audit.cip`, and reports a new base policy ID and the binary's SHA-256 hash. It uses the Microsoft example's rules and requires Audit and User Mode Code Integrity. The example allows Windows, supported third-party drivers and Store apps. Review the actual rules and required applications on the target VM before use. The script builds files only. `AUDIT_CANDIDATE_ONLY` means compilation succeeded. Delete the output files to discard the candidate.

This pilot scopes the first audit to binaries. It disables script enforcement and removes Dynamic Code Security because these options can affect workloads during an audit. Scripts, commands issued inside permitted interpreters, trusted applications that can execute code, and Defender ASR behavior need separate review. Supported PowerShell hosts can restrict an unapproved script instead of rejecting it outright. Verify the actual outcome for each required host. [Microsoft policy options](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/design/select-types-of-rules-to-create) · [Microsoft script enforcement](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/design/script-enforcement) · [Microsoft example policies](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/design/example-appcontrol-base-policies).

## Acceptance plan for the isolated VM

1. Record the exact Windows edition/build, existing active Code Integrity policies, original policy sources and management method. Export the baseline privately. Verify a separate recovery administrator and prove that a checkpoint taken outside the guest can restore access. Use a disposable VM for every deployment stage, including Audit.
2. Install only the reviewed audit candidate by the Microsoft deployment method supported on that build. Confirm the candidate is active for its policy ID. Use a unique harmless test executable outside the allowlist. Establish that it runs in Audit and match event `3076` in `Microsoft-Windows-CodeIntegrity/Operational` to that executable and policy. Record normal sign-in, approved apps, Windows Update and recovery access. Inspect audit findings individually before approving new code.
3. Prepare a separately reviewed enforcement revision. Test with the same harmless executable. Require both actual denial and matching event `3077`. Verify that approved workloads and the recovery administrator still work. Repeat after reboot and with the collector and Elastic offline.
4. Restore the exact baseline using the deployment method for the pilot policy. Confirm the pilot policy was retired, the original policies still apply, the original test executable can run again and required workloads work. Use the proven VM recovery path if Windows cannot start. Preserve only redacted evidence.

All four VM stages are **NOT RUN** for this pilot. The established AppLocker block and rollback use a separate policy. The project collector's current channels do not include Code Integrity, so the pilot evidence starts in Windows Event Viewer. Endpoint protection from this pilot requires deployed and tested enforcement. [Microsoft audit events](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/deployment/audit-appcontrol-policies) · [Microsoft enforcement guidance](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/deployment/enforce-appcontrol-policies) · [Microsoft rollback guidance](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/deployment/disable-appcontrol-policies).
