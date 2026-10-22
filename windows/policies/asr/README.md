# Defender ASR Audit configuration — Hager, CS-15

The executable implementation is ../Invoke-PolicyLab.ps1. It checks Defender activity and preserves each rule's prior absence/action before setting Audit only.

| Rule | GUID |
|---|---|
| Process creation from PsExec/WMI | d1e49aac-8f56-4280-b9ba-993a6d77406c |
| Potentially obfuscated scripts | 5beb7efe-fd9a-4556-801d-275e5ffc04cc |

The lab reads back Audit action 2, tries a harmless local WMI process and searches for relevant 1122 rule GUIDs. Configuration and restoration passed on the observed Windows runner. No applicable 1122 record appeared, so T11 behavioral audit remains NOT RUN/unproven. Do not call it blocked or detected. No ASR Block state or obfuscated payload is executed.

Rollback removes only a rule absent before the experiment, otherwise restores its exact previous action. It proceeds independently if AppLocker recovery fails. See [full policy runbook](../README.md) and the [Microsoft rule reference](https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference).
