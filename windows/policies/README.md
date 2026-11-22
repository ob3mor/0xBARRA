# Local policy laboratory — Hager, CS-04/14/15/21/28

For daily operation with Windows Local Group Policy, use the [standalone AppLocker runbook](applocker/README.md). To exercise only the narrow AppLocker audit, block and rollback in an attested disposable VM:

```powershell
.\windows\policies\Invoke-PolicyLab.ps1 -ConfirmIsolatedLab -AppLockerOnly `
    -LabAttestation C:\private\lab-attestation.json -OutputDirectory C:\private\commandshield-gpo-lab
```

This mode uses local Windows tools and writes its redacted evidence locally. Its service start is temporary. Use the runbook for the automatic startup configuration and reboot check.

## Previous combined validation path

`Invoke-PolicyLab.ps1` performs narrow actual changes only after the disposable-lab/elevation guard passes. Run the GitHub Windows source and policy lab workflow on a fresh Windows Server 2022 runner. Do not run it on a primary workstation.

```powershell
./windows/policies/Invoke-PolicyLab.ps1 -ConfirmIsolatedLab -OutputDirectory "$env:RUNNER_TEMP/commandshield-policy"
```

The script saves local/effective AppLocker state, service/channel/task state and previous per-rule ASR actions. One random standard test user and a unique copied CMD executable define the test scope. An allow-all control and deny for that copy/test SID enter AuditOnly first. Audit requires allowed execution plus actual matching 8003. Narrow enforcement requires denied execution plus 8004 and successful ordinary CMD. The administrator is outside the deny scope. This lab transition does not constitute production enforcement or independent review.

The existing AppID PolicyConverter task notifies the driver cache; changing XML alone was insufficient on this hosted image. Original task state is retained. Recovery first returns the test policy to AuditOnly, then imports the original baseline, refreshes conversion, compares local/effective XML and retries the previously blocked target in a bounded window. Defender restoration is attempted independently of AppLocker failure. Inspect Exact policy rollback before accepting the experiment.

ASR IDs: d1e49aac-8f56-4280-b9ba-993a6d77406c (PsExec/WMI process creation) and 5beb7efe-fd9a-4556-801d-275e5ffc04cc (potentially obfuscated scripts). Both enter Audit only. The script checks effective configuration, tries harmless local WMI process creation and looks for applicable 1122. No 1122 means behavior remains unproven. ASR enforcement/obfuscated payloads are not executed. Original rule absence/actions are restored.

A non-hosted VM also requires `-LabAttestation C:\private\lab-attestation.json`. Elevation, a recognized VM model and these JSON values are required: isolated=true, primary_workstation=false, recovery_admin_verified=true, a nonempty snapshot_recovery_evidence string, and machine_binding equal to the SHA-256 hex of that VM's MachineGuid string. Obtain these privately on the VM. Never attest the primary workstation. Self-hosted runners receive no automatic exception.

Keep private baseline and process-launch files private. CI uploads only redacted policy summaries and generated event NDJSON. A recovery failure blocks completion even if audit/block succeeded. Hosted Windows snapshot recovery remains NOT RUN, as explicitly accepted by the owner.

Primary references: [AppLocker processes](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/applocker/applocker-processes-and-interactions), [rule removal](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/applocker/delete-an-applocker-rule), [ASR rules](https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference).
