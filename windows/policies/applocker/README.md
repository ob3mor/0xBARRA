# Local Group Policy with AppLocker

Windows evaluates executable allow rules locally. In an enforced collection with rules, AppLocker denies executables without a matching allow rule for the account. Application Identity must be running to enforce the policy. Use the following procedure on a disposable Windows VM with a standard test account, an independent recovery administrator and a tested checkpoint. [Rule behavior](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/applocker/understanding-applocker-rule-behavior) · [Requirements](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/applocker/requirements-to-use-applocker).

## Check and export the baseline

Record the target Windows build and open **Local Security Policy** with *secpol.msc*. Go to **Security Settings → Application Control Policies → AppLocker**. Export the current policy using **Export Policy**. Capture the effective policy and service state in Windows PowerShell:

```powershell
Get-AppLockerPolicy -Effective -Xml
Get-Service -Name AppIDSvc | Select-Object Status, StartType
```

Keep this output private. Check for existing domain or other managed policy before importing. The VM baseline and checkpoint must cover the AppLocker policy, Application Identity startup configuration and recovery access.

## Import and audit

1. In the AppLocker console select **Import Policy** and choose [executable-audit.example.xml](executable-audit.example.xml). Import replaces the local AppLocker policy, so use the disposable VM and its exported baseline. In **AppLocker → Properties → Enforcement**, verify that **Executable rules** is set to **Audit only**.
2. Review the example's allow rules for the recovery administrators, Windows binaries and Program Files. The Windows rule excludes Windows Temp. Check the permissions of every path rule for the target standard account and exclude other writable subfolders on that VM. Use narrowly scoped Publisher rules for approved signed apps or Hash rules for reviewed unsigned binaries. Plan for application updates when using hashes.
3. Set **Computer Configuration → Windows Settings → Security Settings → System Services → Application Identity** to **Automatic** in the applicable Group Policy, where this editor exposes the service. For a standalone VM whose local editor lacks System Services, follow Microsoft's built-in service configuration instructions and use the checkpoint for recovery if startup settings cannot be restored. Start Application Identity through Task Manager or reboot the VM, and confirm **Running** and **Automatic**.
4. Test as the standard account. Run the original system CMD as the allowed control. Run a harmless renamed copy stored outside all allowed paths, such as in the test user's Downloads folder. Both should run during Audit. Match event **8003** to the copy's path, user and test time in **Event Viewer → Applications and Services Logs → Microsoft → Windows → AppLocker → EXE and DLL**.
5. Audit required user workflows, including sign-in, Windows updates and packaged apps. AppLocker event **8027** describes packaged-app disruption when executable rules are enforced without packaged-app rules. Prepare and audit appropriate packaged-app rules before switching on executable enforcement.

[Audit mode](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/applocker/configure-an-applocker-policy-for-audit-only) · [Application Identity startup](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/applocker/configure-the-application-identity-service) · [AppLocker events](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/applocker/using-event-viewer-with-applocker).

## Enforce and verify on the VM

After reviewing Audit results, set **Executable rules** to **Enforce rules** in the AppLocker properties and refresh computer policy. Repeat the two executable tests. Require an actual denial and event **8004** for the copy, and successful launch for the approved control. Reboot the VM, confirm Application Identity starts, and repeat both tests with network access disconnected. Verify access for the recovery administrator. The sample covers executables. Scripts, installers, DLLs and packaged apps have separate rule collections. Controls on script files depend on the script host, and approved programs can perform actions inside their own process.

Return the test collection to Audit, restore the exported AppLocker baseline without merging and refresh computer policy. Compare local and effective state and retry the formerly blocked control. Restore the original service configuration and validate the required workflows. Use the verified VM checkpoint if startup settings or access cannot be recovered. See the [rollback record](../../../docs/rollback.md).

The checked-in XML is a draft. Windows' native policy evaluation checked the expected allow and default-deny decisions against it without importing it. The draft's live Audit, enforcement, reboot and restoration are **NOT RUN**.

## Optional guarded validation of a narrow block

The existing [policy lab](../README.md) uses a temporary standard account and an explicit deny of one copied executable to demonstrate audit, a block and rollback. Use its AppLocker-only mode for local validation. It generates a narrow test policy for that invocation. Real evidence for the historical narrow block is in [verification](../../../docs/verification.md).
