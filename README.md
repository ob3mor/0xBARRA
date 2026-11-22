# CommandShield

CommandShield uses **Windows Local Group Policy and AppLocker** to control which executables can start for standard users. Windows evaluates the configured rules on the device. The Application Identity service enforces those rules while it is running. Event Viewer keeps the audit and block records locally.

## Run the Windows lab

1. Prepare an isolated Windows VM with a standard test account, a separate recovery administrator, and a tested recovery checkpoint.
2. Check the effective AppLocker policy and Application Identity startup state. Export the exact baseline.
3. Import the [executable audit example](windows/policies/applocker/executable-audit.example.xml) into Local Security Policy. Review the Windows and Program Files rules, and add narrowly scoped rules for required apps.
4. Run approved apps and a harmless unapproved executable in **Audit only**. Check Event Viewer for event **8003**, which records a would-block decision.
5. Follow the runbook to review packaged apps, enable scoped enforcement, and verify an actual denial and event **8004**. Verify normal operation, restart behavior, and rollback in the VM.

Follow the full [Local Group Policy runbook](windows/policies/applocker/README.md) for service configuration, exact steps, expected outcomes and recovery. Windows, its built-in AppLocker tooling and Event Viewer are the runtime. Use a disposable VM for configuration changes.

## Scope and evidence

The example configures executables in Audit only. AppLocker makes decisions for configured rule collections and accounts. Script hosts, installed apps, packaged apps and programs that can execute other code require their own review.

Earlier disposable Windows runs verified one real AppLocker block, continued operation of ordinary CMD and exact policy rollback. This branch adds a reusable audit example and a standalone path. Its native policy-file evaluation checks the allow and default-deny decisions. Live import, enforcement with the example, reboot and checkpoint recovery require separate VM verification. [Recorded AppLocker evidence](docs/verification.md).

## Repository

- [Local Group Policy and AppLocker](windows/policies/applocker/README.md)
- [Guarded policy lab](windows/policies/README.md)
- [Rollback](docs/rollback.md)
- [Contributor workflow](docs/WORKFLOW.md)
- [Previous investigation and integration work](docs/README.md)
