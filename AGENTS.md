# 0xBARRA contributor instructions

Read README.md, docs/ARCHITECTURE.md, docs/THREAT_MODEL.md and docs/VERIFICATION.md before editing. Verify origin is exactly https://github.com/ob3mor/0xBARRA (renamed from Threate-WIN-Hunter on 2026-11-29; GitHub redirects the old address). Preserve existing work and dependencies.

## Collaboration

Omar owns architecture, integration, the repository and CI. Use feature/short-topic branches and small reviewable commits. Coordinate shared-file changes in the PR. Do not force push main. Require peer review before marking a task complete. Do not impersonate a reviewer or claim teammate access based on your own login.

The CommandShield telemetry lab (Elastic, Sysmon, EQL rules, Python tooling) was removed in 5.0.0, and on 2026-11-29 the owner had it purged from the Git history as well. Do not reintroduce a SIEM, cloud or EDR dependency: the product is offline and uses only a Windows service and native Windows policy.

## Safety and evidence

The product installs on real PCs and servers: its scripts need an elevated administrator and `-ConfirmChange`, nothing more. The rules in this paragraph are for developing and testing it. Use only disposable isolated Windows lab systems for policy changes. Inspect support and current effective state, and save the exact baseline before changing anything. Audit precedes enforcement. Preserve recovery administrator access and demonstrate rollback. Do not install the service, apply hardening or create firewall rules on the host workstation. Read-only commands are fine there: `scan`, `Harden.ps1 -Action Preview`, the development console and `Verify-Console.ps1`, which works only inside a temporary folder.

No malware and no uncontrolled offensive execution. Test samples are inert: text with a deceptive name, or a header with no code. Assemble script-pattern samples from fragments at run time so that no source file or build output contains a contiguous live payload.

The service runs as LocalSystem inside folders that standard users control. Any change to how it opens, moves, deletes or restores a file must keep the handle-based checks described in docs/THREAT_MODEL.md and must add a test.

Never commit secrets, private keys, quarantined files, raw endpoint exports or personal information. Never present a unit test or development-console check as evidence of installed-service behaviour or Windows enforcement. That evidence comes from `tests/acceptance/Run-Acceptance.ps1`, which installs the published executable in a disposable VirtualBox guest with no network adapter and returns the guest to its snapshot. Rerun it after any change to the service, the tray agent, the installer or `Harden.ps1`. Record command, environment, result and NOT RUN checks in docs/VERIFICATION.md. No fabricated screenshots, CI results, invitations or sign-offs.

## Required checks

Run on Windows with the .NET 10 SDK:

```text
dotnet restore 0xBARRA.sln --locked-mode
dotnet build 0xBARRA.sln --no-restore
dotnet test 0xBARRA.sln --no-build
./packaging/Verify-Console.ps1
```

The build must stay at zero warnings. When packaging changes, also run `./packaging/Publish-Executable.ps1` and `./packaging/Verify-Executable.ps1`. Include actual check outcomes, limitations and rollback in the PR.
