# Run, install and recover 0xBΛRRΛ

## Open the standalone EXE

Double-click `0xBARRA.exe` on Windows 11 x64. The dashboard reads local Windows posture immediately. On a machine with the lab service installed it uses the service connection. Press `Q` to quit. Run `0xBARRA.exe --help` for CLI commands.

Build the single file with `./packaging/Publish-Executable.ps1`. The default output is `artifacts/win-x64/0xBARRA.exe`. It includes the .NET runtime, service, CLI and lab scripts. For the lab installation, extract into a new folder under an existing trusted parent, then follow the steps below from that folder.

```powershell
.\0xBARRA.exe --extract C:\Lab\BarraBundle
```

## Development console

Build with the .NET 10 SDK on Windows 11. Open two terminals in the repository.

```powershell
dotnet run --project src/Barra.Service -- --console
```

```powershell
dotnet run --project src/Barra.Cli -- --dev tui
```

The development console uses a separate pipe restricted to its own Windows account. It reads Windows posture. The installed service is required for feed configuration, guard review and transaction status. Use `1–8`, arrows and Tab to switch views, `R` to refresh, `H` for help and `Q` to exit the interface. Use `tui --snapshot` for a single frame in a redirected shell.

## Build a lab bundle

```powershell
./packaging/Publish.ps1
```

The x64 bundle is in `artifacts/barra` with SHA-256 checksums. It includes the .NET runtime. Sign the executable and scripts and verify release provenance before distributing them. The local bundle is unsigned.

Use a disposable isolated Windows VM with a checkpoint, a recovery administrator and a separate standard account. Run the published administrative scripts from a trusted directory using elevated 64-bit Windows PowerShell 5.1. Prepare the machine-bound lab attestation described in the bundled `admin/LabSafety.psm1`. Supply both `-ConfirmIsolatedLab` and `-LabAttestation <path>` for installation and admin actions.

```powershell
./admin/Install.ps1 -ConfirmIsolatedLab -LabAttestation C:\private\lab-attestation.json
& "$env:ProgramFiles\0xBARRA\cli\0xBARRA.exe" status --json
& "$env:ProgramFiles\0xBARRA\cli\0xBARRA.exe" tui
```

The service starts in Basic with the snapshot guard disabled. The service uses LocalSystem and the program directory inherits the Program Files boundary. The state directory grants access to Administrators and SYSTEM. Authenticated local users can read and execute approved demonstrators in the review-images subfolder. Read-only status is available over the service pipe to authenticated local accounts.

## Stage a reviewed feed

Use version 1 JSON as shown in [the sample](../../examples/barra/local-intel.json). Time fields use UTC, indicator IDs are unique and expiry must fall within 90 days of issuance. The signed package consists of the original JSON, a binary detached RSA-PSS/SHA-256 signature and a PEM SubjectPublicKeyInfo public key. Use an administrator-controlled signing key from an offline signing environment and review the source independently before selecting it. Subsequent packages must use the enrolled public key. The sample contains a pending synthetic address.

Run `intel import --file PATH --signature PATH --key PATH --dry-run` locally and retain the returned `feedSha256` for the approval. Run `Stage-Feed.ps1` with the same files and `-ExpectedFeedSha256` to activate the verified package. Feed staging uses one atomic pointer switch. `Set-Settings.ps1` changes the profile and optional guard review mode. The guard only hashes matching named executables under the protected state directory's `review-images` folder, with a bounded time and file budget. Keep only explicitly reviewed harmless demonstrators there during acceptance testing.

## Review and restore an owned firewall batch

1. Choose Balanced in the isolated lab. Run installed `Firewall.ps1 -Action Preview` with the lab parameters and review every candidate. The transaction supports confirmed IPv4 destinations and canonical CIDRs of /28 or narrower.
2. Run `Firewall.ps1 -Action Apply -ExpectedFeedSha256 <preview-digest> -ConfirmChange` with the same lab parameters. A pending manifest is persisted before Windows rule creation. Each rule is checked in ActiveStore. On failure the transaction attempts to remove its owned entries.
3. Test expected block and allow paths against controlled lab destinations. Confirm that a standard user can read status, that closing the TUI leaves the service running and that owned Windows Firewall policy persists across service stop.
4. Restore with the installed script, even if the service is unavailable. Use `Firewall.ps1 -Action Restore -Snapshot <id> -ConfirmChange` with the lab parameters. Only names and ownership tags matching the receipt are removed. If the service is running, an expired rule triggers restoration of the full batch at its earliest TTL. If the service is stopped, restore manually or restart it to process expiration.
5. Run installed `Remove.ps1` after restoration. It unregisters the service and retains the installed files, state and recovery scripts. To re-install after removal, move the retained installation from Program Files in the lab after verifying rollback.

Use `AppLocker-Preview.ps1` on a lab VM to produce AuditOnly XML for one local standard user's reviewed executable. The script derives Windows' native executable hash from the supplied artifact after checking the approved flat SHA-256. This lab XML contains an allow-all control to isolate the deny test and must not be merged into an existing allowlist.

## Evidence and lab acceptance

| Check | Outcome |
| --- | --- |
| .NET compile, unit tests and console status over the local pipe | See [verification](VERIFICATION.md) |
| Service installation, automatic boot startup and non-admin production pipe | NOT RUN. Requires an isolated lab VM |
| Native firewall block/allow, interruption recovery, TTL and uninstall | NOT RUN. Requires an isolated lab VM and controlled network |
| AppLocker deployment, App Control and GPO mutation | Implementation pending |
| Runtime termination | Unsupported. Guard is review-only |
| Performance, reboot recovery and release signing | NOT RUN |
