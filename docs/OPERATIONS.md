# Run, install and recover

## Scan without installing

`scan` inspects files where they are. It needs no service and no administrator rights, runs nothing and moves nothing. It exits with 3 when it flags a file.

```powershell
.\0xBARRA.exe scan C:\Users\me\Downloads
```

Double-clicking `0xBARRA.exe` opens the dashboard. Without the service it shows the Windows controls it can read. Press `1`–`9` or the arrows to switch views, `R` to refresh, `H` for help and `Q` to quit.

## Development console

Build with the .NET 10 SDK, then start the service under your own account. It registers nothing and changes no policy.

```powershell
dotnet run --project src/Barra.Service -- --console
```

```powershell
dotnet run --project src/Barra.Cli -- --dev tui
```

Add `--state DIRECTORY` to run the shield too. It then watches only `DIRECTORY\watch` and keeps its quarantine in `DIRECTORY\shield`, so your own folders are never touched. `packaging/Verify-Console.ps1` does exactly this with a temporary folder and checks the whole flow.

## Build a bundle

```powershell
./packaging/Publish-Executable.ps1
```

The output is `artifacts/win-x64/0xBARRA.exe`, a single file containing the .NET runtime, service, CLI and administration scripts. `./packaging/Publish.ps1` produces the same content as a folder with `SHA256SUMS.txt`. The build is unsigned: sign the executables and scripts before distributing them.

## Install

Every script that changes the computer requires `-ConfirmIsolatedLab` and `-LabAttestation PATH`, and refuses to run on a physical machine. This gate exists because enforcement has only been designed for, and must first be accepted on, a disposable virtual machine with a snapshot, a recovery administrator and a separate standard account. `admin\LabSafety.psm1` describes the attestation file.

Run from an elevated 64-bit Windows PowerShell 5.1, in a folder extracted under a trusted parent.

```powershell
.\0xBARRA.exe --extract C:\Lab\Barra
```

```powershell
C:\Lab\Barra\admin\Install.ps1 -ConfirmIsolatedLab -LabAttestation C:\private\lab-attestation.json
```

The service `0xBARRASvc` runs as LocalSystem, starts automatically and restarts itself after a failure. It starts in Basic with the shield in `audit`: it records what it would quarantine and moves nothing.

The first start after installing is the slow one, because the antivirus scans each newly copied runtime file as it loads. The installer reads the files once beforehand and retries a start that times out, so on a slow computer the install step can take a minute or two.

## Turn the shield on

1. Leave it in audit for a while and read what it flagged.

   ```powershell
   & "$env:ProgramFiles\0xBARRA\cli\0xBARRA.exe" shield log
   ```

2. Enforce. Balanced quarantines block-level files. Strict also quarantines suspicious ones, which includes every unsigned program downloaded from the internet.

   ```powershell
   & "$env:ProgramFiles\0xBARRA\admin\Set-Settings.ps1" -Profile balanced -ShieldMode enforce -ConfirmIsolatedLab -LabAttestation C:\private\lab-attestation.json
   ```

3. Check status as any user.

   ```powershell
   & "$env:ProgramFiles\0xBARRA\cli\0xBARRA.exe" shield status
   ```

The service picks up a settings change within a few seconds. No restart is needed.

## Review and restore quarantined files

Run these from an elevated terminal.

```powershell
& "$env:ProgramFiles\0xBARRA\cli\0xBARRA.exe" quarantine list
```

```powershell
& "$env:ProgramFiles\0xBARRA\cli\0xBARRA.exe" quarantine restore --id 00000000-0000-0000-0000-000000000000
```

Restore puts the file back at its original path, keeps its Mark of the Web, and allowlists its SHA-256 so the shield leaves that exact file alone from then on. It refuses to overwrite a file that now exists at that path. A hash in the signed feed overrides the allowlist: remove the indicator first.

If the original folder no longer exists, for example a temporary extraction folder, add `--to DIRECTORY` to restore the file into another folder under its original name.

`quarantine delete --id ID --confirm` permanently removes the held copy and keeps the receipt.

## Harden Windows policy

`Harden.ps1` is the layer that blocks at launch time. Preview is read-only and needs no attestation.

```powershell
& "$env:ProgramFiles\0xBARRA\admin\Harden.ps1" -Action Preview -Mode Audit
```

1. Apply Audit. Nothing is blocked. AppLocker and ASR log what they would have blocked.

   ```powershell
   & "$env:ProgramFiles\0xBARRA\admin\Harden.ps1" -Action Apply -Mode Audit -ConfirmChange -ConfirmIsolatedLab -LabAttestation C:\private\lab-attestation.json
   ```

2. Use the computer normally for some days, then read the audit events. AppLocker writes 8003 and 8006 to `Microsoft-Windows-AppLocker/EXE and DLL` and `MSI and Script`. Defender writes 1122 to `Microsoft-Windows-Windows Defender/Operational`. Anything legitimate that appears there will stop working under Enforce. Typical cases are programs installed per user under AppData that are not signed by Microsoft.
3. Restore the audit snapshot, then apply Enforce. The output of each Apply contains the snapshot `id`.

   ```powershell
   & "$env:ProgramFiles\0xBARRA\admin\Harden.ps1" -Action Restore -Snapshot ID -ConfirmChange -ConfirmIsolatedLab -LabAttestation C:\private\lab-attestation.json
   ```

   ```powershell
   & "$env:ProgramFiles\0xBARRA\admin\Harden.ps1" -Action Apply -Mode Enforce -ConfirmChange -ConfirmIsolatedLab -LabAttestation C:\private\lab-attestation.json
   ```

Enforce also disables Windows Script Host, so `.vbs` and `.js` files no longer run on double-click. Administration scripts that rely on `cscript.exe`, such as `slmgr.vbs`, stop working until you restore.

Restore puts back the exact prior value, type and presence of every registry value, the prior action of every ASR rule, and the prior local AppLocker policy, and verifies each one. If part of a rollback fails, the snapshot is kept and Restore can be run again. Keep a recovery administrator: administrators are exempt from the AppLocker rules, which is what makes recovery possible.

## Stage a signed feed

Use version 1 JSON as in [the sample](../examples/local-intel.json) and [its schema](../examples/feed.schema.json). Times are UTC, identifiers are unique, and expiry falls within 90 days of issue. The package is the JSON file, a binary detached RSA-PSS SHA-256 signature and a PEM public key. Sign in an offline environment.

Run `0xBARRA intel import --file PATH --signature PATH --key PATH --dry-run`, review the decisions and keep the returned `feedSha256`. Then run `Stage-Feed.ps1` with the same files and `-ExpectedFeedSha256`. Staging switches one pointer atomically, and later packages must use the first enrolled key.

An approved `sha256` indicator with confidence 90 or more is quarantined on arrival in Balanced and Strict.

## Block addresses in Windows Firewall

1. Choose Balanced or Strict. Run `Firewall.ps1 -Action Preview` and review every candidate. Only public IPv4 addresses and CIDRs of /28 or narrower qualify.
2. Run `Firewall.ps1 -Action Apply -ExpectedFeedSha256 DIGEST -ConfirmChange`. A pending manifest is written before any rule is created, each rule is read back from the active store, and a failure removes the owned rules.
3. Restore with `Firewall.ps1 -Action Restore -Snapshot ID -ConfirmChange`. Only rules whose name, group and transaction match the receipt are removed.

When an indicator expires, the running service removes the whole batch at the earliest expiry and marks the receipt restored. If the service is stopped, restore manually.

## Remove

Restore the firewall batch first, then run `Remove.ps1`. It unregisters the service and keeps the installed files, quarantine and recovery scripts. Policy hardening is independent of the service: undo it with `Harden.ps1 -Action Restore`.

## Troubleshooting

| Symptom | Meaning |
| --- | --- |
| Health `degraded` | Settings or feed failed verification, or the firewall batch drifted. `status --json` has the reason in `issue` |
| Shield `Skipped` keeps rising | Files stayed locked, the queue overflowed during heavy file activity, or quarantine is full |
| `Watched folders` is lower than expected | A folder does not exist, or it is a link and was refused |
| `Harden.ps1` reports that the policy converter did not finish | Windows was still compiling the AppLocker policy after three minutes. The script has already rolled back. Run it again |
| A restored file is taken again | Its hash is in the signed feed |
