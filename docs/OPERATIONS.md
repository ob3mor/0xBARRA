# Run, install and recover

## Scan without installing

`scan` inspects files where they are. It needs no service and no administrator rights, runs nothing and moves nothing. It exits with 3 when it flags a file.

```powershell
.\0xBARRA.exe scan C:\Users\me\Downloads
```

Double-clicking `0xBARRA.exe` opens the dashboard. Without the service it shows the Windows controls it can read. It opens on a menu, and the arrow keys and `Enter` are all it needs: `↑` `↓` move, `Enter` opens, `Esc` goes back and `Q` quits. Nothing has to be typed.

- **Next step.** The first row says the one thing that needs you, such as *3 files are held in quarantine* or *Audit only: files are recorded, not moved yet*, and `Enter` on it opens the page where that is done. When nothing needs you it says so.
- **A standard user** sees three entries: *My files* (their own flagged files, by name), *Scan a folder* and *Help*.
- **A terminal that runs as administrator** sees six: *Detections*, *Quarantine*, *Protection*, *Hardening*, *Scan a folder* and *More* (feed, firewall, diagnostics). On the home screen the number keys `1`–`6` open them directly.
- **Quarantine.** `Enter` restores the chosen file, `x` deletes the held copy.
- **Protection.** `←` `→` change the profile, the shield mode and what happens to a flagged program that is already running. `Enter` saves, under the same rules as `Set-Settings.ps1`, and the service picks the change up by itself.
- **Hardening.** Preview, Apply audit, Apply enforce and Restore start the installed `admin\Harden.ps1` in its own window. The script's own checks, including the managed-computer refusal, still apply.
- **Scan a folder.** Type or paste a path and press `Enter`. It reads only.

Every change asks for a `y` first and says how to undo it. `/` or `Ctrl+P` searches the menu for people who prefer typing, `R` refreshes, `B` switches the bell, `?` opens help and `Ctrl+C` quits from anywhere. While it is open it raises an alert for every change it sees: a quarantine, a recorded file, a setting or Windows control that changed, or the service going quiet.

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

Supported: Windows 10 version 1809 and later, Windows 11, Windows Server 2019 and later, 64-bit.

Every script that changes the computer must run in an elevated 64-bit Windows PowerShell and needs `-ConfirmChange`. Without that flag it explains itself and changes nothing. Before you start on a computer that matters, make sure you have an administrator account you can sign in with, and on a server a backup or snapshot.

### In one line, from GitHub

In an elevated PowerShell (right-click PowerShell, *Run as administrator*):

```powershell
irm https://github.com/ob3mor/0xBARRA/releases/latest/download/setup.ps1 | iex
```

`setup.ps1` downloads `0xBARRA.exe` from the latest release into a new folder only administrators and SYSTEM can write, refuses it unless its SHA-256 matches the `SHA256SUMS.txt` published with the release, says what it will do and waits for you to type YES. Then it runs the same `admin\Install.ps1` as below and deletes the download. The hash comes from the same release, so it catches a damaged download but trusts GitHub. The executable is not code-signed.

From a script, pass the answer instead of typing it. `-Version v5.1.0` pins a release, and `-Notifications On|Off` is passed to the installer:

```powershell
& ([scriptblock]::Create((irm https://github.com/ob3mor/0xBARRA/releases/latest/download/setup.ps1))) -ConfirmChange
```

Offline, with an executable you copied yourself: `.\setup.ps1 -Executable .\0xBARRA.exe -Sha256 <hash> -ConfirmChange`. To fetch and check without installing: `-DownloadOnly`.

This works only while the repository is public. On a private repository GitHub answers 404 and `setup.ps1` says so. It refuses to install over an installed copy and prints the upgrade step instead.

### From the executable

```powershell
.\0xBARRA.exe --extract C:\Barra
```

On a personal PC, right-click `C:\Barra\Install.cmd` and choose *Run as administrator*. It lists what it will do and asks you to type YES. `Uninstall.cmd` removes the service the same way.

On a server or from automation, call the script directly. Client editions of Windows block scripts by default, which is what the `-ExecutionPolicy Bypass` is for.

```powershell
powershell -ExecutionPolicy Bypass -File C:\Barra\admin\Install.ps1 -ConfirmChange
```

The service `0xBARRASvc` runs as LocalSystem, starts automatically and restarts itself after a failure. It starts in Basic with the shield in `audit`: it records what it would quarantine and moves nothing.

The first start after installing is the slow one, because the antivirus scans each newly copied runtime file as it loads. The installer retries a start that times out, so on a slow computer the install step can take a minute or two.

## Tray icon and notifications

On a PC the installer also registers a small tray program, `cli\0xBARRA-notify.exe`, for every user. It starts straight away for whoever is signed in, and at sign-in for everyone else. It always runs with that user's own rights, also when the installer ran as SYSTEM from a deployment tool.

- **What the user sees.** A shield icon near the clock, which Windows may tuck into the hidden-icons flyout. When the shield quarantines one of their files, a Windows notification names it: for example "invoice.pdf.exe was quarantined. Taken from Downloads. Name ends in .pdf.exe. Ask an administrator if you need it back." Several files at once are reported together. If the file was a program that was running, the shield ends it first and the notification says "was stopped and quarantined". It also speaks up if the shield stops protecting, or if the service has been silent for more than 30 seconds.
- **Whose files.** A user is told about files from their own Downloads, Desktop, Documents, Temp and Startup folders, and about files in the Public folders. Nobody is told about another user's file. A notification shows the file's name and a folder label, never a full path.
- **The menu.** Click the icon for the current status, *Open dashboard*, *Pause notifications for 1 hour* and *Exit*. Exit closes the icon for that session only. The service keeps running.
- **What to tell users.** A file that vanished from Downloads right after a notification was quarantined, not lost. An administrator can list it and put it back, as described below.

Turn it off or on for the whole computer:

```powershell
& "$env:ProgramFiles\0xBARRA\admin\Set-Notifications.ps1" -State Off -ConfirmChange
```

Off also closes the icons that are open now. On starts the icon for whoever is signed in and registers it for everyone else's next sign-in. To decide at install time, add `-Notifications On` or `-Notifications Off` to `Install.ps1`.

On Windows Server the installer leaves notifications off, because a server's users rarely expect a tray program. Turn them on with `-State On` if that suits the server.

## Deploy to many computers

Everything above also runs unattended, as SYSTEM, which is how Intune, Configuration Manager, a Group Policy startup script or a remote management tool runs it. Copy `0xBARRA.exe` to the computer, then:

```powershell
& .\0xBARRA.exe --extract "$env:ProgramData\0xBARRA-setup"
```

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File "$env:ProgramData\0xBARRA-setup\admin\Install.ps1" -ConfirmChange
```

- **Exit code.** 0 when the service is installed and answering. Anything else, with the reason on the error stream, means it is not.
- **The extracted folder** can be written only by administrators and SYSTEM, and the installer refuses a bundle that other accounts can change. Delete the folder after installing if you like: the product runs from `%ProgramFiles%\0xBARRA`.
- **Settings afterwards.** `Set-Settings.ps1`, `Set-Notifications.ps1` and `Harden.ps1` take the same `-ConfirmChange` and can be pushed the same way. A new installation starts in audit, so a rollout can install everywhere first and enforce later.
- **Upgrade or repair.** Run `Remove.ps1 -ConfirmChange`, then the new version's `Install.ps1 -ConfirmChange`. Settings, quarantine, the journal and the hardening baseline are kept and reused. Running `Install.ps1` from `%ProgramFiles%\0xBARRA\admin` re-registers the installed copy.
- **Signed-in users** get the tray icon at once, with their own rights, even though the installer ran as SYSTEM.

## See and manage all computers from one place

`Fleet.ps1` asks every computer over Windows PowerShell remoting and shows the answers as one table. There is no server to install, and nothing new listens on the computers. Run it from any administrator workstation that has the bundle. Each computer needs 0xBARRA installed and PowerShell remoting on: it is on by default on Windows Server, and Group Policy turns it on for PCs. You must be an administrator of the computers you ask.

```powershell
& "$env:ProgramFiles\0xBARRA\admin\Fleet.ps1" -ListPath C:\Admin\computers.txt
```

The list is a text file with one computer name per line. The table puts the computers that need attention first: unreachable, not installed, degraded, then healthy.

| Action | What it does |
| --- | --- |
| `-Action Status` (the default) | Health, shield mode, profile, files held, last detection, version and any issue, one row per computer |
| `-Action Quarantine` | Every held file on every computer, with its id |
| `-Action Journal -Last 20` | The newest detection journal entries of every computer |
| `-Action Settings -Profile balanced -ShieldMode enforce -ConfirmChange` | Sets the profile and shield mode on every computer in the list |
| `-Action Restore -ComputerName PC-014 -Id ID -ConfirmChange` | Puts one held file back on one computer |

`-PassThru` returns objects instead of a table, for a report or a scheduled export. `-Action Settings` needs both `-Profile` and `-ShieldMode`, changes only those two, and keeps each computer's own watch folders and other settings. Add `-RunningPrograms Stop` or `Leave` to set what the shield does with a flagged program that is running. A computer is reported as `changed` only once its service reports the new values.

Nothing is stored centrally. Each computer keeps its own settings, journal and quarantine, and the table is as fresh as the moment you run it.

## Servers

The shield watches user profile folders by default. On a server the files that matter usually arrive somewhere else, so add those folders. Use full local paths. Folders inside Windows, Program Files and ProgramData are refused, and so are network paths: watch the local folder behind a share on the server that hosts it.

```powershell
& "$env:ProgramFiles\0xBARRA\admin\Set-Settings.ps1" -Profile balanced -ShieldMode audit -WatchFolder D:\Uploads, E:\Shares\Incoming -ConfirmChange
```

`-WatchFolder` replaces the list of extra folders, so name every folder you want watched. Up to 16. `-NoWatchFolders` empties the list. Write each folder by its real, full name: a short name such as `PROGRA~1`, or a dot or space at the end of a name, is refused. The service also checks where each folder really is before it watches it, and a folder that turns out to be Windows, Program Files or ProgramData is left out, and `issue` says that one was.

`Set-Settings.ps1` changes only what you name. Every other setting stays as it is: a call with only `-ShieldMode enforce` keeps the profile, the watch folders and everything else. Up to 5.0.0 the script wrote every setting on each run, and a setting that was left out went back to its default.

Each user's Desktop and Documents are also watched when OneDrive has moved them into its folder, for a personal account (`OneDrive`) and for a work or school one (`OneDrive - Name`). A folder that was moved anywhere else, for example to another drive, is not found by itself: add it as a watch folder.

Things to decide before enforcing on a server:

- **Run audit first, for longer.** Read `0xBARRA shield log` over a normal working period. Deployment tools and scheduled jobs drop scripts and installers that a desktop never sees.
- **Balanced is the sensible ceiling.** Strict quarantines every unsigned internet-marked file, which on a file server means legitimate user uploads.
- **Hardening and domains.** A domain-joined, Entra-joined or MDM-managed computer is refused unless you add `-AllowManaged`, because central Group Policy can override local policy at its next refresh and local AppLocker rules merge with domain ones. If the domain already manages AppLocker, do it there instead.
- **Hardening and server roles.** Under Enforce, standard users can only run programs from Windows, Program Files or a Microsoft-signed publisher. Services running as SYSTEM or as administrators are not affected. Applications installed outside Program Files and run by non-administrator service accounts are.

## Turn the shield on

1. Leave it in audit for a while and read what it flagged.

   ```powershell
   & "$env:ProgramFiles\0xBARRA\cli\0xBARRA.exe" shield log
   ```

2. Enforce. Balanced quarantines block-level files. Strict also quarantines suspicious ones, which includes every unsigned program downloaded from the internet.

   ```powershell
   & "$env:ProgramFiles\0xBARRA\admin\Set-Settings.ps1" -Profile balanced -ShieldMode enforce -ConfirmChange
   ```

3. Check status as any user.

   ```powershell
   & "$env:ProgramFiles\0xBARRA\cli\0xBARRA.exe" shield status
   ```

The service picks up a settings change within a few seconds. No restart is needed.

## Review and restore quarantined files

The quickest way is the dashboard. Open a terminal as administrator and run `0xBARRA tui`, then press `2` for Quarantine. The arrow keys choose a held file and show where it came from and why it was taken. `Enter` restores it and `x` deletes the held copy. Each asks for a `y` first. A standard user's dashboard shows only how many files are held.

The same from the command line, in an elevated terminal:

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

`Harden.ps1` is the layer that blocks at launch time. Preview is read-only.

```powershell
& "$env:ProgramFiles\0xBARRA\admin\Harden.ps1" -Action Preview -Mode Audit
```

1. Apply Audit. Nothing is blocked. AppLocker and ASR log what they would have blocked.

   ```powershell
   & "$env:ProgramFiles\0xBARRA\admin\Harden.ps1" -Action Apply -Mode Audit -ConfirmChange
   ```

2. Use the computer normally for some days, then read the audit events. AppLocker writes 8003 and 8006 to `Microsoft-Windows-AppLocker/EXE and DLL` and `MSI and Script`. Defender writes 1122 to `Microsoft-Windows-Windows Defender/Operational`. Anything legitimate that appears there will stop working under Enforce. Typical cases are programs installed per user under AppData that are not signed by Microsoft.
3. Restore the audit snapshot, then apply Enforce. The output of each Apply contains the snapshot `id`.

   ```powershell
   & "$env:ProgramFiles\0xBARRA\admin\Harden.ps1" -Action Restore -Snapshot ID -ConfirmChange
   ```

   ```powershell
   & "$env:ProgramFiles\0xBARRA\admin\Harden.ps1" -Action Apply -Mode Enforce -ConfirmChange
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

Restore the firewall batch first, then run `Remove.ps1 -ConfirmChange`, or `Uninstall.cmd`. It unregisters the service, removes the tray registration and closes the tray icons. It keeps the folder with the settings, the quarantine, the journal and the recovery scripts, and a later install reuses them.

To delete everything, quarantined files included, add `-RemoveData`. This cannot be undone, and it is refused while policy hardening is applied, because the baseline that `Harden.ps1 -Action Restore` needs is in that folder.

```powershell
& "$env:ProgramFiles\0xBARRA\admin\Remove.ps1" -ConfirmChange -RemoveData
```

Policy hardening is independent of the service: undo it with `Harden.ps1 -Action Restore`.

## Troubleshooting

| Symptom | Meaning |
| --- | --- |
| Health `degraded` | Settings or feed failed verification, the firewall batch drifted, or a flagged file is in use. `status --json` has the reason in `issue` |
| Issue says a flagged file is in use by a running program | The shield flagged a program that is running and could not end it: either `-RunningPrograms Leave` is set, or Windows protects the process, or the file is loaded inside another program, or the file was renamed or moved after its program started. It is taken as soon as it is released. `shield log` names it, with the action `in-use` |
| A program closed by itself and its file is gone | The shield flagged it while it was running, ended it and quarantined the file. `shield log` shows `terminated` and `quarantine` for it. If it was legitimate, restore it: that allowlists it. To stop the shield ending programs, use `Set-Settings.ps1 -RunningPrograms Leave -ConfirmChange`, and `-RunningPrograms Stop` to turn it back on |
| Issue says quarantine is full, or that one user's share of it is full | Quarantine holds 1000 files, and at most 250 from one user's folders. The flagged files that did not fit are still where they were, and `shield log` names each once with the action `quarantine-full`. Review the held files and delete what you do not need, on the Quarantine page or with `quarantine delete`. The waiting files are taken within a few seconds of room being made, as long as the service has kept running. The list of waiting files is in memory: after a restart of the service, or the shield being switched off and on, only files from the last day are looked at again, so check the names `shield log` gave for older ones |
| A file is now called `name.0xBARRA-blocked`, or `name.3f9c1a2b.0xBARRA-blocked` when the first name was taken | It was over 256 MB, which is too large to quarantine, and its name was deceptive, so the shield renamed it where it was. `shield log` shows `renamed`, and its owner was told. Nothing else about the file changed. If it is legitimate, rename it to an honest name, for example `setup.exe` and not `setup.pdf.exe`. A large flagged file with an honest name is only recorded, as `oversize` |
| Issue says a watch folder is not watched | A folder in `settings.json` is really Windows, Program Files or ProgramData, or inside one of them, although it was written another way. Remove it with `Set-Settings.ps1 -WatchFolder` |
| Shield `Skipped` keeps rising | Files stayed locked, or the queue overflowed during heavy file activity |
| `Watched folders` is lower than expected | A folder does not exist, or it is a link and was refused |
| `Harden.ps1` says Windows was still compiling the AppLocker policy | Windows turns AppLocker rules into the form it enforces with a task of its own, which usually takes seconds and has taken minutes. The script waits ten minutes for a run that is in progress and ten for its own. From Apply, the script has already rolled back: run it again later. From Restore, the message starts with `Rollback is incomplete`: the registry values, the ASR rules and the AppLocker rules have been put back, and the snapshot is kept as applied until the same Restore command is run again and finishes. `Remove.ps1` refuses until then |
| A restored file is taken again | Its hash is in the signed feed |
