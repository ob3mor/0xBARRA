# Security review packet

This page is for a person who is going to review 0xBARRA. It says where the risk is, in order, what each part is meant to guarantee, what was tested, and what is known to be weak.

**No human has reviewed this code.** Everything below was written and checked by the author with an AI assistant. A second AI reviewer read the changes and found real defects, which are listed. That is not an independent review.

Read [THREAT_MODEL.md](THREAT_MODEL.md) first. Line numbers are for the commit this page was written against.

## What a reviewer should assume

- The service runs as LocalSystem and works inside folders a standard user controls. A standard user is the attacker.
- An administrator is trusted. Anything that needs administrator rights to exploit is out of scope.
- Builds are unsigned. Nothing verifies the installed binaries after installation.

## Where to look, most dangerous first

### 1. Ending processes as LocalSystem

`src/Barra.Core/Shield/RunningPrograms.cs`, `FileShield.StopPrograms` (`src/Barra.Core/Shield/FileShield.cs:125`)

When the policy says quarantine and the file is a running program, the service ends the processes running from it and the processes they started.

| Guarantee | Where |
| --- | --- |
| The flagged file is reopened without following a link, must still be inside the watched folder and must still hash to what was inspected | `FileShield.cs:130` |
| A process is matched by its program file's volume and file index, then by SHA-256, never by name or path | `RunningPrograms.cs:51` |
| Only program files on a local disk are opened, so the service never signs in to another computer | `RunningPrograms.cs:47` |
| One handle is held on the process from the first look until it has ended, so its number cannot be reused | `RunningPrograms.cs:39` to `65` |
| Processes running as LocalSystem, LocalService or NetworkService are skipped | `RunningPrograms.cs:52` |

Known weaknesses, not fixed:

- **Naming a running program to flag it.** Nothing checks who owns the process, so a user who can give a running program's file a name the shield flags, in a folder two users can write such as the Public Desktop, could have the service end another user's process. By a plain rename this did not happen when it was tried: in the domain lab, on Windows Server 2025, a program whose file was renamed while it ran was not matched and not ended, because Windows went on reporting the old name for the process (see "What was not tested"). That is one Windows version and one way of renaming. A second name for the same file, a hard link, was not tried, and the match is by file identity and content, so treat this as open.
- **The tree kill is broad.** `Kill(entireProcessTree: true)` at `RunningPrograms.cs:54` ends every descendant, including a browser the program opened and an elevated child. The .NET implementation walks process numbers, and its descendants are not held by a handle the way the matched process is.
- **A flagged library is never stopped.** A flagged file loaded inside another process, the rundll32 pattern, stays "in use" until that process exits.
- **A false positive now closes a program.** The verdict is static evidence. Under Strict, any unsigned program marked as downloaded is flagged, so a legitimate installer that is running is ended with its children.

### 2. Taking and restoring files in user-controlled folders

`src/Barra.Core/Shield/NativeFiles.cs`, `src/Barra.Core/Shield/ShieldStore.cs`

| Guarantee | Where |
| --- | --- |
| A file is opened without following a link, and its real location is read back from the handle | `NativeFiles.cs:30`, `ShieldStore.cs:105` |
| Copy, hash and delete act on one handle that excludes writers | `ShieldStore.cs:105` to `143`, `NativeFiles.cs:145` |
| Restore creates a new file only, never follows a link, and verifies where the file landed before writing | `NativeFiles.cs:162`, `ShieldStore.cs:153` |
| A watched folder that is, or sits behind, a link is not watched | `NativeFiles.cs:90` |

Known weakness: a watched folder is accepted when no part of its path is a link at the time of the check, and its real location is then read from a handle. A parent swapped for a link between those two steps could point the shield at another folder.

### 3. Telling a caller who they are

`src/Barra.Service/PipeWorker.cs:73`

The service impersonates the pipe client for one token query, at identification level, to decide which detections to list. Check that nothing else can run while the identity is borrowed, and that an elevated-administrator test cannot be satisfied by a filtered token. The pipe refuses every network logon (`PipeWorker.cs:26`).

Who may see a detection is decided in `src/Barra.Core/Detections.cs:48` from where the file was. File names are attacker-chosen and reach a notification: `Detections.cs:65` strips control and direction characters.

### 4. Installation

`packaging/Install.ps1`, `src/Barra.Cli/PortableBundle.cs:62`

- `--extract` creates the bundle folder without inherited permissions. `Install.ps1:36` to `66` refuses a bundle that an untrusted account can write. This check runs from the bundle it is checking, so it cannot defend against a bundle that was already changed.
- Reinstalling reuses an existing `state` folder (`Install.ps1:20`). Check what an attacker could have left there between an uninstall and an install. The folder is administrators-only, so this should need administrator rights.
- The tray agent is started through a one-off scheduled task for the Users group (`packaging/Common.ps1:80`). Check that it can never start elevated.

### 5. The dashboard as an administrator

`src/Barra.Cli/Terminal.cs`

On an elevated terminal the dashboard changes settings (`src/Barra.Core/SettingsStore.cs`), restores and deletes held files, and starts `Harden.ps1`.

- `Terminal.cs:569` derives the path of `Harden.ps1` from the state folder, and `--state DIRECTORY` sets that folder. An administrator who runs the dashboard with a state folder someone else chose would run that person's script elevated, with the execution policy bypassed (`Terminal.cs:601`).
- `Terminal.cs:79` treats any explicit `--state` as permission to manage. The file system is what actually decides, but the menu will offer administrator actions to a standard user.
- The command line at `Terminal.cs:602` is built by string. The snapshot id is parsed as a GUID first (`Terminal.cs:590`). Check the other parts.

### 6. Many computers

`packaging/Fleet.ps1`

Runs a fixed script block on each computer over PowerShell remoting. It adds no listener. Check that nothing a remote computer returns is executed or trusted on the administrator's workstation. The service writes `state\status.json` for it (`src/Barra.Service/MonitorWorker.cs:125`).

## What was tested

- Unit tests, including a real junction, real file operations and a real running program that is stopped while a bystander copy is left alone.
- The installed product on isolated Windows 11, Windows Server 2022 and Windows 10 virtual machines, as an administrator and as a standard user. See [VERIFICATION.md](VERIFICATION.md).
- Version 5.1.0 on a two-computer domain lab, a Windows Server 2022 domain controller and a Windows Server 2025 member: the fleet script between them, hardening on the domain member, and the installed service against inert samples, including programs started by a standard user. The scripts ran as SYSTEM. See "The domain lab" in VERIFICATION.md.

## What was not tested

- Any deliberate attack on the service: no fuzzing of the pipe beyond malformed frames, no race testing of the file operations, no attempt to exploit the weaknesses listed above.
- A Windows 10 or 11 client joined to a domain, several users signed in at once, a physical computer under test.
- Known and not fixed: a program whose file is renamed while it runs is not matched to the flagged file, so it is not ended and the file waits until the program exits (`src/Barra.Core/Shield/RunningPrograms.cs`, `ImagePath`). The comparison fails closed: nothing else is ended.
- The two guarantees about process numbers and network paths in section 1 were checked by reading the code and by one unit test, not by an attack.

## Defects the automated review found

Fixed: a shortcut's string length hiding PowerShell switches from the rules, a bundle folder every user could write, the service opening network paths as LocalSystem, a process matched and ended through two separate opens, and a running program being skipped for good. The full list with their effects is in VERIFICATION.md under "Defects found and fixed".

## Reporting

See [SECURITY.md](../SECURITY.md).
