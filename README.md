<p align="center">
  <img src="docs/assets/barra-logo.png" width="520" alt="0xBARRA">
</p>

<h1 align="center">0xBΛRRΛ</h1>

<p align="center">
  <b>An offline file shield for Windows PCs and Windows servers.</b><br>
  It removes a suspicious file before anyone runs it, and can stop unknown programs from starting at all.<br>
  A Windows service and native Windows policy. No EDR agent, no kernel driver, no cloud.
</p>

---

## What it is

Most infections on a Windows PC start the same way: a file lands in Downloads, on the Desktop or in Temp, and someone double-clicks it. 0xBΛRRΛ works at that point, with two independent layers.

```mermaid
flowchart LR
    A[File arrives<br>Downloads · Desktop · Temp · Startup] --> B{File shield<br>Windows service}
    B -->|looks fine| C[Left in place]
    B -->|suspicious| D[Quarantine<br>administrators only]
    D -->|admin restores| C
    C --> E{User runs it}
    E -->|policy hardening on| F[AppLocker and Defender ASR<br>block unknown programs]
    E -->|hardening off| G[Runs]
```

| | File shield | Policy hardening |
| --- | --- | --- |
| **What** | Inspects each new file and quarantines the suspicious ones | Stops standard users running anything from user-writable folders |
| **When** | One to three seconds after the file arrives | At the moment of launch |
| **How** | `0xBARRASvc`, a Windows service running as LocalSystem | `Harden.ps1`: AppLocker, nine Defender ASR rules, SmartScreen, AutoRun and Script Host policy |
| **Style** | Selective: takes what looks wrong | Strict: only Windows, Program Files and Microsoft-signed programs run |
| **Undo** | `quarantine restore` puts the file back | `Harden.ps1 -Action Restore` puts every setting back exactly |

The file being judged is never executed, emulated or uploaded. Nothing leaves the computer.

When the shield takes a file, the person it belonged to is told: a tray icon shows a Windows notification with the file's name, where it was and why it was taken. Each user hears about their own files only, and full paths, hashes and the held files stay with administrators.

## What the shield catches

It reads a file's name, its first bytes, its download mark and its signature, and adds up the evidence.

| Evidence | Example |
| --- | --- |
| A name that hides the real type | `invoice.pdf.exe`, right-to-left override characters, spaces padding the extension |
| A program in disguise | Windows program content saved as `.jpg` or `.pdf` |
| An untrusted download | Marked as from the internet, with no trusted signature |
| A loader script or shortcut | Downloads and runs code, hides its window, uses an encoded command, tampers with Defender, deletes shadow copies |
| A hash you have listed | A SHA-256 in a blocklist you sign yourself |

A score of 70 or more is **block-level**, 40 or more is **suspicious**. A profile decides what happens:

| Profile | Block-level file | Suspicious file |
| --- | --- | --- |
| **Basic** | Recorded | Recorded |
| **Balanced** | Quarantined | Recorded |
| **Strict** | Quarantined | Quarantined |

A new installation starts in Basic, so you can see what it would take before it takes anything. All findings and scores are in the [policy matrix](docs/POLICY_MATRIX.md).

## Tested, not assumed

Version 5.0.0 was installed on three isolated virtual machines, Windows 11 Pro, Windows Server 2022 and Windows 10 Enterprise, installed the same way you would install it. It passed 85 checks on Windows 11 and 84 on each of the other two, and failed none. The checks that could not be made on a guest are named in the record.

| Question | Result |
| --- | --- |
| Does it catch a deceptive file? | Quarantined about one second after arriving, in three different user locations |
| Does it leave normal files alone? | A Microsoft-signed download and ordinary `.exe`, `.txt` and `.cmd` files were kept |
| Does hardening really block? | Windows refused an unsigned program for a standard user: "This program is blocked by group policy" |
| Does rollback really undo? | Registry, ASR rules and AppLocker returned to the exact baseline, twice |
| Does each user see only their own files? | A standard user was shown their own file's name and a shared folder's, not the administrator's. The administrator saw all three |
| What if the program is already running? | The shield ends it and quarantines its file in the same pass |
| Does it survive abuse? | Restarted 6 seconds after being killed, ignored malformed requests, started by itself after a reboot |
| False positives? | 2 of 19,452 installed program and script files flagged, none at block level |
| Under load? | 6,000 files in 4 seconds with 100 deceptive ones: all 100 taken, 5 seconds of CPU, 75 MB |

The same testing found defects that unit tests could not reach, and they are fixed. The full record, including what has **not** been tested, is in [VERIFICATION.md](docs/VERIFICATION.md), with the raw output in [docs/evidence](docs/evidence).

## Quick start

To build from source you need Windows and the [.NET 10 SDK](https://dotnet.microsoft.com/download).

**Scan a folder.** Reads files in place and moves nothing. No installation, no administrator rights.

```powershell
dotnet run --project src/Barra.Cli -- scan $env:USERPROFILE\Downloads
```

**Watch it quarantine a file.** Runs the real service against a temporary folder with a harmless text sample. Your files and Windows policy are not touched.

```powershell
./packaging/Verify-Console.ps1
```

**Build the single-file program.** Produces `artifacts/win-x64/0xBARRA.exe`, which contains the service, the CLI, the dashboard, the tray agent and the administration scripts.

```powershell
./packaging/Publish-Executable.ps1
```

## Install

Works on Windows 10 version 1809 and later, Windows 11, and Windows Server 2019 and later.

```powershell
.\0xBARRA.exe --extract C:\Barra
```

**On a personal PC:** open `C:\Barra`, right-click `Install.cmd` and choose *Run as administrator*. It explains what it will do and asks for a YES.

**On a server, or from a script:**

```powershell
powershell -ExecutionPolicy Bypass -File C:\Barra\admin\Install.ps1 -ConfirmChange
```

The service starts in audit: it records and moves nothing. On a PC each user also gets the tray icon from their next sign-in. On Windows Server it stays off unless you turn it on. Then turn the shield on in steps: read what audit flagged, enforce the shield, and apply hardening in Audit before Enforce. The [operations guide](docs/OPERATIONS.md) walks through each one and its rollback.

| | Personal PC | Server |
| --- | --- | --- |
| Shield | Watches every user's Downloads, Desktop, Documents, Temp and Startup | The same, plus any folders you add: an upload folder, the local path behind a share, an FTP drop |
| Suggested profile | Balanced | Balanced on the folders users write to |
| Hardening | Audit first, then Enforce | Audit first, and read the events carefully: servers run more unsigned software. A domain-joined computer needs `-AllowManaged` |

> **Where it has been tested.** Everything in the table above was verified on Windows 11 Pro, Windows Server 2022 and Windows 10 Enterprise 22H2, each in a virtual machine. Other server versions, older Windows 10 builds and other editions, domain-joined computers and physical computers are supported by the code and have not been run yet, so start in audit and keep an administrator account you can recover with.

## Everyday commands

| Command | What it does |
| --- | --- |
| `0xBARRA` | Opens the dashboard on a menu: the arrow keys and Enter are all it needs. The first line says what to do next, if anything. Anyone can see their own flagged files by name and scan a folder. An administrator's terminal also has Quarantine (restore or delete), Protection (change the settings), Hardening (preview, apply, restore) and More |
| `0xBARRA scan PATH` | Inspects a file or folder in place |
| `0xBARRA status` | Service health, profile and shield mode |
| `0xBARRA shield log` | What was flagged and why *(administrator)* |
| `0xBARRA quarantine list` | Files being held *(administrator)* |
| `0xBARRA quarantine restore --id ID` | Puts a file back and allowlists it *(administrator)* |
| `admin\Set-Settings.ps1` | Chooses the profile and shield mode |
| `admin\Set-Notifications.ps1` | Turns the tray icon and notifications on or off for the computer |
| `admin\Fleet.ps1` | One table of every computer in a list, over Windows remoting: status, held files, journal, and settings for all of them |
| `admin\Harden.ps1` | Previews, applies or restores policy hardening |
| `admin\Stage-Feed.ps1`, `admin\Firewall.ps1` | Signed blocklist and firewall blocks |

## Know the limits

- **There is a one-second window.** The shield hears about a file from Windows and waits for writing to finish. A program launched in the same instant it is written does run. This was measured, not guessed. Enforced hardening closes the gap. A flagged program that is already running is ended and its file quarantined about a second later.
- **It reads files, it does not detonate them.** Malware that looks like an ordinary program is caught only if its hash is on your signed list.
- **It will sometimes be wrong.** A legitimate tool that matches a pattern gets flagged, and if it is running it is closed without warning. Quarantine is reversible for that reason, and `Set-Settings.ps1 -LeaveRunning` stops the shield ending programs.
- **Enforced hardening is strict.** Software installed per user under AppData and not signed by Microsoft stops working for standard users. Run Audit first.
- **Administrators are trusted.** Someone who is already an administrator can stop the service and change policy.
- **Not yet tried:** a physical computer, a domain-joined computer, the fleet script between two computers, a real browser download, and days of everyday use.

The [threat model](docs/THREAT_MODEL.md) explains each of these and how the service protects itself while working in folders that users control.

## Documentation

| Guide | Read it for |
| --- | --- |
| [Operations](docs/OPERATIONS.md) | Installing, enforcing, restoring quarantined files, hardening, rollback, troubleshooting |
| [Policy matrix](docs/POLICY_MATRIX.md) | Profiles, every finding and its score, what hardening changes |
| [Architecture](docs/ARCHITECTURE.md) | Components, how one file is handled, state on disk, failure behaviour |
| [Threat model](docs/THREAT_MODEL.md) | Trust boundaries, self-protection, limits, privacy |
| [Verification](docs/VERIFICATION.md) | What was run, where, with what result, and what was not |
| [Security](SECURITY.md) | Reporting a vulnerability and handling the project safely |
| [Security review packet](docs/SECURITY_REVIEW.md) | For a reviewer: where the risk is, what is guaranteed, and what is known to be weak |

## Repository

| Path | Contents |
| --- | --- |
| `src/Barra.Core` | File inspector, quarantine store, signed feed, settings, IPC contracts |
| `src/Barra.Service` | The Windows service: shield, posture inventory, firewall expiry, status pipe |
| `src/Barra.Cli` | `0xBARRA.exe`: scan, quarantine, status, dashboard |
| `src/Barra.Notify` | `0xBARRA-notify.exe`: the tray icon and notifications for each signed-in user |
| `packaging` | Install, settings, hardening, firewall, publish and verification scripts |
| `tests/Barra.Tests` | 240 tests, including real file operations and a real junction |
| `tests/acceptance` | The installed-product acceptance: the script that runs inside a disposable VM and the host script that drives it |
| `examples` | Settings profiles, a feed sample and its schema |

Contributor rules are in [AGENTS.md](AGENTS.md). Builds are unsigned: sign the executables and scripts before distributing them.

## Licence

0xBARRA is free software under the [GNU Affero General Public License, version 3](LICENSE). You may use, change and share it. If you distribute a changed version, or run one as a service for others, you must publish your changes under the same licence. It comes with no warranty: it changes security policy and removes files, so try it on a test computer first.
