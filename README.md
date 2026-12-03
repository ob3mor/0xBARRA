<p align="center">
  <img src="docs/assets/barra-logo.png" width="520" alt="0xBARRA">
</p>

<h1 align="center">0xBΛRRΛ</h1>

<p align="center">
  <b>An offline file shield for Windows PCs and Windows servers.</b><br>
  It takes a suspicious file away before anyone runs it, ends it if it is already running,<br>
  and can stop unknown programs from starting at all.<br>
  A Windows service and native Windows policy. No EDR agent, no kernel driver, no cloud.
</p>

<p align="center">
  <img alt="Windows 10, 11, Server 2019+" src="https://img.shields.io/badge/Windows-10%20%7C%2011%20%7C%20Server%202019%2B-95d1a8?style=flat-square">
  <img alt=".NET 10" src="https://img.shields.io/badge/.NET-10-8b9aab?style=flat-square">
  <img alt="Licence AGPL-3.0" src="https://img.shields.io/badge/licence-AGPL--3.0-8b9aab?style=flat-square">
</p>

<p align="center">
  <img src="docs/assets/screenshots/tui-home-admin.png" width="760" alt="The 0xBARRA dashboard in Windows Terminal">
</p>

---

## Install

In an **elevated** PowerShell (right-click PowerShell, *Run as administrator*):

```powershell
irm https://github.com/ob3mor/0xBARRA/releases/latest/download/setup.ps1 | iex
```

It downloads `0xBARRA.exe` from the latest release, checks its SHA-256, tells you what it will do and waits for you to type **YES**. The service then starts in **audit**: it records what it would take and moves nothing until you turn quarantine on.

Then open the dashboard:

```powershell
& "$env:ProgramFiles\0xBARRA\cli\0xBARRA.exe"
```

<details>
<summary>Other ways to install: from a script, offline, or with a deployment tool</summary>

From a script or a deployment tool, pass the answer instead of typing it:

```powershell
& ([scriptblock]::Create((irm https://github.com/ob3mor/0xBARRA/releases/latest/download/setup.ps1))) -ConfirmChange
```

Without a network, download `0xBARRA.exe` from the [releases page](https://github.com/ob3mor/0xBARRA/releases), then either:

- extract it and double-click the installer: `.\0xBARRA.exe --extract C:\Barra`, then right-click `C:\Barra\Install.cmd` and choose *Run as administrator*; or
- run `setup.ps1` against it: `.\setup.ps1 -Executable .\0xBARRA.exe -Sha256 <hash from the release> -ConfirmChange`.

Intune, Configuration Manager and other tools that install as SYSTEM are covered in [Deploy to many computers](docs/OPERATIONS.md#deploy-to-many-computers).

The one-line command works only while this repository is public. On a private repository GitHub answers 404 and `setup.ps1` says so.

</details>

Works on 64-bit Windows 10 version 1809 and later, Windows 11, and Windows Server 2019 and later. Builds are not code-signed.

## What it is, and what it is not

Most infections on a Windows PC start the same way: a file lands in Downloads, on the Desktop or in Temp, and someone double-clicks it. 0xBΛRRΛ works at that moment, with two independent layers.

| | File shield | Policy hardening |
| --- | --- | --- |
| **What** | Inspects each new file and quarantines the suspicious ones. If the program is already running, ends it first | Stops standard users running anything from user-writable folders |
| **When** | About one second after the file arrives | At the moment of launch |
| **How** | `0xBARRASvc`, a Windows service running as LocalSystem | `Harden.ps1`: AppLocker, nine Defender ASR rules, SmartScreen, AutoRun and Script Host policy |
| **Style** | Selective: takes what looks wrong | Strict: only Windows, Program Files and Microsoft-signed programs run |
| **Undo** | Restore puts the file back and allows it from then on | `Harden.ps1 -Action Restore` puts every setting back exactly |

```mermaid
flowchart LR
    A[File arrives<br>Downloads · Desktop · Temp · Startup] --> B{File shield<br>Windows service}
    B -->|looks fine| C[Left in place]
    B -->|suspicious| D[Quarantine<br>administrators only]
    B -->|suspicious and running| K[Program ended] --> D
    D -->|admin restores| C
    C --> E{User runs it}
    E -->|policy hardening on| F[AppLocker and Defender ASR<br>block unknown programs]
    E -->|hardening off| G[Runs]
```

**It is prevention, not threat hunting.** It does not collect logs, record process history or send anything anywhere, and nobody has to watch a console. It is closest to *endpoint protection* and *application control*: it removes files and enforces Windows policy on the computer it runs on.

**It is not an antivirus or an EDR.** It does not run, emulate or upload the file it judges, and it has no signature engine. It reads a file's name, its first bytes, its download mark and its signature. Malware that looks like an ordinary program is caught only if its hash is on a blocklist you sign yourself. Keep Microsoft Defender on next to it.

## The dashboard

`0xBARRA` opens a dashboard in the terminal. The arrow keys and Enter are all it needs, and the line under the status always says what to do next. An administrator's terminal gets six pages. Anyone else gets three, and sees only their own files.

<table>
  <tr>
    <td width="50%"><img src="docs/assets/screenshots/tui-detections.png" alt="Detections"><br><b>Detections.</b> What was flagged, by file name, and what happened to it: quarantined, or <i>stopped</i> when it was a running program.</td>
    <td width="50%"><img src="docs/assets/screenshots/tui-quarantine.png" alt="Quarantine"><br><b>Quarantine.</b> Held files with where they came from, why and their SHA-256. Enter puts one back, x deletes it.</td>
  </tr>
  <tr>
    <td><img src="docs/assets/screenshots/tui-protection.png" alt="Protection"><br><b>Protection.</b> Profile, shield mode and what happens to a running program, changed with the arrow keys and saved with Enter.</td>
    <td><img src="docs/assets/screenshots/tui-hardening.png" alt="Hardening"><br><b>Hardening.</b> Where each Windows control stands. On an installed copy it previews, applies and restores hardening.</td>
  </tr>
  <tr>
    <td><img src="docs/assets/screenshots/tui-scan.png" alt="Scan a folder"><br><b>Scan a folder.</b> Checks the files in any folder now, for any user. Nothing is run, moved or changed.</td>
    <td><img src="docs/assets/screenshots/tui-home-user.png" alt="A standard user's home"><br><b>A standard user's view.</b> My files, Scan a folder and Help. No settings and no quarantine.</td>
  </tr>
</table>

The pictures are real Windows Terminal windows showing the development console (`--dev`) against a temporary folder with harmless samples, which is why the status says *development console*. The installed product draws the same pages.

### The notification

When the shield takes one of their files, the user is told by name, in their own session:

<p align="center">
  <img src="docs/evidence/notification-windows10.png" width="640" alt="Windows notification naming the quarantined file">
</p>

Each user hears about their own files only. Full paths, hashes and the held files stay with administrators. The picture is from the Windows 10 test machine.

## What the shield catches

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

A new installation starts in Basic with the shield in audit, so you can see what it would take before it takes anything. All findings and scores are in the [policy matrix](docs/POLICY_MATRIX.md).

## Tested, not assumed

Version 5.1.0 was installed on three isolated virtual machines, Windows 10 Enterprise, Windows 11 Pro and Windows Server 2022, the same way you would install it. The published file itself was the one tested. It passed 93 checks on Windows 10, 94 on Windows 11 and 93 on Windows Server 2022, and failed none. Those include the one-line installer run offline against the release executable, and an upgrade from an installed 5.0.0.

| Question | Result |
| --- | --- |
| Does it catch a deceptive file? | Quarantined about one second after arriving, in three different user locations |
| Does it leave normal files alone? | A Microsoft-signed download and ordinary `.exe`, `.txt` and `.cmd` files were kept |
| What if the program is already running? | The shield ended it about one second later and quarantined its file. A copy of the same program under an ordinary name kept running |
| Does hardening really block? | Windows refused an unsigned program for a standard user: "This program is blocked by group policy" |
| Does rollback really undo? | Registry, ASR rules and AppLocker returned to the exact baseline, twice on each machine |
| Does each user see only their own files? | A standard user was shown their own file's name and a shared folder's, not the administrator's. The administrator saw all three |
| Does it survive abuse? | Restarted 6 seconds after being killed, ignored malformed requests, started by itself after a reboot |
| Does an upgrade keep my settings? | 5.0.0 to 5.1.0 kept the profile, the mode, the watch folder, a held file, the allowlist and the journal |
| False positives? | 2 of 19,452 installed program and script files flagged, none at block level. Measured for 5.0.0 |
| Under load? | 6,000 files in 4 seconds with 100 deceptive ones: all 100 taken, 5 seconds of CPU, 75 MB. Measured for 5.0.0 |

The same testing found defects that unit tests could not reach, and they are fixed. One was found by the acceptance of 5.1.0 itself: a first build failed on Windows 10 because `Harden.ps1` did not wait long enough for Windows to compile AppLocker rules. It was corrected, rebuilt and run again on all three machines before anything was published. The full record, including what has **not** been tested, is in [VERIFICATION.md](docs/VERIFICATION.md), with the raw output in [docs/evidence](docs/evidence).

### On a domain, between two computers

The test machines above have no network. So 5.1.0 was also installed on two servers in a private lab network: a Windows Server 2022 domain controller and a Windows Server 2025 member. The one-line installer downloaded the release from GitHub and checked its hash. An installed 5.0.0 was upgraded on both. `Fleet.ps1` read and changed one computer from the other, including one that still had 5.0.0. Hardening on the domain member was refused without `-AllowManaged`, applied with it in Audit and in Enforce, survived a Group Policy refresh, and was put back exactly. Apply and Restore were then repeated nine more times, six on the member and three on the domain controller, and each ended on the exact baseline. Microsoft Edge downloaded a file with a deceptive name and the shield took it, and a second download whose only fault was coming from the internet was flagged by the mark Edge wrote on it.

<table>
  <tr>
    <td width="50%"><img src="docs/evidence/5.1.0/domain-lab/m1-status.png" alt="Status and the fleet table on the member server"><br><b>Two computers, one table.</b> <code>Fleet.ps1</code> on the Server 2025 member, reading itself and the domain controller.</td>
    <td width="50%"><img src="docs/evidence/5.1.0/domain-lab/m1-sample.png" alt="A deceptive file taken from Downloads"><br><b>Taken in a second.</b> A text file named <code>delivery-note.pdf.exe</code> is written to Downloads, is gone, and is in the journal.</td>
  </tr>
  <tr>
    <td><img src="docs/evidence/5.1.0/domain-lab/m1-fleet.png" alt="Quarantine and journal of both computers"><br><b>Held files and the journal, from both computers.</b></td>
    <td><img src="docs/evidence/5.1.0/domain-lab/m1-harden.png" alt="Hardening refused on a domain member without -AllowManaged"><br><b>A domain member is not hardened by accident.</b> Without <code>-AllowManaged</code> nothing is changed.</td>
  </tr>
</table>

These are captures of the member server's own screen. A lab script opened each window and ran the commands shown: the first line of every window says so, and nobody typed in them. The scripts ran as SYSTEM, both computers are servers, and every sample was plain text or a copy of a Windows tool. The scripts are in [tests/lab](tests/lab).

### What 5.1.0 changed

5.1.0 is 5.0.0 with the defects fixed that a review of it found:

- `Set-Settings.ps1` changes only the settings you name. In 5.0.0, leaving one out put it back to its default, so a shield that was enforcing could go back to audit without a word.
- A deceptive file too large to quarantine is renamed where it is, not just recorded.
- A flagged file that does not fit in quarantine is journaled, shown to its owner and taken when there is room. One user can no longer fill quarantine for everyone.
- More types that start on a double-click are inspected, such as `.msc`, `.diagcab` and `.settingcontent-ms`, and so are the Desktop and Documents of a work or school OneDrive.
- A program hidden in a document or picture name is recognised when its header lies beyond the first 4 KB.
- Under a flood of files the oldest is inspected first and the folders take turns.
- A watch folder that really is a Windows or Program Files folder is not watched, however it is spelled.
- `Harden.ps1` waits for Windows to finish compiling AppLocker rules, and says why when a rollback is incomplete.

Most of these have now been seen on an installed service, in the three virtual machines or in the lab. The order in which waiting files are taken still rests on unit tests, and of the new double-click types only a deceptive web page was tried on an installed service. To upgrade from 5.0.0, run `admin\Remove.ps1 -ConfirmChange`, which keeps your settings and quarantine, and then install as above.

## Everyday commands

| Command | What it does |
| --- | --- |
| `0xBARRA` | Opens the dashboard |
| `0xBARRA scan PATH` | Inspects a file or folder in place |
| `0xBARRA status` | Service health, profile and shield mode |
| `0xBARRA shield log` | What was flagged and why *(administrator)* |
| `0xBARRA quarantine list` | Files being held *(administrator)* |
| `0xBARRA quarantine restore --id ID` | Puts a file back and allowlists it *(administrator)* |
| `admin\Set-Settings.ps1` | Changes the profile, the shield mode, the extra watch folders, and whether running programs are ended. What you do not name stays as it is |
| `admin\Set-Notifications.ps1` | Turns the tray icon and notifications on or off for the computer |
| `admin\Fleet.ps1` | One table of every computer in a list, over Windows remoting: status, held files, journal and settings |
| `admin\Harden.ps1` | Previews, applies or restores policy hardening |
| `admin\Stage-Feed.ps1`, `admin\Firewall.ps1` | Signed blocklist and firewall blocks |
| `admin\Remove.ps1` | Uninstalls, keeping settings and quarantine unless you add `-RemoveData` |

The `admin` scripts are in `%ProgramFiles%\0xBARRA\admin`, need an elevated PowerShell and change nothing without `-ConfirmChange`. Turning the shield on in steps, hardening in Audit before Enforce, and every rollback are in the [operations guide](docs/OPERATIONS.md).

## Know the limits

- **There is a one-second window.** The shield hears about a file from Windows and waits for writing to finish. A program launched in the same instant it is written does run. This was measured, not guessed. A flagged program that is still running is ended about a second later, and enforced hardening stops it from starting at all.
- **It reads files, it does not detonate them.** Malware that looks like an ordinary program is caught only if its hash is on your signed list.
- **It will sometimes be wrong.** A legitimate tool that matches a pattern gets flagged, and if it is running it is closed without warning. Quarantine is reversible for that reason, and `Set-Settings.ps1 -RunningPrograms Leave` stops the shield ending programs.
- **Large files are not held.** A file over 256 MB is not copied into quarantine and is not compared with your signed list. If its name is deceptive it is renamed where it is, to `name.0xBARRA-blocked`, so a double-click no longer starts it. Any other large file is recorded and left.
- **Quarantine has a size.** It holds 1000 files, and at most 250 from one user's folders. With no room left a flagged file stays where it is, status turns `degraded`, and the file is taken once an administrator has deleted held items.
- **Enforced hardening is strict.** Software installed per user under AppData and not signed by Microsoft stops working for standard users. Run Audit first.
- **Hardening is not a complete allowlist.** It has AppLocker rules for programs, installers and scripts, and none for libraries. Programs that ship with Windows, such as `rundll32`, `regsvr32` and `mshta`, stay allowed because Windows needs them, so code can still be loaded through one of them. Some of the ASR rules and the shield's script findings are aimed at that, and they do not close it.
- **Administrators are trusted.** Someone who is already an administrator can stop the service and change policy.
- **One computer at a time.** `Fleet.ps1` reads many computers over remoting when you run it, but nothing is stored centrally.
- **A program whose file is renamed while it runs is not ended.** The shield finds a running program by the name its file had when it started. If the file is renamed or moved afterwards and only then becomes suspicious, the shield cannot take it while the program runs: status turns `degraded`, the journal says `in-use`, and the file is taken when the program exits. Found in the lab, the same in 5.0.0, not yet fixed.
- **Not yet tried:** a physical computer under test, a Windows 10 or 11 client joined to a domain, a real OneDrive account, code signing, and days of everyday use by people who are not the developers.

The [threat model](docs/THREAT_MODEL.md) explains each of these and how the service protects itself while working in folders that users control.

## Build from source

You need Windows and the [.NET 10 SDK](https://dotnet.microsoft.com/download).

```powershell
dotnet run --project src/Barra.Cli -- scan $env:USERPROFILE\Downloads   # scan a folder, moves nothing
./packaging/Verify-Console.ps1                                         # watch it quarantine a harmless sample in a temp folder
./packaging/Publish-Executable.ps1                                     # build artifacts/win-x64/0xBARRA.exe
```

None of these installs anything or changes Windows policy.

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
| `packaging` | Setup, install, settings, hardening, firewall, fleet, publish and verification scripts |
| `tests/Barra.Tests` | 280 unit tests, including real file operations, a real junction and a real running program |
| `tests/acceptance` | The installed-product acceptance: the script that runs inside a disposable VM and the host script that drives it |
| `tests/lab` | The scripts for the two-computer domain lab: what needs a network, a domain or a second computer |
| `examples` | Settings profiles, a feed sample and its schema |
| `docs` | The guides above, the logo, the screenshots and the raw test evidence |

Contributor rules are in [AGENTS.md](AGENTS.md).

## Licence

0xBARRA is free software under the [GNU Affero General Public License, version 3](LICENSE). You may use, change and share it. If you distribute a changed version, or run one as a service for others, you must publish your changes under the same licence. It comes with no warranty: it changes security policy and removes files, so try it on a test computer first.
